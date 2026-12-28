"""Use real local claims and the public agent-http-v1 projection."""
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from sovite import native_permit_api, policy
from sovite.api import create_app
from sovite.db import GrantState, WorkerExecutionLease
from sovite.native_permit import attempt_proof, body_digest
from sovite.worker import Worker
from test_backend import ROOT, bearer, setup  # noqa: F401
from test_execution_leases import snapshot


CHECK = "/internal/native/v1/check"
EXECUTE = "/internal/execution/v1/"
TOKEN = "synthetic-only-native-permit-token-000"
WORKER = "synthetic-only-remote-worker-token-000"


@pytest.fixture
def native(setup, monkeypatch, tmp_path):
    settings, platform, _ = setup
    bundle, _ = policy.load_bundle(ROOT / "config/platform.ollama.yaml")
    harness = next(h for h in bundle["harnesses"] if h["id"] == "native-codex")
    harness["endpoint"] = "http://native-harness:8090/run-fenced"
    path = tmp_path / "fenced.yaml"
    path.write_text(yaml.safe_dump(bundle))
    platform.reload(str(path))
    monkeypatch.setenv("SOVITE_NATIVE_PERMIT_TOKEN", TOKEN)
    settings = replace(settings, execution_tokens={"external-worker": WORKER})
    with TestClient(create_app(settings, platform)) as client:
        yield platform, client


def _check(job, fence):
    body = {"task_id": job.id, "agent_id": job.resolved["agent"]["id"],
            "configuration_revision": job.generation, "input": {"task": job.task}}
    return {"task_id": job.id, "proof": attempt_proof(fence, body),
            "body_digest": body_digest(body), "nonce": "a" * 32}


def _denied(response):
    assert response.status_code == 403
    assert response.json() == {"code": "permit_denied"}
    assert response.headers["cache-control"] == "no-store"


def test_disabled_and_reused_or_malformed_credentials(setup, monkeypatch):
    settings, platform, _ = setup
    monkeypatch.delenv("SOVITE_NATIVE_PERMIT_TOKEN", raising=False)
    assert CHECK not in {route.path for route in create_app(settings, platform).routes}
    settings = replace(settings, execution_tokens={"external-worker": WORKER})
    for token in (WORKER, settings.operator_token, "short", TOKEN + " "):
        monkeypatch.setenv("SOVITE_NATIVE_PERMIT_TOKEN", token)
        with pytest.raises(ValueError, match="dedicated") as error:
            create_app(settings, platform)
        assert token not in str(error.value)


def test_remote_proof_only_observes_started_native_lease(native):
    platform, client = native
    job = platform.submit("native-code-review", "private input β", "operations", "remote", input_class="C2")
    pull = {"instance_id": "remote-instance", "operation_id": "pull-native"}
    assert client.post(EXECUTE + "pull", headers=bearer(TOKEN), json=pull).status_code == 403
    reserved = client.post(EXECUTE + "pull", headers=bearer(WORKER), json=pull).json()["job"]
    assert reserved["recipe"]["endpoint"].endswith("/run-fenced")
    check = _check(job, reserved["fence"])
    _denied(client.post(CHECK, headers=bearer(TOKEN), json=check))
    start = {key: reserved[key] for key in ("job_id", "generation", "fence")}
    start.update(instance_id=pull["instance_id"], operation_id="start-native")
    assert client.post(EXECUTE + "start", headers=bearer(WORKER), json=start).json()["state"] == "started"
    before = snapshot(platform)
    response = client.post(CHECK, headers=bearer(TOKEN), json=check)
    assert response.json() == {"nonce": check["nonce"], "ttl_ms": 3000}
    assert response.headers["cache-control"] == "no-store"
    _denied(client.post(CHECK, headers=bearer(WORKER), json=check))
    for change in ({"body_digest": "0" * 64}, {"proof": "0" * 64}, {"nonce": "A" * 32},
                   {"task_id": "missing"}, {"extra": True}, {"nonce": 1}):
        _denied(client.post(CHECK, headers=bearer(TOKEN), json={**check, **change}))
    raw = json.dumps(check)
    for malformed in (raw[:-1] + ', "nonce": "' + check["nonce"] + '"}', raw + " " * 512):
        _denied(client.post(CHECK, headers={**bearer(TOKEN), "Content-Type": "application/json"},
                            content=malformed))
    assert snapshot(platform) == before
    platform.inhibit("native-code-review", "permit test")
    _denied(client.post(CHECK, headers=bearer(TOKEN), json=check))


def test_pinned_recipient_is_local_only_until_remote_contract_carries_trust(native, tmp_path):
    platform, client = native
    bundle, _ = policy.load_bundle(ROOT / "config/platform.ollama.yaml")
    harness = next(h for h in bundle["harnesses"] if h["id"] == "native-codex")
    harness.update(endpoint="https://native-harness:8443/run-fenced",
                   cancel_endpoint="https://native-harness:8443/cancel", tls_trust="recipient-harness")
    path = tmp_path / "pinned.yaml"
    path.write_text(yaml.safe_dump(bundle))
    platform.reload(str(path))
    platform.submit("native-code-review", "private", "operations", "pinned", input_class="C2")
    pull = {"instance_id": "remote-instance", "operation_id": "pull-pinned"}
    response = client.post(EXECUTE + "pull", headers=bearer(WORKER), json=pull)
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "execution_profile_unavailable"
    job = Worker(platform).claim()
    assert job is not None
    assert client.post(CHECK, headers=bearer(TOKEN), json=_check(job, job.execution_fence)).status_code == 200


@pytest.mark.parametrize("limit", ["lease_seconds", "job_timeout_seconds"])
def test_local_owner_caps_lifetime_and_refuses_expiry(native, monkeypatch, limit):
    platform, client = native
    setattr(platform.settings, limit, 10)
    platform.submit("native-code-review", "private", "operations", "local", input_class="C2")
    job = Worker(platform).claim()
    check = _check(job, job.execution_fence)
    expires = min(job.lease_until, job.execution_deadline)
    clock = SimpleNamespace(time=lambda: expires - 0.25)
    monkeypatch.setattr(native_permit_api, "time", clock)
    assert client.post(CHECK, headers=bearer(TOKEN), json=check).json() == {
        "nonce": check["nonce"], "ttl_ms": 250}
    clock.time = lambda: expires
    _denied(client.post(CHECK, headers=bearer(TOKEN), json=check))


def test_non_fenced_job_refused_even_with_correct_proof(native):
    platform, client = native
    platform.reload(str(ROOT / "config/platform.ollama.yaml"))
    platform.submit("native-code-review", "private", "operations", "legacy", input_class="C2")
    job = Worker(platform).claim()
    _denied(client.post(CHECK, headers=bearer(TOKEN), json=_check(job, job.execution_fence)))


@pytest.mark.parametrize("change", ["grant", "fence", "owner"])
def test_local_owner_rechecks_current_authority_without_cancellation(native, change):
    platform, client = native
    platform.submit("native-code-review", "private", "operations", "active", input_class="C2")
    job = Worker(platform).claim()
    check = _check(job, job.execution_fence)
    assert client.post(CHECK, headers=bearer(TOKEN), json=check).status_code == 200
    # Isolate each guard from the normal cancellation side effect of inhibit().
    with platform.db.sessions.begin() as session:
        if change == "grant":
            session.get(GrantState, job.grant_id).inhibited = True
        elif change == "fence":
            session.get(WorkerExecutionLease, job.id).fence = "1" * 32
        else:
            session.get(WorkerExecutionLease, job.id).instance_id = "other-worker"
    _denied(client.post(CHECK, headers=bearer(TOKEN), json=check))


@pytest.mark.parametrize("interrupt", [False, True])
def test_local_worker_harness_owner_round_trip(native, monkeypatch, tmp_path, interrupt):
    import asyncio
    import os
    from unittest.mock import patch

    import httpx

    from sovite import harness_api
    from sovite.adapters import AdapterRunner
    from sovite.native_permit_client import PermitClient

    platform, control = native
    verifier = PermitClient("https://owner.invalid", TOKEN, True,
                            transport=httpx.ASGITransport(app=control.app))
    dispatched = []
    async def execute(self, recipe, task, task_id, *, isolated):
        assert isolated and self.authorization_check()
        dispatched.append(task_id)
        if interrupt:
            platform.inhibit("native-code-review", "while the CLI was running")
        return {"kind": "native-codex-result", "answer": "synthetic", "isolation": "separate harness service",
                "agent_id": recipe["agent"]["id"], "model_id": recipe["model"]["id"],
                "generation": recipe["generation"]}

    monkeypatch.setattr(AdapterRunner, "run_native", execute)
    monkeypatch.setattr(PermitClient, "configured", lambda harness, token: verifier)
    with patch.dict(os.environ, {"SOVITE_HARNESS_TOKEN": "synthetic-only-harness-token-000000",
                                 "SOVITE_BUNDLE_PATH": str(tmp_path / "fenced.yaml"),
                                 "SOVITE_HARNESS_STATE_PATH": str(tmp_path / "ledger")}, clear=True):
        app = harness_api.create_app()
        job = platform.submit("native-code-review", "private β", "operations", "e2e", input_class="C2")
        worker = Worker(platform, AdapterRunner(httpx.ASGITransport(app=app)))
        assert asyncio.run(worker.run_once())
    row = platform.get_job(job.id)
    assert dispatched == [job.id]
    if interrupt:
        assert (row.status, row.error_code, row.artifact_key) == ("blocked", "execution_uncertain", None)
    else:
        assert row.status == "completed" and row.artifact_sha256
