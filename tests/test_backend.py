from __future__ import annotations

import asyncio
import copy
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from sovite import policy
from sovite.adapters import AdapterRunner, RuntimeFailure
from sovite.api import create_app
from sovite.cli import assessment
from sovite.db import AuditEvent, Job, Qualification
from sovite.qualification import initialize_keys, is_qualified, issue_qualification, verify_qualification, runtime_settings_fingerprint
from sovite.service import Platform, PlatformError
from sovite.settings import Settings
from sovite.worker import Worker, healthy_worker_count


ROOT = Path(__file__).resolve().parents[1]
OPERATOR = "operator-test-token-0000000000000000"
CALLER = "caller-test-token-00000000000000000"
OTHER = "other-caller-test-token-00000000000"


@pytest.fixture
def setup(tmp_path):
    bundle, _ = policy.load_bundle(ROOT / "config/platform.local.yaml")
    config_path = tmp_path / "bundle.yaml"
    config_path.write_text(yaml.safe_dump(bundle))
    settings = Settings(database_url=f"sqlite:///{tmp_path}/control.db", bundle_path=str(config_path), artifact_path=str(tmp_path / "artifacts"), operator_token=OPERATOR, caller_tokens={"cloud-codex": CALLER, "operations": OTHER}, public_origin="http://testserver", secure_cookies=False, require_qualification=False, qualification_private_key=str(tmp_path / "private.pem"), qualification_public_keys=[str(tmp_path / "public.pem")])
    platform = Platform(settings)
    platform.db.migrate()
    platform.initialize()
    return settings, platform, bundle


def bearer(token):
    return {"Authorization": "Bearer " + token}


def rpc(client, name, arguments, token=CALLER):
    return client.post("/mcp", headers=bearer(token), json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}})


def test_receipt_never_contains_private_content_and_artifact_requires_operator(setup):
    settings, platform, _ = setup
    canary = "SECRET-CANARY-DO-NOT-RELEASE"
    with TestClient(create_app(settings, platform)) as client:
        response = rpc(client, "begin_task", {"grant_id": "incident-forensics", "task": canary, "idempotency_key": "r1"})
        assert response.status_code == 200
        public = response.json()["result"]["structuredContent"]
        assert set(public) == {"receipt", "status"}
        assert public["status"] == "pending" and canary not in response.text
        asyncio.run(Worker(platform).run_once())
        status = rpc(client, "task_status", {"receipt": public["receipt"]})
        assert status.json()["result"]["structuredContent"]["status"] == "available"
        assert canary not in status.text
        outsider = rpc(client, "task_status", {"receipt": public["receipt"]}, token=OTHER)
        assert outsider.json()["result"]["isError"] is True
        assert client.get("/api/jobs", headers=bearer(CALLER)).status_code == 403
        jobs = client.get("/api/jobs", headers=bearer(OPERATOR)).json()["items"]
        artifact = client.get(f"/api/jobs/{jobs[0]['id']}/artifact", headers=bearer(OPERATOR))
        assert artifact.status_code == 200 and canary in artifact.text
        assert client.get(f"/api/jobs/{jobs[0]['id']}/artifact", headers=bearer(CALLER)).status_code == 403
        assert client.get("/api/audit", headers=bearer(OPERATOR)).json()["verification"]["valid"]
        assert canary not in client.get("/api/audit", headers=bearer(OPERATOR)).text


def test_rpc_surface_rejects_result_fetch_and_unknown_fields(setup):
    settings, platform, _ = setup
    with TestClient(create_app(settings, platform)) as client:
        for method in ("tasks/get", "resources/read", "sampling/createMessage", "evil/notify"):
            response = client.post("/mcp", headers=bearer(CALLER), json={"jsonrpc": "2.0", "id": 1, "method": method, "params": {"sensitive": "PAYLOAD"}})
            assert response.json()["error"]["code"] == -32601
            assert "PAYLOAD" not in response.text
        extra = rpc(client, "begin_task", {"grant_id": "incident-forensics", "task": "test", "idempotency_key": "key", "model": "unapproved-cloud"})
        assert extra.json()["error"]["code"] == -32602
        assert rpc(client, "begin_task", {}, token=OPERATOR).status_code == 403
        assert client.get("/mcp", headers=bearer(CALLER)).status_code == 405


def test_idempotency_scoped_to_caller_and_conflict_detected(setup):
    _, platform, _ = setup
    first = platform.submit("incident-forensics", "first", "cloud-codex", "same")
    assert platform.submit("incident-forensics", "first", "cloud-codex", "same").id == first.id
    with pytest.raises(PlatformError, match="different request"):
        platform.submit("incident-forensics", "different", "cloud-codex", "same")
    assert platform.submit("incident-forensics", "first", "operations", "same").id != first.id
    with pytest.raises(PlatformError):
        platform.submit("incident-forensics", "task", "operator", "faked-operator")
    assert platform.submit("incident-forensics", "task", "operator", "real-operator", is_operator=True)


def test_cookie_auth_requires_same_origin_mutations_and_no_local_storage_token(setup):
    settings, platform, _ = setup
    with TestClient(create_app(settings, platform)) as client:
        signed = client.post("/api/auth/session", json={"token": OPERATOR})
        assert signed.status_code == 200
        assert "httponly" in signed.headers["set-cookie"].lower()
        assert "samesite=strict" in signed.headers["set-cookie"].lower()
        assert client.get("/api/overview").status_code == 200
        assert client.post("/api/jobs", json={"grant_id": "incident-forensics", "task": "hello"}).status_code == 403
        assert client.post("/api/jobs", headers={"Origin": "https://evil.example"}, json={"grant_id": "incident-forensics", "task": "hello"}).status_code == 403
        assert client.post("/api/jobs", headers={"Origin": "http://testserver"}, json={"grant_id": "incident-forensics", "task": "hello"}).status_code == 201
        assert client.delete("/api/auth/session", headers={"Origin": "http://testserver"}).status_code == 200
        assert client.get("/api/overview").status_code == 401


def test_revocation_between_artifact_commit_and_release_is_fail_closed(setup):
    _, platform, _ = setup
    job = platform.submit("incident-forensics", "private", "cloud-codex", "r")
    worker = Worker(platform)
    claimed = worker.claim()
    assert claimed.id == job.id
    artifact = platform.store.put(job.id, {"answer": "PRIVATE"})
    platform.inhibit(job.grant_id, "Operator revocation during execution")
    worker.finish(job.id, artifact=artifact)
    row = platform.get_job(job.id)
    assert row.status == "blocked" and row.public_projection is None
    assert row.artifact_key is not None
    assert platform.public_status(job.receipt, job.caller)["status"] == "unavailable"
    with pytest.raises(PlatformError):
        platform.submit(job.grant_id, "again", job.caller, "new")


def test_configuration_change_blocks_existing_jobs_and_does_not_clear_inhibit(setup):
    settings, platform, bundle = setup
    first = platform.submit("incident-forensics", "private", "cloud-codex", "r")
    platform.inhibit("change-assessment", "Persistent operational inhibit")
    bundle["metadata"]["version"] = "2"
    Path(settings.bundle_path).write_text(yaml.safe_dump(bundle))
    platform.reload(settings.bundle_path)
    assert platform.get_job(first.id).status == "blocked"
    assert platform.public_status(first.receipt, first.caller)["status"] == "unavailable"
    with pytest.raises(PlatformError) as denied:
        platform.submit("change-assessment", "x", "operations", "r2", input_class="C2")
    assert denied.value.code == "grant_inhibited"


def test_signed_qualification_tampering_and_trust_are_checked(setup):
    settings, platform, bundle = setup
    settings.require_qualification = True
    with pytest.raises(PlatformError):
        platform.submit("incident-forensics", "private", "cloud-codex", "before")
    initialize_keys(settings)
    generation = platform.active()[1]
    evidence = {"generation": generation, "profile": "local", "scope": "Test fixture only", "checks": [{"name": "receipt-boundary", "status": "passed"}]}
    row = issue_qualification(platform.db, settings, generation, "local", evidence)
    assert verify_qualification(row, settings)
    assert platform.submit("incident-forensics", "private", "cloud-codex", "after")
    with platform.db.sessions.begin() as session:
        changed = session.get(Qualification, row.id)
        changed.issuer = "different-issuer"
    with platform.db.sessions() as session:
        assert not verify_qualification(session.get(Qualification, row.id), settings)
        assert not is_qualified(session, settings, generation, "local")



def test_metrics_report_qualification_expiry_without_identifiers(setup):
    settings, platform, _ = setup
    settings.require_qualification = True
    with TestClient(create_app(settings, platform)) as client:
        def metrics():
            response = client.get("/metrics")
            assert response.status_code == 200 and response.headers["content-type"].startswith("text/plain")
            return response.text, {line.split()[0]: float(line.split()[1]) for line in response.text.splitlines() if not line.startswith("#")}
        _, values = metrics()
        assert values["sovite_qualification_required"] == 1 and values["sovite_qualified"] == 0 and values["sovite_qualification_expiry_timestamp_seconds"] == 0
        initialize_keys(settings)
        generation = platform.active()[1]
        evidence = {"generation": generation, "profile": "local", "scope": "Test fixture only", "checks": [{"name": "receipt-boundary", "status": "passed"}]}
        short = issue_qualification(platform.db, settings, generation, "local", evidence, valid_days=1)
        long = issue_qualification(platform.db, settings, generation, "local", evidence, valid_days=7)
        text, values = metrics()
        assert values["sovite_qualified"] == 1 and values["sovite_qualification_expiry_timestamp_seconds"] == int(long.expires_at)
        assert generation.split(":")[-1] not in text and long.id not in text and short.id not in text
        with platform.db.sessions.begin() as session:
            session.get(Qualification, long.id).issuer = "different-issuer"
        # A row that no longer verifies does not count; the next valid one does.
        _, values = metrics()
        assert values["sovite_qualified"] == 1 and values["sovite_qualification_expiry_timestamp_seconds"] == int(short.expires_at)

def runtime_bundle(settings, platform, bundle, *, tools=False, readonly=True):
    bundle["models"][0] = {"id": "assessment-model", "adapter": "ollama", "model": "test-model", "endpoint": "http://localhost:11434", "destination": "private-runtime", "parameters": {}}
    bundle["harnesses"][0]["kind"] = "tool-agent"
    if tools:
        bundle["tools"] = [{"id": "cluster", "kind": "http-json", "endpoint": "http://localhost:9000/tool", "input_class": "C3", "output_class": "C3", "destination": "private-runtime", "allowed_operations": ["inspect"], "read_only": readonly}]
        # Only the C3 agent may use the C3 tool; the second agent remains tool-free.
        bundle["agents"][0]["tools"] = ["cluster"]
    Path(settings.bundle_path).write_text(yaml.safe_dump(bundle))
    platform.reload(settings.bundle_path)


def test_ollama_outage_queues_without_changing_model_or_endpoint(setup):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle)
    seen = []
    def handler(request):
        seen.append((str(request.url), json.loads(request.content)["model"]))
        if len(seen) == 1:
            raise httpx.ConnectError("sensitive upstream diagnostic", request=request)
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "private model answer"}})
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    worker = Worker(platform, AdapterRunner(httpx.MockTransport(handler)))
    asyncio.run(worker.run_once())
    assert platform.get_job(job.id).status == "retry_wait"
    with platform.db.sessions.begin() as session:
        session.get(Job, job.id).next_attempt_at = 0
    asyncio.run(worker.run_once())
    assert platform.get_job(job.id).status == "completed"
    assert seen == [("http://localhost:11434/api/chat", "test-model")] * 2


def test_mutating_tool_failure_never_replays_whole_agent(setup):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle, tools=True, readonly=False)
    calls = []
    def handler(request):
        calls.append(str(request.url))
        if request.url.port == 11434:
            return httpx.Response(200, json={"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "cluster", "arguments": {"operation": "inspect", "arguments": {}}}}]}})
        return httpx.Response(503, json={"private_error": "may have committed"})
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    worker = Worker(platform, AdapterRunner(httpx.MockTransport(handler)))
    asyncio.run(worker.run_once())
    assert platform.get_job(job.id).status == "blocked"
    assert platform.get_job(job.id).error_code == "execution_uncertain"
    assert asyncio.run(worker.run_once()) is False
    assert len(calls) == 2


def test_malformed_tool_call_is_not_executed_and_model_can_correct_it(setup):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle, tools=True, readonly=True)
    chats, tool_requests = [], []
    def handler(request):
        if request.url.port != 11434:
            tool_requests.append(json.loads(request.content))
            return httpx.Response(200, json={"pods": 1})
        chats.append(json.loads(request.content)["messages"])
        if len(chats) == 1:
            call = {"operation": "inspect", "namespace": "elsewhere"}
        elif len(chats) == 2:
            call = {"operation": "inspect", "arguments": {}}
        else:
            return httpx.Response(200, json={"message": {"role": "assistant", "content": "one pod"}})
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "cluster", "arguments": call}}]}})
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    asyncio.run(Worker(platform, AdapterRunner(httpx.MockTransport(handler))).run_once())
    assert platform.get_job(job.id).status == "completed"
    assert json.loads(chats[1][-1]["content"])["error"] == "invalid_tool_arguments"
    assert tool_requests == [{"operation": "inspect", "arguments": {}}]


def test_kubernetes_read_arguments_are_correctable_not_fatal(setup, monkeypatch):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle)
    bundle["tools"] = [{"id": "kube", "kind": "kubernetes-read", "endpoint": "http://localhost:6443", "namespace": "sovite", "input_class": "C3", "output_class": "C3",
                        "destination": "private-runtime", "allowed_operations": ["list-pods"], "read_only": True, "api_key_env": "TEST_KUBE_TOKEN"}]
    bundle["agents"][0]["tools"] = ["kube"]
    Path(settings.bundle_path).write_text(yaml.safe_dump(bundle))
    platform.reload(settings.bundle_path)
    monkeypatch.setenv("TEST_KUBE_TOKEN", "t")
    chats, api = [], []
    def handler(request):
        if request.url.port == 6443:
            api.append(request.url.path)
            return httpx.Response(200, json={"items": [{"metadata": {"name": "sovite-worker-1"}}]})
        body = json.loads(request.content)
        chats.append(body)
        call = [{"operation": "list-pods", "arguments": {"namespace": "sovite"}}, {"operation": "list-pods", "arguments": {}}]
        if len(chats) <= 2:
            return httpx.Response(200, json={"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "kube", "arguments": call[len(chats) - 1]}}]}})
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "sovite-worker-1"}})
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    asyncio.run(Worker(platform, AdapterRunner(httpx.MockTransport(handler))).run_once())
    assert platform.get_job(job.id).status == "completed", platform.get_job(job.id).error_code
    schema = chats[0]["tools"][0]["function"]["parameters"]["properties"]["arguments"]
    assert schema["maxProperties"] == 0
    assert json.loads(chats[1]["messages"][-1]["content"])["error"] == "invalid_tool_arguments"
    assert api == ["/api/v1/namespaces/sovite/pods"]


def test_concurrent_workers_cannot_claim_same_task(setup):
    _, platform, _ = setup
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    workers = [Worker(platform), Worker(platform)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda worker: worker.claim(), workers))
    assert sum(row is not None for row in results) == 1
    assert next(row for row in results if row).id == job.id


def test_compute_pool_binding_and_late_lease_holder_cannot_publish(setup):
    settings, platform, _ = setup
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    wrong = Platform(replace(settings, compute_id="different-pool"))
    assert Worker(wrong).claim() is None
    worker = Worker(platform)
    assert worker.claim().id == job.id
    with platform.db.sessions.begin() as session:
        session.get(Job, job.id).lease_until = time.time() - 1
    second = Worker(platform)
    assert second.claim().id == job.id
    worker.finish(job.id, artifact=platform.store.put(job.id, {"answer": "stale"}))
    assert platform.get_job(job.id).public_projection is None
    second.finish(job.id, artifact=platform.store.put(job.id, {"answer": "current"}))
    assert platform.get_job(job.id).status == "completed"


def test_model_digest_mismatch_prevents_inference():
    seen = []
    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"models": [{"name": "test-model", "digest": "b" * 64}]})
    runner = AdapterRunner(httpx.MockTransport(handler))
    model = {"adapter": "ollama", "model": "test-model", "endpoint": "http://localhost:11434", "digest": "sha256:" + "a" * 64}
    with pytest.raises(RuntimeFailure) as failure:
        asyncio.run(runner.verify_model_identity(model, True))
    assert failure.value.code == "model_identity_mismatch"
    assert seen == ["http://localhost:11434/api/tags"]


def test_pinned_model_trust_replaces_system_roots_in_both_adapters(monkeypatch, tmp_path):
    import ssl
    import subprocess
    from sovite import adapters
    model = {"id": "remote", "adapter": "openai-compatible", "wire_api": "responses", "model": "m",
             "endpoint": "https://192.0.2.20:8021/v1", "tls_trust": "model-host"}
    monkeypatch.setenv("SOVITE_MODEL_TRUST_DIR", str(tmp_path))
    with pytest.raises(RuntimeFailure) as failure:
        adapters.model_verify(model)
    assert failure.value.code == "model_trust_missing"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                    "-subj", "/CN=t", "-keyout", str(tmp_path / "k.pem"), "-out", str(tmp_path / "model-host.pem")], check=True, capture_output=True)
    context = adapters.model_verify(model)
    assert isinstance(context, ssl.SSLContext) and len(context.get_ca_certs()) == 1
    assert adapters.model_verify({"id": "plain"}) is True
    seen = {}
    async def fake_exec(*command, env, **kwargs):
        seen.update(env)
        raise FileNotFoundError
    monkeypatch.setattr(adapters.asyncio, "create_subprocess_exec", fake_exec)
    recipe = {"harness": {}, "model": model, "agent": {"id": "a"}, "generation": "g", "mode": "development"}
    with pytest.raises(RuntimeFailure, match="native_runtime_unavailable"):
        asyncio.run(AdapterRunner().native_codex(recipe, "task", "job"))
    assert seen["CODEX_CA_CERTIFICATE"] == str(tmp_path / "model-host.pem")
    # Codex will not install its sandbox helpers under TMPDIR, so a home root keeps HOME outside it.
    (tmp_path / "homes").mkdir()
    monkeypatch.setenv("SOVITE_NATIVE_HOME_ROOT", str(tmp_path / "homes"))
    with pytest.raises(RuntimeFailure, match="native_runtime_unavailable"):
        asyncio.run(AdapterRunner().native_codex(recipe, "task", "job"))
    assert seen["HOME"].startswith(str(tmp_path / "homes")) and not seen["HOME"].startswith(seen["TMPDIR"])
    assert list((tmp_path / "homes").iterdir()) == []


def test_audit_and_artifact_tampering_are_detected(setup):
    _, platform, _ = setup
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    asyncio.run(Worker(platform).run_once())
    row = platform.get_job(job.id)
    Path(platform.settings.artifact_path, row.artifact_key).write_text('{"tampered":true}')
    with pytest.raises(ValueError, match="digest mismatch"):
        platform.store.get(row.artifact_key, row.artifact_sha256)
    with platform.db.sessions.begin() as session:
        event = session.get(AuditEvent, 1)
        event.detail = {"modified": True}
    assert platform.db.verify_audit()["valid"] is False


def test_builtin_assessment_runs_and_explicitly_limits_its_evidence(setup, tmp_path):
    settings, _, _ = setup
    evidence = asyncio.run(assessment(settings, str(tmp_path / "evidence.json")))
    assert evidence["evidence_kind"] == "synthetic-integration"
    assert "Does not assess" in evidence["scope"]
    assert all(check["status"] == "passed" for check in evidence["checks"])


def test_authorization_checked_again_before_tool_call(setup):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle, tools=True)
    calls = []
    def handler(request):
        calls.append(str(request.url))
        platform.inhibit("incident-forensics", "Revoke after model reasoning before tool call")
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "cluster", "arguments": {"operation": "inspect", "arguments": {}}}}]}})
    job = platform.submit("incident-forensics", "task", "cloud-codex", "r")
    asyncio.run(Worker(platform, AdapterRunner(httpx.MockTransport(handler))).run_once())
    assert len(calls) == 1
    assert platform.get_job(job.id).status == "blocked"


def test_enforced_mode_rejects_disabled_gate_and_synthetic_evidence(setup):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle)
    bundle["mode"] = "enforced"
    bundle["models"][0]["digest"] = "sha256:" + "a" * 64
    bundle["harnesses"][0]["digest"] = "sha256:" + "b" * 64
    Path(settings.bundle_path).write_text(yaml.safe_dump(bundle))
    with pytest.raises(PlatformError) as no_bypass:
        platform.reload(settings.bundle_path)
    assert no_bypass.value.code == "qualification_cannot_be_disabled"
    settings.require_qualification = True
    generation = platform.reload(settings.bundle_path)
    initialize_keys(settings)
    evidence = {"generation": generation, "runtime_binding": runtime_settings_fingerprint(settings), "profile": "local", "scope": "Mechanism test fixture; not real deployment evidence", "evidence_kind": "synthetic-integration", "checks": [{"name": "receipt-boundary", "status": "passed"}]}
    issue_qualification(platform.db, settings, generation, "local", evidence)
    with platform.db.sessions() as session:
        assert not is_qualified(session, settings, generation, "local")
    with pytest.raises(PlatformError):
        Platform(replace(settings, require_qualification=False)).initialize()


def native_test_app(monkeypatch, tmp_path):
    from sovite.harness_api import create_app as create_harness
    monkeypatch.setenv("SOVITE_BUNDLE_PATH", str(ROOT / "config/platform.ollama.yaml"))
    monkeypatch.setenv("SOVITE_HARNESS_AGENT_ID", "code-review")
    monkeypatch.setenv("SOVITE_HARNESS_TOKEN", CALLER)
    monkeypatch.setenv("SOVITE_HARNESS_STATE_PATH", str(tmp_path / "native"))
    generation = policy.load_bundle(ROOT / "config/platform.ollama.yaml")[1]
    return create_harness(), generation


def test_native_service_fixed_binding_and_durable_idempotency(monkeypatch, tmp_path):
    executions = []
    async def fake_native(self, recipe, task, job_id, *, isolated=False):
        executions.append((task, job_id, isolated))
        return {"answer": "PRIVATE NATIVE RESULT"}
    monkeypatch.setattr(AdapterRunner, "native_codex", fake_native)
    app, generation = native_test_app(monkeypatch, tmp_path)
    body = {"task_id": "fixed-task", "agent_id": "code-review", "configuration_revision": generation, "input": {"task": "inspect repository"}}
    headers = {**bearer(CALLER), "Idempotency-Key": "fixed-task"}
    with TestClient(app) as client:
        assert client.post("/run", json=body).status_code == 401
        wrong = copy.deepcopy(body)
        wrong["input"]["endpoint"] = "http://unapproved.example"
        assert client.post("/run", headers=headers, json=wrong).status_code == 422
        first = client.post("/run", headers=headers, json=body)
        second = client.post("/run", headers=headers, json=body)
        assert first.status_code == second.status_code == 200
        assert first.json() == second.json() == {"answer": "PRIVATE NATIVE RESULT"}
        assert executions == [("inspect repository", "fixed-task", True)]
    restarted, _ = native_test_app(monkeypatch, tmp_path)
    with TestClient(restarted) as client:
        assert client.post("/run", headers=headers, json=body).status_code == 200
    assert len(executions) == 1


@pytest.mark.parametrize("failure", ["protocol", "capture", "cancel"])
def test_native_receipt_uncertainty_remains_nonreplayable(monkeypatch, tmp_path, setup, failure):
    import sqlite3
    from sovite.native_event_receipt import CLI_VERSION

    invokes = []
    async def fake_identity(self, *args, **kwargs):
        return {}
    async def fake_process(self, command, *, cwd, env, prompt):
        if command[-1] == "--version":
            return CLI_VERSION.encode() + b"\n"
        invokes.append("launched")
        if failure == "capture":
            raise RuntimeFailure("native_result_too_large")
        if failure == "cancel":
            raise asyncio.CancelledError
        Path(command[command.index("--output-last-message") + 1]).write_text("synthetic answer")
        return b"invalid-json\n"
    monkeypatch.setattr(AdapterRunner, "verify_model_identity", fake_identity)
    monkeypatch.setattr(AdapterRunner, "native_process", fake_process)
    app, generation = native_test_app(monkeypatch, tmp_path)
    control_recipe = {"harness": {"kind": "agent-http", "capabilities": ["native-codex"],
        "idempotent": True, "endpoint": "http://native-harness:8090/run", "api_key_env": "SOVITE_HARNESS_TOKEN"},
        "model": {"id": "native-reasoner", "adapter": "openai-compatible", "wire_api": "responses"},
        "agent": {"id": "code-review"}, "generation": generation, "grant": {"timeout_seconds": 30}}
    _, platform, _ = setup
    job = platform.submit("incident-forensics", "task", "cloud-codex", "native-receipt-uncertainty")
    native_client = AdapterRunner(httpx.ASGITransport(app=app))

    class BoundHarness:
        authorization_check = None
        async def run(self, resolved, task, job_id):
            return await native_client.agent_http(control_recipe, task, job_id)

    asyncio.run(Worker(platform, BoundHarness()).run_once())
    row = platform.get_job(job.id)
    assert (row.status, row.error_code, row.attempts) == ("blocked", "execution_uncertain", 1)
    assert Worker(platform).claim() is None
    with sqlite3.connect(tmp_path / "native" / "tasks.sqlite3") as ledger:
        assert ledger.execute("SELECT state,code,result FROM tasks").fetchall() == [
            ("uncertain", "execution_uncertain", None)]
    # Explicit same bound call after restart is still uncertainty, not a rerun
    # or a generic failed/rejected control result, even with idempotent=true.
    restarted, _ = native_test_app(monkeypatch, tmp_path)
    with pytest.raises(RuntimeFailure) as refused:
        asyncio.run(AdapterRunner(httpx.ASGITransport(app=restarted)).agent_http(control_recipe, "task", job.id))
    assert (refused.value.code, refused.value.retryable) == ("external_execution_uncertain", False)
    assert invokes == ["launched"]


@pytest.mark.parametrize("interrupt", ["cancel", "revoke", "deadline", "shutdown", "predispatch_cancel"])
def test_actual_worker_native_dispatch_interruptions_are_uncertain(monkeypatch, tmp_path, setup, interrupt):
    import sqlite3
    from sovite.native_event_receipt import CLI_VERSION

    settings, platform, _ = setup
    # Use the actual matching fixed native bundle for both control and harness.
    platform.reload(str(ROOT / "config/platform.ollama.yaml"))
    settings.lease_seconds = 1
    if interrupt == "deadline":
        settings.job_timeout_seconds = 1
    app, _ = native_test_app(monkeypatch, tmp_path)
    invoked = []
    async def fake_identity(self, *args, **kwargs):
        return {}
    async def scenario():
        entered = asyncio.Event()
        async def fake_process(self, command, *, cwd, env, prompt):
            if command[-1] == "--version":
                return CLI_VERSION.encode() + b"\n"
            invoked.append("dispatched")
            entered.set()
            await asyncio.Event().wait()
        monkeypatch.setattr(AdapterRunner, "verify_model_identity", fake_identity)
        monkeypatch.setattr(AdapterRunner, "native_process", fake_process)
        # create_app constructs AdapterRunner once; class patch applies to it.
        job = platform.submit("native-code-review", "task", "cloud-codex", interrupt, input_class="C0")
        worker = Worker(platform, AdapterRunner(httpx.ASGITransport(app=app)))
        claimed = worker.claim()
        assert claimed.id == job.id
        if interrupt == "predispatch_cancel":
            platform.cancel(job.id)
        operation = asyncio.create_task(worker.execute(claimed))
        if interrupt != "predispatch_cancel":
            await asyncio.wait_for(entered.wait(), 2)
            if interrupt == "cancel":
                platform.cancel(job.id)
            elif interrupt == "revoke":
                platform.inhibit("native-code-review", "synthetic revocation during dispatch")
            elif interrupt == "shutdown":
                worker.stop.set()
        await asyncio.wait_for(operation, 5)
        # If deadline/fence is already expired, only fenced owner recovery
        # can finalize. Recovery must not treat cancel_requested as known.
        Worker(platform).recover_expired()
        row = platform.get_job(job.id)
        if interrupt == "predispatch_cancel":
            assert (row.status, row.error_code) == ("cancelled", "cancelled")
            assert not invoked
        else:
            assert (row.status, row.error_code, row.attempts) == ("blocked", "execution_uncertain", 1)
            assert not row.released_at and invoked == ["dispatched"]
        assert Worker(platform).claim() is None
        with sqlite3.connect(tmp_path / "native" / "tasks.sqlite3") as ledger:
            assert ledger.execute("SELECT state,code,result FROM tasks").fetchall() == (
                [] if interrupt == "predispatch_cancel" else [("uncertain", "execution_uncertain", None)])
    asyncio.run(scenario())


@pytest.mark.parametrize("case", ["409", "502", "200-json", "200-list", "200-size", "disconnect"])
@pytest.mark.parametrize("idempotent", [False, True])
def test_native_dispatched_transport_result_failures_never_retry(case, idempotent):
    def response(request):
        if case == "disconnect":
            raise httpx.RemoteProtocolError("synthetic disconnect", request=request)
        if case in {"409", "502", "200-json"}:
            return httpx.Response(200 if case == "200-json" else int(case), content=b'{"code":')
        if case == "200-list":
            return httpx.Response(200, json=[])
        return httpx.Response(200, content=b"x" * (4 * 1024 * 1024 + 1))
    recipe = {"harness": {"kind": "agent-http", "capabilities": ["native-codex"],
        "idempotent": idempotent, "endpoint": "http://test.invalid/run"},
        "model": {"id": "native-reasoner", "adapter": "openai-compatible", "wire_api": "responses"},
        "agent": {"id": "code-review"}, "generation": "fixture", "grant": {"timeout_seconds": 30}}
    runner = AdapterRunner(httpx.MockTransport(response))
    with pytest.raises(RuntimeFailure) as outcome:
        asyncio.run(runner.agent_http(recipe, "task", "job"))
    assert (outcome.value.code, outcome.value.retryable) == ("external_execution_uncertain", False)


@pytest.mark.parametrize("status,code,retryable", [(409, "upstream_rejected", False), (502, "upstream_unavailable", True)])
def test_other_idempotent_http_harness_retains_existing_transport_policy(status, code, retryable):
    recipe = {"harness": {"kind": "agent-http", "idempotent": True, "endpoint": "http://test.invalid/run"},
        "agent": {"id": "generic"}, "generation": "fixture", "grant": {"timeout_seconds": 30}}
    runner = AdapterRunner(httpx.MockTransport(lambda request: httpx.Response(status, content=b"invalid")))
    with pytest.raises(RuntimeFailure) as outcome:
        asyncio.run(runner.agent_http(recipe, "task", "job"))
    assert (outcome.value.code, outcome.value.retryable) == (code, retryable)


@pytest.mark.parametrize("profile", ["subscription", "chat", "repository"])
def test_other_native_profiles_keep_existing_retry_boundary(profile):
    from sovite.lease_service import replay_safe
    recipe = {"harness": {"kind": "agent-http", "capabilities": ["native-codex"], "idempotent": True,
        "endpoint": "http://test.invalid/run"}, "agent": {"id": "code-review"},
        "model": {"id": "native-reasoner", "adapter": "openai-compatible", "wire_api": "responses"},
        "generation": "fixture", "grant": {"timeout_seconds": 30}}
    if profile == "subscription":
        recipe["model"]["adapter"] = "codex-subscription"
    elif profile == "chat":
        recipe["model"]["wire_api"] = "chat"
    else:
        recipe["repository_run"] = {}
    assert not policy.native_codex_responses_external(recipe)
    assert replay_safe(recipe) == (profile != "repository")
    runner = AdapterRunner(httpx.MockTransport(lambda req: httpx.Response(502, content=b"opaque")))
    with pytest.raises(RuntimeFailure) as outcome:
        asyncio.run(runner.agent_http(recipe, "task", "job"))
    assert (outcome.value.code, outcome.value.retryable) == ("upstream_unavailable", True)


@pytest.mark.parametrize("defect", [None, "empty", "uncertain", "kind", "agent_id", "model_id",
    "generation", "isolation", "blank", "nonstring", "extra", "surrogate", "missing", "duplicate", "utf16"])
def test_native_success_envelope_exact_binding(defect):
    recipe = {"harness": {"kind": "agent-http", "capabilities": ["native-codex"], "idempotent": True,
        "endpoint": "http://test.invalid/run"}, "agent": {"id": "code-review"},
        "model": {"id": "native-reasoner", "adapter": "openai-compatible", "wire_api": "responses"},
        "generation": "fixture", "grant": {"timeout_seconds": 30}}
    assert policy.native_codex_responses_external(recipe)
    result = {"kind": "native-codex-result", "agent_id": "code-review", "model_id": "native-reasoner",
        "generation": "fixture", "isolation": "separate harness service", "answer": "Synthetic result"}
    if defect == "empty":
        result = {}
    elif defect == "uncertain":
        result = {"code": "execution_uncertain"}
    elif defect == "blank":
        result["answer"] = "   "
    elif defect == "nonstring":
        result["answer"] = {"wrong": "shape"}
    elif defect == "extra":
        result["unexpected"] = True
    elif defect == "surrogate":
        result["answer"] = chr(0xd800)
    elif defect == "missing":
        result.pop("model_id")
    elif defect and defect not in {"duplicate", "utf16"}:
        result[defect] = "other"
    raw = json.dumps(result).encode("utf-16" if defect == "utf16" else "ascii")
    if defect == "duplicate":
        raw = b'{"kind":"wrong",' + raw[1:]
    runner = AdapterRunner(httpx.MockTransport(lambda req: httpx.Response(200, content=raw)))
    if defect is None:
        answer = asyncio.run(runner.agent_http(recipe, "task", "job"))
        assert answer == {"kind": "external-agent-result", "agent_id": "code-review",
                          "generation": "fixture", "result": result}
    else:
        with pytest.raises(RuntimeFailure) as outcome:
            asyncio.run(runner.agent_http(recipe, "task", "job"))
        assert (outcome.value.code, outcome.value.retryable) == ("external_execution_uncertain", False)


def test_concurrent_native_calls_do_not_reset_each_others_dispatch():
    async def scenario():
        entered = asyncio.Event()
        async def peer(request):
            entered.set()
            await asyncio.Event().wait()
        runner = AdapterRunner(httpx.MockTransport(peer))
        recipe = {"harness": {"kind": "agent-http", "capabilities": ["native-codex"],
            "idempotent": True, "endpoint": "http://test.invalid/run"},
            "model": {"id": "native-reasoner", "adapter": "openai-compatible", "wire_api": "responses"},
            "agent": {"id": "code-review"}, "generation": "fixture", "grant": {"timeout_seconds": 30}}
        dispatched = asyncio.create_task(runner.agent_http(recipe, "task", "one"))
        await asyncio.wait_for(entered.wait(), 2)
        incomplete = copy.deepcopy(recipe)
        incomplete["harness"].pop("endpoint")
        with pytest.raises(RuntimeFailure, match="agent_endpoint_missing"):
            await runner.agent_http(incomplete, "task", "two")
        dispatched.cancel()
        with pytest.raises(RuntimeFailure) as outcome:
            await dispatched
        assert (outcome.value.code, outcome.value.retryable) == ("external_execution_uncertain", False)
    asyncio.run(scenario())


@pytest.mark.parametrize("reason", ["cancel", "generation_superseded"])
def test_started_native_lease_loss_with_cancel_requested_remains_uncertain(setup, tmp_path, reason):
    settings, platform, _ = setup
    bundle = yaml.safe_load((ROOT / "config/platform.ollama.yaml").read_text())
    bundle["harnesses"][1]["idempotent"] = True
    path = tmp_path / "native-lease-bundle.yaml"
    path.write_text(yaml.safe_dump(bundle))
    platform.reload(str(path))
    settings.lease_seconds = 1
    job = platform.submit("native-code-review", "task", "cloud-codex", "native-worker-lost", input_class="C0")
    owner = Worker(platform)
    assert owner.claim().id == job.id
    if reason == "cancel":
        platform.cancel(job.id)
    else:
        grant = next(g for g in bundle["grants"] if g["id"] == "native-code-review")
        grant["enabled"] = False
        path.write_text(yaml.safe_dump(bundle))
        assert platform.reload(str(path)) != job.generation
        assert platform.get_job(job.id).cancel_requested is True
    # Only the lost worker could have known whether its started lease dispatched;
    # no new lease/fence or fabricated cancellation evidence may settle it.
    time.sleep(1.1)
    recovery = Worker(platform)
    recovery.recover_expired()
    row = platform.get_job(job.id)
    assert (row.status, row.error_code, row.attempts) == ("blocked", "execution_uncertain", 1)
    assert recovery.claim() is None


@pytest.mark.parametrize("shape", [None, "scalar", [], {"harness": None}, {"model": "scalar"},
    {"harness": {"kind": "agent-http", "capabilities": ["native-codex", "native-claude"]},
     "model": {"adapter": "openai-compatible", "wire_api": "responses"}},
    {"harness": {"kind": "agent-http", "capabilities": [{"bad": "shape"}]},
     "model": {"adapter": "openai-compatible", "wire_api": "responses"}}])
def test_native_profile_recognition_is_total_on_malformed_stored_values(shape):
    assert policy.native_codex_responses_external(shape) is False


@pytest.mark.parametrize("malformed", ["idempotent", "grant", "tools", "model_id", "historical_generation"])
def test_schema6_malformed_recognized_native_owner_held_later_valid_owner_recovers(setup, tmp_path, malformed):
    from sovite.db import WorkerExecutionLease

    settings, platform, _ = setup
    bundle = yaml.safe_load((ROOT / "config/platform.ollama.yaml").read_text())
    bundle["harnesses"][1]["idempotent"] = True
    bundle["models"][1]["max_concurrency"] = 2
    path = tmp_path / "schema6-malformed-native.yaml"
    path.write_text(yaml.safe_dump(bundle))
    platform.reload(str(path))
    job = platform.submit("native-code-review", "task", "cloud-codex", "malformed-owner", input_class="C0")
    owner = Worker(platform)
    first = owner.claim()
    assert first.id == job.id
    later = platform.submit("native-code-review", "task", "cloud-codex", "later-valid", input_class="C0")
    later_owner = Worker(platform)
    second = later_owner.claim()
    assert second.id == later.id
    platform.cancel(job.id)
    expiry = time.time() - 1
    with platform.db.sessions.begin() as session:
        row = session.get(Job, job.id)
        resolved = copy.deepcopy(row.resolved)
        if malformed == "grant":
            resolved["grant"] = None
        elif malformed == "idempotent":
            resolved["harness"]["idempotent"] = "truthy"
        elif malformed == "tools":
            resolved["tools"] = "scalar"
        elif malformed == "model_id":
            resolved["model"]["id"] = "other-model"
        else:
            unavailable = "sha256:" + "0" * 64
            row.generation = resolved["generation"] = unavailable
            session.get(WorkerExecutionLease, job.id).generation = unavailable
        row.resolved = resolved
        for job_id in (job.id, later.id):
            candidate = session.get(Job, job_id)
            lease = session.get(WorkerExecutionLease, job_id)
            assert lease.phase == "started"
            candidate.lease_until = lease.lease_until = expiry
            candidate.updated_at = lease.updated_at = expiry
    recovery = Worker(platform)
    recovery.recover_expired()
    # A stale owner may not fabricate a successful result for either expired
    # row, including the one held because its historical proof is invalid.
    owner.finish(job.id, artifact=("synthetic", "0" * 64), fence=first.execution_fence)
    later_owner.finish(later.id, artifact=("synthetic", "0" * 64), fence=second.execution_fence)
    with platform.db.sessions() as session:
        row = session.get(Job, job.id)
        lease = session.get(WorkerExecutionLease, job.id)
        assert (row.status, row.lease_until, row.resolved) == ("running", expiry, resolved)
        assert (lease.phase, lease.fence, lease.lease_until) == ("started", first.execution_fence, expiry)
        assert row.artifact_key is None and row.released_at is None
        valid = session.get(Job, later.id)
        assert (valid.status, valid.error_code) == ("blocked", "execution_uncertain")
        assert valid.artifact_key is None and valid.released_at is None
        assert session.get(WorkerExecutionLease, later.id).phase == "finished"


@pytest.mark.parametrize("malformed", ["harness", "model"])
def test_schema6_reserved_malformed_shape_retains_legacy_prestart_recovery(setup, tmp_path, malformed):
    # Scope is only removing the new native classifier crash on this old path.
    # The legacy pre-start requeue behaviour is explicitly not a whole-recipe
    # validation, and no execution attempt is made here.
    import hashlib
    from sovite.lease_service import ExecutionPrincipal
    from sovite.db import WorkerExecutionLease

    settings, platform, _ = setup
    platform.reload(str(ROOT / "config/platform.ollama.yaml"))
    job = platform.submit("native-code-review", "task", "cloud-codex", "reserved-malformed", input_class="C0")
    owner = Worker(platform)
    principal = ExecutionPrincipal(settings.execution_workload_identity, settings.compute_id)
    instance = hashlib.sha256(owner.id.encode()).hexdigest()
    owner.leases.bind_trusted_worker(principal=principal, instance_id=instance)
    result = owner.leases.reserve(principal=principal, instance_id=instance, operation_id="reserved-fixture")
    assert result["state"] == "reserved" and result["job"]["job_id"] == job.id
    expiry = time.time() - 1
    with platform.db.sessions.begin() as session:
        row = session.get(Job, job.id)
        resolved = copy.deepcopy(row.resolved)
        resolved[malformed] = None
        row.resolved = resolved
        lease = session.get(WorkerExecutionLease, job.id)
        assert lease.phase == "reserved" and lease.execution_deadline is None
        row.lease_until = lease.lease_until = expiry
        row.updated_at = lease.updated_at = expiry
    Worker(platform).recover_expired()
    with platform.db.sessions() as session:
        row = session.get(Job, job.id)
        lease = session.get(WorkerExecutionLease, job.id)
        assert (row.status, row.error_code, row.resolved) == ("retry_wait", "lease_expired", resolved)
        assert row.attempts == 0 and row.artifact_key is None and row.released_at is None
        assert lease.phase == "finished"


def test_native_service_cancels_running_and_queued_execution(monkeypatch, tmp_path):
    async def scenario():
        entered = asyncio.Event()
        invoked = []
        async def fake_native(self, recipe, task, job_id, *, isolated=False):
            invoked.append(job_id)
            entered.set()
            await asyncio.Event().wait()
        monkeypatch.setattr(AdapterRunner, "native_codex", fake_native)
        app, generation = native_test_app(monkeypatch, tmp_path)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://harness") as client:
            def payload(task_id):
                return {"task_id": task_id, "agent_id": "code-review", "configuration_revision": generation, "input": {"task": "inspect"}}
            one = asyncio.create_task(client.post("/run", headers={**bearer(CALLER), "Idempotency-Key": "one"}, json=payload("one")))
            await asyncio.wait_for(entered.wait(), 2)
            two = asyncio.create_task(client.post("/run", headers={**bearer(CALLER), "Idempotency-Key": "two"}, json=payload("two")))
            await asyncio.sleep(0.02)
            for task_id in ("two", "one"):
                cancel = {key: value for key, value in payload(task_id).items() if key != "input"}
                response = await client.post("/cancel", headers=bearer(CALLER), json=cancel)
                assert response.status_code == 200
            responses = await asyncio.wait_for(asyncio.gather(one, two), 2)
            assert [response.status_code for response in responses] == [409, 409]
            assert invoked == ["one"]
    asyncio.run(scenario())


def test_qualification_runtime_binding_detects_placement_changes_but_not_secret_rotation(setup):
    settings, platform, _ = setup
    settings.require_qualification = True
    initialize_keys(settings)
    generation = platform.active()[1]
    evidence = {"generation": generation, "profile": "local", "scope": "Runtime binding mechanism fixture", "checks": [{"name": "binding", "status": "passed"}]}
    row = issue_qualification(platform.db, settings, generation, "local", evidence)
    assert verify_qualification(row, settings)
    assert not verify_qualification(row, replace(settings, public_origin="https://different.example"))
    assert not verify_qualification(row, replace(settings, artifact_path=settings.artifact_path + "-different"))
    assert verify_qualification(row, replace(settings, operator_token="rotated-operator-token-000000000000000", compute_id="second-pool"))
    postgres = replace(settings, database_url="postgresql+psycopg://worker:password-a@database:5432/control")
    rotated = replace(postgres, database_url="postgresql+psycopg://worker:password-b@database:5432/control")
    assert runtime_settings_fingerprint(postgres) == runtime_settings_fingerprint(rotated)
    changed_host = replace(postgres, database_url="postgresql+psycopg://worker:password-a@other:5432/control")
    assert runtime_settings_fingerprint(postgres) != runtime_settings_fingerprint(changed_host)
    isolated = replace(postgres, database_schema="workspace_sovite")
    assert runtime_settings_fingerprint(postgres) != runtime_settings_fingerprint(isolated)
    assert runtime_settings_fingerprint(isolated) != runtime_settings_fingerprint(replace(isolated, database_schema="other_sovite"))


def test_worker_health_requires_this_compute_pool_and_host(setup):
    settings, platform, _ = setup
    other_pool = Platform(replace(settings, compute_id="another-pool"))
    Worker(other_pool).heartbeat()
    assert healthy_worker_count(platform) == 0
    Worker(platform).heartbeat()
    assert healthy_worker_count(platform) == 1
    assert healthy_worker_count(platform, hostname="different-pod") == 0


def test_empty_model_answer_fails_and_thinking_control_is_top_level(setup):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle)
    bundle["models"][0]["parameters"]["think"] = False
    Path(settings.bundle_path).write_text(yaml.safe_dump(bundle))
    platform.reload(settings.bundle_path)
    seen = []
    def handler(request):
        payload = json.loads(request.content)
        seen.append(payload)
        return httpx.Response(200, json={"message": {"role": "assistant", "thinking": "No final answer.", "content": "  "}, "done": True, "done_reason": "stop"})
    job = platform.submit("incident-forensics", "task", "cloud-codex", "empty-result")
    asyncio.run(Worker(platform, AdapterRunner(httpx.MockTransport(handler))).run_once())
    assert seen[0]["think"] is False
    assert "think" not in seen[0]["options"]
    row = platform.get_job(job.id)
    assert row.status == "failed" and row.error_code == "model_empty_result"
    assert row.public_projection is None and row.artifact_key is None
    assert platform.public_status(row.receipt, row.caller)["status"] == "unavailable"


def test_model_concurrency_limit_lets_other_models_overtake(tmp_path):
    bundle, _ = policy.load_bundle(ROOT / "config/platform.local.yaml")
    slow = next(m for m in bundle["models"] if m["id"] == "assessment-model")
    slow["max_concurrency"] = 1
    bundle["models"].append({**copy.deepcopy(slow), "id": "fast-model", "max_concurrency": 2})
    next(a for a in bundle["agents"] if a["id"] == "change-review")["model"] = "fast-model"
    config_path = tmp_path / "bundle.yaml"
    config_path.write_text(yaml.safe_dump(bundle))
    settings = Settings(database_url=f"sqlite:///{tmp_path}/control.db", bundle_path=str(config_path), artifact_path=str(tmp_path / "artifacts"), operator_token=OPERATOR, caller_tokens={"cloud-codex": CALLER, "operations": OTHER}, public_origin="http://testserver", secure_cookies=False, require_qualification=False, qualification_private_key=str(tmp_path / "private.pem"), qualification_public_keys=[str(tmp_path / "public.pem")])
    platform = Platform(settings)
    platform.db.migrate()
    platform.initialize()
    first = platform.submit("incident-forensics", "task", "cloud-codex", "a")
    second = platform.submit("incident-forensics", "task", "cloud-codex", "b")
    other = platform.submit("change-assessment", "task", "operations", "c", input_class="C2")
    a, b, c = Worker(platform), Worker(platform), Worker(platform)
    assert a.claim().id == first.id
    assert b.claim().id == other.id  # The queued slow-model job waits; it does not block the fast lane.
    assert c.claim() is None
    a.finish(first.id, error=RuntimeFailure("upstream_unavailable"))
    assert c.claim().id == second.id


class _SlowRunner:
    authorization_check = None

    async def run(self, resolved, task, job_id):
        await asyncio.sleep(60)


def _interrupted_by_shutdown(platform, job_id):
    async def scenario():
        worker = Worker(platform, _SlowRunner())
        job = worker.claim()
        assert job.id == job_id
        execution = asyncio.create_task(worker.execute(job))
        await asyncio.sleep(0.3)
        started = time.monotonic()
        worker.stop.set()
        await asyncio.wait_for(execution, 5)
        return time.monotonic() - started
    return asyncio.run(scenario())


def test_worker_shutdown_hands_replay_safe_job_back_without_charging_an_attempt(setup):
    _, platform, _ = setup
    job = platform.submit("incident-forensics", "task", "cloud-codex", "shutdown")
    assert _interrupted_by_shutdown(platform, job.id) < 2
    row = platform.get_job(job.id)
    assert (row.status, row.error_code, row.attempts) == ("retry_wait", "worker_shutdown", 0)
    assert not row.released_at and row.lease_owner is None
    assert Worker(platform).claim().id == job.id


def test_worker_shutdown_blocks_non_replayable_job_as_uncertain(setup):
    _, platform, _ = setup
    job = platform.submit("incident-forensics", "task", "cloud-codex", "shutdown-native")
    with platform.db.sessions.begin() as session:
        row = session.get(Job, job.id)
        row.resolved = {**row.resolved, "harness": {**row.resolved["harness"], "kind": "native-codex"}}
    _interrupted_by_shutdown(platform, job.id)
    row = platform.get_job(job.id)
    assert (row.status, row.error_code) == ("blocked", "execution_uncertain")


def _disconnecting(request):
    raise httpx.RemoteProtocolError("Server disconnected without sending a response.", request=request)


def test_harness_disconnect_mid_request_is_uncertain_not_internal_error():
    recipe = {"harness": {"kind": "agent-http", "endpoint": "http://harness:8090/run"}, "agent": {"id": "code-review"}, "generation": "sha256:x", "grant": {"timeout_seconds": 30}}
    with pytest.raises(RuntimeFailure) as caught:
        asyncio.run(AdapterRunner(httpx.MockTransport(_disconnecting)).agent_http(recipe, "task", "job"))
    assert (caught.value.code, caught.value.retryable) == ("external_execution_uncertain", False)


def test_model_disconnect_mid_request_is_a_retryable_outage():
    with pytest.raises(RuntimeFailure) as caught:
        asyncio.run(AdapterRunner(httpx.MockTransport(_disconnecting)).request_json("POST", "http://model:11434/api/chat", payload={}, timeout=5))
    assert (caught.value.code, caught.value.retryable) == ("upstream_unavailable", True)


def test_external_harness_disconnect_blocks_task_for_operator(setup):
    _, platform, _ = setup
    job = platform.submit("incident-forensics", "task", "cloud-codex", "harness-lost")
    class LostHarness:
        authorization_check = None
        async def run(self, resolved, task, job_id):
            raise RuntimeFailure("external_execution_uncertain", False)
    asyncio.run(Worker(platform, LostHarness()).run_once())
    row = platform.get_job(job.id)
    assert (row.status, row.error_code, row.attempts) == ("blocked", "execution_uncertain", 1)
    assert not row.released_at and Worker(platform).claim() is None


@pytest.mark.parametrize('adapter', ['ollama', 'openai-compatible'])
def test_nonempty_truncated_model_output_never_becomes_artifact(setup, adapter):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle)
    bundle['models'][0]['adapter'] = adapter
    Path(settings.bundle_path).write_text(yaml.safe_dump(bundle))
    platform.reload(settings.bundle_path)
    def handler(request):
        message = {'role': 'assistant', 'content': 'Incomplete private handover'}
        body = {'message': message, 'done': True, 'done_reason': 'length'} if adapter == 'ollama' else {
            'choices': [{'message': message, 'finish_reason': 'length'}]}
        return httpx.Response(200, json=body)
    job = platform.submit('incident-forensics', 'task', 'cloud-codex', 'truncated')
    asyncio.run(Worker(platform, AdapterRunner(httpx.MockTransport(handler))).run_once())
    row = platform.get_job(job.id)
    assert row.status == 'failed' and row.error_code == 'model_output_truncated'
    assert row.public_projection is None and row.artifact_key is None
    assert platform.public_status(row.receipt, row.caller)['status'] == 'unavailable'


def test_complete_model_result_records_stop_reason(setup):
    settings, platform, bundle = setup
    runtime_bundle(settings, platform, bundle)
    response = {'message': {'role': 'assistant', 'content': 'Complete handover.'}, 'done': True, 'done_reason': 'stop'}
    job = platform.submit('incident-forensics', 'task', 'cloud-codex', 'complete')
    asyncio.run(Worker(platform, AdapterRunner(httpx.MockTransport(lambda _: httpx.Response(200, json=response)))).run_once())
    row = platform.get_job(job.id)
    assert row.status == 'completed'
    artifact = json.loads(platform.store.get(row.artifact_key, row.artifact_sha256))
    assert artifact['finish_reason'] == 'stop'


# O2 trusted-adapter oracles. These use the actual Worker/LeaseService with the
# existing private SQLite Platform, without TestClient, a server or transport.
def test_o2_worker_claim_preserves_trusted_owner_and_populates_universal_lease(setup):
    import hashlib

    from sqlalchemy import select
    from sovite.db import WorkerExecutionLease, WorkerExecutionOperation

    _, platform, _ = setup
    submitted = platform.submit("incident-forensics", "synthetic adapter task", "operations", "o2-local-claim")
    worker = Worker(platform)
    job = worker.claim()
    assert job.id == submitted.id
    with platform.db.sessions() as session:
        lease = session.get(WorkerExecutionLease, job.id)
        assert lease is not None, "trusted Worker must use the same universal lease owner"
        assert lease.phase == "started"
        assert lease.instance_id == hashlib.sha256(worker.id.encode()).hexdigest()
        assert lease.workload_id == platform.settings.execution_workload_identity
        assert platform.get_job(job.id, session).lease_owner == worker.id
        assert lease.fence == job.execution_fence
        assert platform.get_job(job.id, session).attempts == 1
        assert session.scalars(select(WorkerExecutionOperation)).all()
    worker.finish(job.id, error=RuntimeFailure("upstream_rejected"))
    with platform.db.sessions() as session:
        assert session.get(WorkerExecutionLease, job.id).phase == "finished"
        assert session.get(Job, job.id).lease_owner is None


def test_o2_same_worker_old_task_cannot_borrow_replacement_fence(setup):
    from sovite.db import WorkerExecutionLease

    async def scenario():
        _, platform, _ = setup
        platform.submit("incident-forensics", "synthetic old task", "operations", "o2-same-worker")
        entered, release = asyncio.Event(), asyncio.Event()
        class HeldRunner:
            authorization_check = None
            async def run(self, recipe, task, job_id):
                entered.set()
                await release.wait()
                return {"synthetic": True, "answer": "old execution result"}
        worker = Worker(platform, HeldRunner())
        old = worker.claim()
        with platform.db.sessions() as session:
            lease = session.get(WorkerExecutionLease, old.id)
            assert lease is not None, "universal lease setup must precede same-instance race"
            old_fence = lease.fence
        running = asyncio.create_task(worker.execute(old))
        try:
            await asyncio.wait_for(entered.wait(), 3)
            with platform.db.sessions.begin() as session:
                session.get(Job, old.id).lease_until = time.time() - 1
                session.get(WorkerExecutionLease, old.id).lease_until = time.time() - 1
            worker.recover_expired()
            replacement = worker.claim()  # Same object/worker ID, new execution.
            assert replacement.id == old.id and replacement.execution_fence != old_fence
            release.set()
            await asyncio.wait_for(running, 3)
            current = platform.get_job(old.id)
            assert current.status == "running" and current.public_projection is None
            assert current.artifact_key is None
            with platform.db.sessions() as session:
                assert session.get(WorkerExecutionLease, old.id).fence == replacement.execution_fence
        finally:
            release.set()
            if not running.done():
                running.cancel()
            await asyncio.gather(running, return_exceptions=True)
    asyncio.run(scenario())
