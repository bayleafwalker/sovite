"""Lease-owner decisions after a native permit or worker is lost."""
import time

import pytest
import yaml

from sovite import policy
from sovite.adapters import RuntimeFailure
from sovite.db import Job, WorkerExecutionLease
from sovite.lease_service import replay_safe
from sovite.remote_execution import RemoteExecution
from test_execution_leases import ROOT, context, owner, pull, start  # noqa: F401
from test_migrations import database  # noqa: F401
from test_policy_v1alpha2 import bundle as gateway_bundle  # noqa: F401


@pytest.fixture
def fenced_job(owner, tmp_path):
    bundle, _ = policy.load_bundle(ROOT / "config/platform.ollama.yaml")
    bundle["mode"] = "development"
    harness = next(h for h in bundle["harnesses"] if h["id"] == "native-codex")
    harness.update(endpoint="http://native-harness:8090/run-fenced", idempotent=True)
    target = tmp_path / "fenced-owner.yaml"
    target.write_text(yaml.safe_dump(bundle))
    owner.platform.reload(str(target), role="operator")
    job = owner.platform.submit("native-code-review", "synthetic input", "operations",
                                "submit-fenced", input_class="C2")
    owner.clock[0] = max(owner.clock[0], time.time() + 1)
    return job


def assert_held(owner, job_id):
    with owner.platform.db.sessions() as session:
        job = session.get(Job, job_id)
        assert (job.status, job.error_code, job.attempts) == ("blocked", "execution_uncertain", 1)
        assert job.artifact_key is None and job.released_at is None
        assert job.lease_owner is None and job.lease_until is None
        assert session.get(WorkerExecutionLease, job_id).phase == "finished"


def test_permit_fence_disables_generic_http_replay_even_without_model_metadata():
    harness = dict(kind="agent-http", api_key_env="SOVITE_HARNESS_TOKEN", idempotent=True)
    harness["endpoint"] = "http://native-harness:8090/run"
    assert replay_safe({"harness": harness})
    harness["endpoint"] += "-fenced"
    assert not replay_safe({"harness": harness})


@pytest.mark.parametrize("owner", ["direct"], indirect=True)
@pytest.mark.parametrize("event", ["handback", "cancel", "retryable", "inhibit", "expiry"])
def test_started_local_attempt_requires_reconciliation(owner, fenced_job, event):
    job = owner.service.claim()
    assert job.id == fenced_job.id
    fence = job.execution_fence
    if event == "retryable":
        owner.service.finish(job.id, fence=fence, error=RuntimeFailure("upstream_unavailable", True))
    elif event == "inhibit":
        owner.platform.inhibit(job.grant_id, "control stop")
        artifact = owner.platform.store.put(job.id, {"answer": "too late"})
        owner.service.finish(job.id, fence=fence, artifact=artifact)
    else:
        owner.platform.cancel(job.id)
        if event == "expiry":
            owner.clock[0] = job.lease_until + 1
            owner.service.recover_expired()
        elif event == "handback":
            owner.service.hand_back(job.id, fence=fence)
        else:
            owner.service.finish(job.id, fence=fence, cancelled=True)
    assert_held(owner, job.id)


@pytest.mark.parametrize("owner", ["direct"], indirect=True)
@pytest.mark.parametrize("event", ["timeout", "handback", "late-result", "uncertain", "success"])
def test_remote_start_distinguishes_authorized_result_from_interruption(owner, fenced_job, event):
    remote = RemoteExecution(owner.platform)
    reserved = pull(owner)
    start(owner, reserved)
    ctx = context(owner, reserved, operation="finish-1")
    if event not in {"timeout", "success"}:
        owner.platform.cancel(fenced_job.id)
    if event == "handback":
        assert remote.handback(owner.principal, ctx)["disposition"] == "blocked"
    else:
        code = {"timeout": "execution_timeout", "uncertain": "external_execution_uncertain"}.get(event)
        response = remote.complete(owner.principal, ctx, outcome="failed" if code else "completed",
                                   error_code=code, result_value=None if code else {"answer": "synthetic"})
        if event == "success":
            assert response["state"] == "completed" and response["artifact_sha256"]
            return
        assert response["state"] == "blocked" and "artifact_sha256" not in response
    assert_held(owner, fenced_job.id)


@pytest.mark.parametrize("owner", ["direct"], indirect=True)
def test_unstarted_reservation_can_still_be_reclaimed(owner, fenced_job):
    reservation = pull(owner)
    owner.clock[0] = reservation["job"]["lease_until"] + 1
    owner.service.recover_expired()
    job = owner.platform.get_job(fenced_job.id)
    assert job.status == "retry_wait" and job.attempts == 0
