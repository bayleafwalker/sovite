"""Exact installed synthetic owner admission, recipient and private receipt lifecycle."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import ssl
import time

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from sovite.api import create_app
from sovite.castle_client import CastleOwnerPermitClient, CastleSupervisorClient
from sovite.castle_recipient import create_recipient_app
from sovite.db import Job, MetadataRow, WorkerExecutionLease
from sovite.direct_c0 import (DirectC0Owner, DirectC0Profile, TASK, RETIRED_PREFIX, job_index,
                             operation_id, scoped_lease)
from sovite.interactive_sessions import InteractiveSessionOwner
from sovite.keep_owner import KeepScopeOwner
from sovite.lease_service import ExecutionPrincipal, LeaseService, FinishRefused
from sovite.remote_execution import RemoteExecution
from sovite.service import Platform, PlatformError
from sovite.worker import Worker
from test_castle_recipient import OWNER, RECIPIENT, OwnerTransport, RecipientTransport, wait_for
from test_interactive_sessions import BASE, HEADERS
from test_operator_recipes import installed  # noqa: F401
from test_provider_effects import set_gate


@pytest.fixture
def direct(installed, monkeypatch, tmp_path):
    platform, bundle, _ = installed
    platform.settings.installation_id = "direct-site"
    platform.settings.caller_tokens = {}
    platform.settings.job_timeout_seconds = 180
    platform.settings.lease_seconds = 10
    grant = deepcopy(next(g for g in bundle["grants"] if g["id"] == "change-assessment"))
    grant.update(id="direct-c0", callers=[], input_class="C0", output_class="C0", receipt_class="C0", telemetry_class="C0", caller_clearance="C0", max_attempts=1,
                 timeout_seconds=120)
    bundle["grants"].append(grant)
    generation = platform.compile(bundle)
    platform.activate(generation)
    monkeypatch.setenv("SOVITE_CASTLE_OWNER_TOKEN", OWNER)
    monkeypatch.setenv("SOVITE_CASTLE_RECIPIENT_TOKEN", RECIPIENT)
    recipient_transport = RecipientTransport()
    owner_transport = OwnerTransport()
    verify = ssl.create_default_context()
    supervisor = CastleSupervisorClient("https://castle.test", RECIPIENT, verify=verify, transport=recipient_transport)
    keep = KeepScopeOwner(platform, owner_id="keep-direct", target_id="target-direct")
    sessions = InteractiveSessionOwner(supervisor, keep)
    profile = DirectC0Profile("direct-site", "keep-direct", "target-direct", "direct-c0", generation, None)
    owner = DirectC0Owner(platform, sessions, keep, profile)
    control_app = create_app(platform.settings, platform, interactive_session_owner=sessions, direct_c0_owner=owner)
    owner_transport.app = control_app
    permit = CastleOwnerPermitClient("https://owner.test", OWNER, verify=verify, transport=owner_transport)
    recipient_app = create_recipient_app(directory=tmp_path / "direct-journal", recipient_token=RECIPIENT, owner=permit)
    with TestClient(recipient_app) as recipient, TestClient(control_app) as api:
        recipient_transport.client = recipient
        yield platform, profile, owner, api, recipient_transport, owner_transport


def start_body(profile, key="start-a"):
    return {"expected_generation": profile.generation, "profile_revision": profile.revision, "idempotency_key": key}


def stage(platform, profile, key):
    return platform.submit(profile.grant_id, TASK, "operator", key, "C0", is_operator=True,
        expected_generation=profile.generation, direct_c0=profile.marker(key))


def move(api, row, name, key, ref=None):
    payload = {"operation": name, "expected_revision": row["revision"], "idempotency_key": key}
    if ref is not None:
        payload["input_receipt"] = ref
    result = api.post(BASE + f"/{row['id']}/transition", headers=HEADERS, json=payload)
    assert result.status_code == 200, result.json()
    return result.json()


@pytest.mark.parametrize("mode", ["absent", "active"])
def test_exact_admission_replay_exclusive_owner_and_close(direct, mode):
    platform, profile, owner, api, transport, _ = direct
    if mode == "active":
        set_gate(platform.db, mode)
    cap = api.get(BASE + "/capability", headers=HEADERS).json()
    assert cap["direct_c0"]["available"] is True
    assert cap["direct_c0"]["input_class"] == "C0"
    # Simulate lost initiating process after atomic admission. Neither generic
    # worker nor remote reservation may consume the queued C0 occurrence.
    queued = stage(platform, profile, "start-a")
    assert Worker(platform).claim() is None
    listed = api.get(BASE + "/capability", headers=HEADERS).json()["direct_c0"]["occurrence"]
    assert listed == {"job_id": queued.id, "status": "queued"}
    remote = LeaseService(platform, "remote-test", {})
    result = remote.reserve(principal=ExecutionPrincipal(platform.settings.execution_workload_identity, platform.settings.compute_id),
                            instance_id="a" * 64, operation_id="b" * 32)
    assert result == {"state": "idle"}
    # Resume the same committed queued occurrence from an independent browser
    # that does not possess the initiating client's idempotency key.
    resume_body = {"expected_generation": profile.generation, "profile_revision": profile.revision, "job_id": queued.id}
    resumed = api.post(BASE + "/direct-c0/resume", headers=HEADERS, json=resume_body)
    assert resumed.status_code == 200
    with ThreadPoolExecutor(4) as pool:
        replies = list(pool.map(lambda _: owner.start(principal_id="operator", **start_body(profile)), range(4)))
    assert resumed.json() == replies[0]
    assert all(r == replies[0] for r in replies)
    opened = replies[0]["session"]
    resume_body = {"expected_generation": profile.generation, "profile_revision": profile.revision, "job_id": queued.id}
    assert api.post(BASE + "/direct-c0/resume", headers=HEADERS, json=resume_body).json() == replies[0]
    assert api.post(BASE + "/direct-c0/resume", headers=HEADERS, json=resume_body | {"job_id": "a" * 32}).status_code == 403
    assert opened["job_id"] == queued.id and opened["job_attempt"] == 1
    assert api.post(BASE + "/direct-c0", headers=HEADERS, json=start_body(profile, "different")).status_code == 409
    assert api.post(BASE + "/direct-c0", headers=HEADERS, json=start_body(profile) | {"task": "arbitrary"}).status_code == 422
    assert api.post(BASE + "/direct-c0", headers=HEADERS, json=start_body(profile) | {"profile_revision": "sha256:" + "a" * 64}).status_code == 403
    with platform.db.sessions() as db:
        assert db.get(MetadataRow, job_index(queued.id)).value == profile.marker("start-a")
        assert db.get(Job, queued.id).attempts == 1
        current_lease = db.get(WorkerExecutionLease, queued.id)
        fence = current_lease.fence
    # The durable grant is reserved even to a legacy process without the
    # private composition, and its journal/fence is unavailable remotely.
    legacy = Platform(platform.settings)
    try:
        with pytest.raises(PlatformError):
            legacy.submit(profile.grant_id, "arbitrary text", "operator", "generic", "C0", is_operator=True)
        lease_owner, principal, instance = scoped_lease(platform, queued.id)
        with pytest.raises(PlatformError):
            RemoteExecution(legacy).lookup(principal, instance_id=instance, operation_id=operation_id(queued.id, "reserve"))
        with pytest.raises(FinishRefused):
            lease_owner.finish(queued.id, artifact=("unrelated-result", "a" * 64), fence=fence)
    finally:
        legacy.db.engine.dispose()
    attached = move(api, opened, "attach", "attach")
    assert attached["state"] == "active" and attached["runtime_observation"] == "resident"
    issue_body = {"expected_revision": attached["revision"], "idempotency_key": "fixture-input"}
    input_path = BASE + f"/{attached['id']}/fixture-input"
    ref = api.post(input_path, headers=HEADERS, json=issue_body)
    assert ref.status_code == 200 and set(ref.json()) == {"id", "sha256"}
    assert api.post(input_path, headers=HEADERS, json=issue_body).json() == ref.json()
    active = move(api, attached, "turn", "turn", ref.json())
    assert active["state"] == "active"
    closed = move(api, active, "close", "close")
    assert closed["state"] == "closed" and closed["runtime_observation"] == "absent"
    owner.tick()
    owner.tick()
    with platform.db.sessions() as db:
        job = db.get(Job, queued.id)
        assert job.status == "completed" and job.attempts == 1
        assert db.get(WorkerExecutionLease, job.id).fence == fence
        assert db.get(WorkerExecutionLease, job.id).phase == "finished"
        assert db.get(MetadataRow, RETIRED_PREFIX + job.id) is not None
        assert job.artifact_sha256
    replay = api.post(BASE + "/direct-c0", headers=HEADERS, json=start_body(profile))
    assert replay.status_code == 200 and replay.json()["state"] == "retired"
    assert len(transport.operations) == 3
    assert platform.db.verify_audit()["valid"]


def test_restart_does_not_change_fence_and_expired_scope_not_generic_recovered(direct):
    platform, profile, owner, api, _, _ = direct
    other = Platform(platform.settings)
    try:
        keep = KeepScopeOwner(other, owner_id=profile.owner_id, target_id=profile.target_id)
        resumed = DirectC0Owner(other, InteractiveSessionOwner(owner.sessions.supervisor, keep), keep, profile)
        resumed.install()
        with ThreadPoolExecutor(2) as pool:
            both = list(pool.map(lambda value: value.start(principal_id="operator", **start_body(profile)), (owner, resumed)))
        assert both[0] == both[1]
        opened = both[0]["session"]
        job_id = opened["job_id"]
        with platform.db.sessions() as db:
            before = db.get(WorkerExecutionLease, job_id).fence
        replay = resumed.start(principal_id="operator", **start_body(profile))
        assert replay["session"]["id"] == opened["id"]
        with other.db.sessions() as db:
            assert db.get(WorkerExecutionLease, job_id).fence == before
            assert db.get(Job, job_id).attempts == 1
        with other.db.sessions.begin() as db:
            other.db.authority_lock(db)
            job = db.get(Job, job_id); lease = db.get(WorkerExecutionLease, job_id)
            job.lease_until = lease.lease_until = time.time() - 1
        # Ordinary recovery cursor and candidate scan must omit the direct row.
        worker = Worker(other)
        counts = worker.recover_expired()
        assert counts["examined"] == 0
        assert worker.claim() is None
        with other.db.sessions() as db:
            assert db.get(Job, job_id).status == "running"
        resumed.tick()
        resumed.tick()
        with other.db.sessions() as db:
            assert db.get(Job, job_id).status == "blocked"
            assert db.get(WorkerExecutionLease, job_id).fence == before
            assert db.get(MetadataRow, RETIRED_PREFIX + job_id) is not None
    finally:
        other.db.engine.dispose()


def test_actual_recipient_partition_direct_scope_retires_without_retry(direct):
    platform, profile, owner, api, _, owner_transport = direct
    row = owner.start(principal_id="operator", **start_body(profile))["session"]
    active = move(api, row, "attach", "attach")
    assert active["state"] == "active"
    job_id = row["job_id"]
    owner_transport.partition = True
    def absent():
        _, _, record, _ = owner._snapshot(job_id)
        return owner._observed_absent(record)
    wait_for(absent, seconds=8)
    owner.tick()
    owner.tick()
    with platform.db.sessions() as db:
        job = db.get(Job, job_id)
        assert job.status == "cancelled" and job.attempts == 1
        assert db.get(MetadataRow, RETIRED_PREFIX + job_id) is not None
        assert not job.artifact_sha256
    assert platform.db.verify_audit()["valid"]
    assert Worker(platform).claim() is None


def test_local_default_admission_has_no_direct_authority(installed):
    platform, _, _ = installed
    with TestClient(create_app(platform.settings, platform)) as api:
        assert "direct_c0" not in api.get(BASE + "/capability", headers=HEADERS).json()
        generation = platform.active()[1]
        response = api.post(BASE + "/direct-c0", headers=HEADERS, json={"expected_generation": generation,
            "profile_revision": generation, "idempotency_key": "one"})
        assert response.status_code == 403
    with pytest.raises(PlatformError):
        platform.submit("change-assessment", TASK, "operator", "unauthorized", "C0", is_operator=True,
                        expected_generation=platform.active()[1], direct_c0={"bad": "marker"})
