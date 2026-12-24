"""Private Keep enrollment, persisted receipts and actual Castle owner protocol."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import ssl
import time

from fastapi.testclient import TestClient
import pytest

from sovite.api import create_app
from sovite.castle_client import CastleOwnerPermitClient, CastleSupervisorClient
from sovite.castle_recipient import create_recipient_app
from sovite.db import MetadataRow, Job, WorkerExecutionLease
from sovite.interactive_sessions import InteractiveSessionOwner, SessionOwnerError, _session_key
from sovite.keep_owner import KeepScopeOwner, KeepOwnerError, MAX_MATERIAL, _receipt_key
from sovite.service import Platform
from sovite.worker import Worker
from test_castle_recipient import RECIPIENT, OWNER, RecipientTransport, OwnerTransport, post_recipient, wait_for
from test_interactive_sessions import BASE, HEADERS, opened, transition
from test_operator_recipes import installed  # noqa: F401


@pytest.fixture
def keep_job(installed):
    platform, bundle, _ = installed
    grant = deepcopy(next(g for g in bundle["grants"] if g["id"] == "change-assessment"))
    grant.update(id="keep-c0", input_class="C0", output_class="C0", telemetry_class="C0", receipt_class="C0")
    bundle["grants"].append(grant)
    platform.activate(platform.compile(bundle))
    platform.submit("keep-c0", "C0-job-canary", "operator", "keep-job", is_operator=True, input_class="C0")
    job = Worker(platform).claim()
    assert job is not None
    keep = KeepScopeOwner(platform, owner_id="keep-fixture", target_id="target-a")
    return platform, job, keep


def enroll(keep, job, ttl=300):
    return keep.enroll(principal_id="operator", job_id=job.id, expected_generation=job.generation,
                       expected_attempt=job.attempts, ttl_seconds=ttl)


def open_args(job, scope):
    return {"job_id": job.id, "target_id": scope["target_id"], "enrollment_revision": scope["enrollment_revision"],
            "expected_generation": job.generation, "expected_attempt": job.attempts, "idempotency_key": "keep-open"}


def issue(keep, active, key="fixture-input"):
    return keep.issue_fixture_input(session_id=active["id"], expected_revision=active["revision"], idempotency_key=key)


def contents(platform, reference):
    return json.loads(platform.store.get_keep(reference["id"], reference["sha256"].removeprefix("sha256:"), max_bytes=MAX_MATERIAL))


def material_path(platform, ref):
    return Path(platform.store.root) / "keep" / ref["id"] / (ref["sha256"].removeprefix("sha256:") + ".json")


@pytest.fixture
def castle_keep(keep_job, monkeypatch, tmp_path):
    platform, job, keep = keep_job
    monkeypatch.setenv("SOVITE_CASTLE_OWNER_TOKEN", OWNER)
    monkeypatch.setenv("SOVITE_CASTLE_RECIPIENT_TOKEN", RECIPIENT)
    recipient_transport = RecipientTransport()
    owner_transport = OwnerTransport()
    verify = ssl.create_default_context()
    supervisor = CastleSupervisorClient("https://castle.test", RECIPIENT, verify=verify, transport=recipient_transport)
    owner = InteractiveSessionOwner(supervisor, keep)
    control_app = create_app(platform.settings, platform, interactive_session_owner=owner)
    owner_transport.app = control_app
    permits = CastleOwnerPermitClient("https://owner.test", OWNER, verify=verify, transport=owner_transport)
    recipient_app = create_recipient_app(directory=tmp_path / "keep-castle-journal", recipient_token=RECIPIENT, owner=permits)
    with TestClient(recipient_app) as recipient, TestClient(control_app) as api:
        recipient_transport.client = recipient
        yield platform, job, keep, owner, api, recipient, recipient_transport, owner_transport


def test_actual_enrollment_and_material_receipt_through_castle(castle_keep):
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    unavailable = open_args(job, {"target_id": "target-a", "enrollment_revision": "sha256:" + "a" * 64})
    assert api.post(BASE, headers=HEADERS, json=unavailable).status_code == 403
    with pytest.raises(KeepOwnerError):
        keep.enroll(principal_id="operator", job_id=job.id, expected_generation="sha256:" + "a" * 64, expected_attempt=job.attempts)
    with pytest.raises(KeepOwnerError):
        keep.enroll(principal_id="operations", job_id=job.id, expected_generation=job.generation, expected_attempt=job.attempts)
    with ThreadPoolExecutor(4) as pool:
        scopes = list(pool.map(lambda _: enroll(keep, job), range(4)))
    assert all(scope == scopes[0] for scope in scopes)
    scope = scopes[0]
    assert scope["state"] == "active" and scope["owner_id"] == "keep-fixture"
    with pytest.raises(KeepOwnerError):
        enroll(keep, job, ttl=301)
    with pytest.raises(KeepOwnerError):
        enroll(KeepScopeOwner(platform, owner_id="other-keep", target_id="target-a"), job)
    assert api.post(BASE, headers=HEADERS, json=open_args(job, scope) | {"target_id": "wrong-target"}).status_code == 403
    row = api.post(BASE, headers=HEADERS, json=open_args(job, scope)).json()
    assert row["scope_id"] == scope["scope_id"]
    active = transition(owner, platform, row, "attach")
    assert active["state"] == "active" and active["runtime_observation"] == "resident"
    with ThreadPoolExecutor(4) as pool:
        refs = list(pool.map(lambda _: issue(keep, active), range(4)))
    assert all(ref == refs[0] for ref in refs)
    ref = refs[0]
    material = contents(platform, ref)
    assert material["receipt"]["session_id"] == row["id"]
    assert material["receipt"]["runtime_attempt_id"] == active["attempt_id"]
    assert material["receipt"]["job_attempt"] == job.attempts
    assert material["receipt"]["owner_id"] == "keep-fixture" and material["receipt"]["data_class"] == "C0"
    assert material["body"]["fixture"] == "keep-c0-input-v1"
    with pytest.raises(ValueError):
        platform.store.get(f"keep/{ref['id']}/{ref['sha256'][7:]}.json", ref["sha256"][7:])
    # A new owner process against the same persisted database/store can read
    # the exact enrollment and issue the same material reference, never a new one.
    reopened_platform = Platform(platform.settings)
    try:
        reopened = KeepScopeOwner(reopened_platform, owner_id="keep-fixture", target_id="target-a")
        assert enroll(reopened, job) == scope and issue(reopened, active) == ref
    finally:
        reopened_platform.db.engine.dispose()
    with platform.db.sessions.begin() as db:
        platform.db.authority_lock(db)
        record = db.get(MetadataRow, _session_key("operator", row["id"])).value
        actual = keep.receipt(session=db, scope=record["binding"]["scope"], receipt_id=ref["id"])
        assert actual == material["receipt"] | {"sha256": ref["sha256"]}
        wrong = KeepScopeOwner(platform, owner_id="wrong-owner", target_id="target-a")
        assert wrong.receipt(session=db, scope=record["binding"]["scope"], receipt_id=ref["id"]) is None
        assert keep.receipt(session=db, scope=record["binding"]["scope"] | {"owner_id": "wrong-owner"}, receipt_id=ref["id"]) is None
        assert material["body"]["text"] not in json.dumps(db.get(MetadataRow, _receipt_key(ref["id"])).value)
    result = api.post(BASE + f"/{row['id']}/transition", headers=HEADERS, json={"operation": "turn", "expected_revision": active["revision"],
                      "idempotency_key": "turn", "input_receipt": ref})
    assert result.status_code == 200 and result.json()["state"] == "active", result.json().get("state")
    assert material["body"]["text"] not in result.text
    assert all(material["body"]["text"].encode() not in request for request in owner_transport.checks)
    assert platform.db.verify_audit()["valid"]
    assert len(transport.operations) == 2


def test_receipt_revocation_tamper_missing_and_wrong_reference(castle_keep):
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    active = transition(owner, platform, opened(owner, platform, open_args(job, enroll(keep, job))), "attach")
    refs = [issue(keep, active, key) for key in ("revoked", "tampered", "missing", "wrong-digest", "oversized", "unprotected")]
    keep.revoke_receipt(refs[0]["id"])
    material_path(platform, refs[1]).write_bytes(b"corrupt")
    material_path(platform, refs[2]).unlink()
    material_path(platform, refs[4]).write_bytes(b"x" * (MAX_MATERIAL + 1))
    material_path(platform, refs[5]).chmod(0o644)
    invalid = [refs[0], refs[1], refs[2], refs[3] | {"sha256": "sha256:" + "f" * 64}, refs[4], refs[5],
               {"id": "kr_" + "0" * 64, "sha256": "sha256:" + "f" * 64}]
    for i, ref in enumerate(invalid):
        with pytest.raises(SessionOwnerError) as err:
            transition(owner, platform, active, "turn", key=f"invalid-{i}", input_receipt=ref)
        assert err.value.code == "session_receipt_unavailable"
    for key in ("revoked", "tampered", "missing", "oversized", "unprotected"):
        with pytest.raises(KeepOwnerError):
            issue(keep, active, key)
    assert len(transport.operations) == 1
    assert owner.read(platform, principal_id="operator", session_id=active["id"])["revision"] == active["revision"]


@pytest.mark.parametrize("event", ["scope-inhibit", "scope-revoke", "grant-inhibit", "cancel", "lease-expiry"])
def test_owner_revocation_independently_stops_castle(castle_keep, event):
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    scope = enroll(keep, job)
    active = transition(owner, platform, opened(owner, platform, open_args(job, scope)), "attach")
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", active["id"])).value
    subject = {"principal_id": "operator", "session_id": active["id"], "binding_digest": record["binding_digest"], "attempt_id": active["attempt_id"]}
    if event.startswith("scope-"):
        withdrawn = keep.withdraw_scope(scope["scope_id"], revoke=event == "scope-revoke")
        assert withdrawn["state"] in {"inhibited", "revoked"}
        assert enroll(keep, job)["state"] == withdrawn["state"]
        if withdrawn["state"] == "inhibited":
            assert keep.withdraw_scope(scope["scope_id"], revoke=True)["state"] == "revoked"
    elif event == "grant-inhibit":
        platform.inhibit("keep-c0", "C0 test revoke")
    elif event == "cancel":
        platform.cancel(job.id)
    else:
        # Expire the actual owner lease in this disposable database fixture.
        with platform.db.sessions.begin() as db:
            platform.db.authority_lock(db)
            expires = time.time() - 0.1
            db.get(Job, job.id).lease_until = expires
            db.get(WorkerExecutionLease, job.id).lease_until = expires
    wait_for(lambda: post_recipient(recipient, "resident", subject).json()["status"] == "absent")
    with pytest.raises(SessionOwnerError):
        transition(owner, platform, active, "turn", input_receipt={"id": "kr_" + "1" * 64, "sha256": "sha256:" + "a" * 64})
    assert len(transport.operations) == 1


def test_expired_enrollment_cannot_be_renewed(castle_keep):
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    scope = enroll(keep, job, ttl=1)
    wait_for(lambda: time.time() * 1000 >= scope["expires_at_ms"])
    prior = enroll(keep, job, ttl=1)
    assert prior["state"] == "expired" and prior["enrollment_revision"] == scope["enrollment_revision"]
    with pytest.raises(KeepOwnerError):
        enroll(keep, job, ttl=300)
    assert api.post(BASE, headers=HEADERS, json=open_args(job, scope)).status_code == 403
    assert not transport.operations


def test_exact_lease_fence_and_attempt_required(castle_keep):
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    scope = enroll(keep, job)
    with platform.db.sessions.begin() as db:
        platform.db.authority_lock(db)
        lease = db.get(WorkerExecutionLease, job.id)
        lease.fence = "d" * 32 if lease.fence != "d" * 32 else "e" * 32
    assert api.post(BASE, headers=HEADERS, json=open_args(job, scope)).status_code == 403
    assert not transport.operations


class CheckpointFixtureBackend:
    """Independent synthetic owner-side state writer. No PTY or model."""
    def __init__(self, keep):
        self.keep = keep
        self.counter = 0
        self.calls = []

    def available(self):
        return True

    def transition(self, *, operation, authorization_check, runtime_authorization_check):
        assert authorization_check()
        self.calls.append(deepcopy(operation))
        name = operation["operation"]
        checkpoint = None
        if name == "turn":
            self.counter += 1
        elif name == "suspend":
            checkpoint = self.keep.issue_fixture_checkpoint(session_id=operation["session_id"],
                                                            operation_id=operation["operation_id"], counter=self.counter)
            assert checkpoint == self.keep.issue_fixture_checkpoint(session_id=operation["session_id"],
                                                                   operation_id=operation["operation_id"], counter=self.counter)
            with pytest.raises(KeepOwnerError):
                self.keep.issue_fixture_checkpoint(session_id=operation["session_id"], operation_id=operation["operation_id"], counter=self.counter + 1)
        elif name == "resume":
            metadata = operation["checkpoint_refs"][0]
            # This trusted owner-side fixture reads its actual material. It
            # receives no checkpoint bytes in the supervisor envelope.
            self.counter = contents(self.keep.platform, metadata)["body"]["counter"]
        ack = {key: operation[key] for key in ("schema_version", "operation_id", "session_id", "binding_digest", "attempt_id", "turn_id")}
        state = "suspended" if name == "suspend" else "closed" if name == "close" else "active"
        return ack | {"state": state, "runtime_handle": "fixture-handle" if state == "active" else None, "checkpoint": checkpoint}

    def reconcile(self, *, operation):
        return None


def test_actual_checkpoint_receipt_exact_lineage_and_cold_successor_fixture(keep_job):
    platform, job, keep = keep_job
    backend = CheckpointFixtureBackend(keep)
    owner = InteractiveSessionOwner(backend, keep)
    active = transition(owner, platform, opened(owner, platform, open_args(job, enroll(keep, job))), "attach")
    with pytest.raises(KeepOwnerError):
        keep.issue_fixture_checkpoint(session_id=active["id"], operation_id="sha256:" + "e" * 64, counter=1)
    input_ref = issue(keep, active)
    turned = transition(owner, platform, active, "turn", input_receipt=input_ref)
    suspended = transition(owner, platform, turned, "suspend")
    assert suspended["state"] == "suspended" and len(suspended["checkpoint_refs"]) == 1
    ref = suspended["checkpoint_refs"][0]
    material = contents(platform, ref)
    assert material["body"]["counter"] == 1 and material["receipt"]["kind"] == "checkpoint"
    assert material["receipt"]["runtime_attempt_id"] == turned["attempt_id"]
    assert material["receipt"]["operation_id"] == backend.calls[-1]["operation_id"]
    # The checkpoint source bytes stay in Keep; the outgoing operation only
    # contains the metadata receipt. A new runtime attempt is authorized.
    backend.counter = 0
    resumed = transition(owner, platform, suspended, "resume")
    assert resumed["state"] == "active" and resumed["attempt_id"] != suspended["attempt_id"] and backend.counter == 1
    assert "counter" not in json.dumps(backend.calls[-1])
    with pytest.raises(SessionOwnerError):
        transition(owner, platform, resumed, "turn", key="foreign-runtime-receipt", input_receipt=input_ref)
    second = transition(owner, platform, resumed, "suspend", key="suspend-next")
    assert len(second["checkpoint_refs"]) == 2
    new_ref = second["checkpoint_refs"][-1]
    assert new_ref["id"] != ref["id"] and new_ref["runtime_attempt_id"] == resumed["attempt_id"]
    keep.revoke_receipt(new_ref["id"])
    with pytest.raises(SessionOwnerError) as err:
        transition(owner, platform, second, "resume", key="resume-next")
    assert err.value.code == "session_receipt_unavailable"
    assert backend.calls[-1]["operation"] == "suspend"
    assert platform.db.verify_audit()["valid"]


def test_local_owner_cli_uses_actual_persisted_enrollment(castle_keep, monkeypatch, capsys):
    from sovite.keep_owner import main
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    settings = platform.settings
    env = {"SOVITE_DATABASE_URL": settings.database_url, "SOVITE_BUNDLE_PATH": settings.bundle_path,
           "SOVITE_ARTIFACT_PATH": settings.artifact_path, "SOVITE_ARTIFACT_BACKEND": "filesystem",
           "SOVITE_OPERATOR_TOKEN": settings.operator_token, "SOVITE_REQUIRE_QUALIFICATION": "false",
           "SOVITE_KEEP_OWNER_ID": "keep-fixture", "SOVITE_KEEP_TARGET_ID": "target-a"}
    if settings.database_schema:
        env["SOVITE_DATABASE_SCHEMA"] = settings.database_schema
    else:
        monkeypatch.delenv("SOVITE_DATABASE_SCHEMA", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr("sys.argv", ["keep-owner", "enroll", "--job", job.id, "--generation", job.generation,
                                     "--attempt", str(job.attempts)])
    main()
    scope = json.loads(capsys.readouterr().out)
    assert scope == enroll(keep, job)
    active = transition(owner, platform, opened(owner, platform, open_args(job, scope)), "attach")
    monkeypatch.setattr("sys.argv", ["keep-owner", "issue-fixture-input", "--session", active["id"],
                                     "--revision", str(active["revision"]), "--key", "cli-input"])
    main()
    ref = json.loads(capsys.readouterr().out)
    assert ref == issue(keep, active, "cli-input")
    assert set(ref) == {"id", "sha256"}


def test_other_job_receipt_and_nonsynthetic_enrollment_refused(castle_keep):
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    first = transition(owner, platform, opened(owner, platform, open_args(job, enroll(keep, job))), "attach")
    ref = issue(keep, first)
    platform.submit("keep-c0", "C0-second-job", "operator", "keep-second", is_operator=True, input_class="C0")
    other = Worker(platform).claim()
    assert other is not None
    second_args = open_args(other, enroll(keep, other)) | {"idempotency_key": "second-session"}
    second = transition(owner, platform, opened(owner, platform, second_args), "attach")
    with pytest.raises(SessionOwnerError) as err:
        transition(owner, platform, second, "turn", input_receipt=ref)
    assert err.value.code == "session_receipt_unavailable" and len(transport.operations) == 2
    platform.submit("change-assessment", "C2-canary", "operator", "keep-high-class", is_operator=True, input_class="C2")
    high = Worker(platform).claim()
    with pytest.raises(KeepOwnerError):
        enroll(keep, high)


def test_material_access_cannot_extend_effective_owner_deadline(castle_keep, monkeypatch):
    from sovite import keep_owner
    platform, job, keep, owner, api, recipient, transport, owner_transport = castle_keep
    active = transition(owner, platform, opened(owner, platform, open_args(job, enroll(keep, job))), "attach")
    ref = issue(keep, active)
    original_get = platform.store.get_keep
    original_now = keep_owner._now
    completed = False
    def read_then_expire(*args, **kwargs):
        nonlocal completed
        data = original_get(*args, **kwargs)
        completed = True
        return data
    def clock():
        return original_now() + (10_000_000 if completed else 0)
    with platform.db.sessions.begin() as db:
        platform.db.authority_lock(db)
        record = db.get(MetadataRow, _session_key("operator", active["id"])).value
        with monkeypatch.context() as patch:
            patch.setattr(platform.store, "get_keep", read_then_expire)
            patch.setattr(keep_owner, "_now", clock)
            assert keep.receipt(session=db, scope=record["binding"]["scope"], receipt_id=ref["id"]) is None
    assert completed and len(transport.operations) == 1
