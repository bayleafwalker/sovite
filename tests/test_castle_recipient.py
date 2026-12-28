"""Actual SQLite/PostgreSQL owner + independent private C0 receiver."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from copy import deepcopy
import asyncio
import json
import sqlite3
import ssl
import time

from fastapi.testclient import TestClient
import httpx
import pytest

from sovite.api import create_app
from sovite.castle_client import CastleOwnerPermitClient, CastleSupervisorClient
from sovite.castle_protocol import PREFIX, PERMIT_PATH, identity, permit_body
from sovite.castle_recipient import create_recipient_app, Journal
from sovite.db import MetadataRow
from sovite.interactive_sessions import InteractiveSessionOwner, SessionOwnerError, _session_key
from sovite.worker import Worker
from test_interactive_sessions import ENROLLMENT, HEADERS, BASE, SyntheticScopeOwner, opened, transition
from test_operator_recipes import installed  # noqa: F401

RECIPIENT = "castle-recipient-test-token-dedicated"
OWNER = "castle-owner-permit-test-token-dedicated"


class RecipientTransport(httpx.BaseTransport):
    def __init__(self):
        self.client = None
        self.lose_reply = False
        self.operations = []

    def handle_request(self, request):
        response = self.client.post(request.url.path, content=request.content, headers=request.headers)
        if request.url.path == PREFIX + "/transition":
            self.operations.append(response.json())
            if self.lose_reply:
                raise httpx.ReadError("reply lost")
        return httpx.Response(response.status_code, headers=response.headers, content=response.content)


class OwnerTransport(httpx.AsyncBaseTransport):
    def __init__(self):
        self.app = None
        self.partition = False
        self.effect_delay = 0.0
        self.checks = []
        self.observations = []

    async def handle_async_request(self, request):
        self.checks.append(request.content)
        began = time.monotonic()
        status = "interrupted"
        effect = json.loads(request.content)["operation_id"] is not None
        try:
            if self.partition:
                # A hung transport must not extend local permit lifetime.
                await asyncio.sleep(10)
            if effect and self.effect_delay:
                await asyncio.sleep(self.effect_delay)
            response = await httpx.ASGITransport(app=self.app).handle_async_request(request)
            status = response.status_code
            return response
        finally:
            self.observations.append((status, round(time.monotonic() - began, 3), "effect" if effect else "resident"))


@pytest.fixture
def composition(installed, monkeypatch, tmp_path):
    platform, bundle, _ = installed
    grant = deepcopy(next(g for g in bundle["grants"] if g["id"] == "change-assessment"))
    grant.update(id="castle-c0", input_class="C0", output_class="C0", telemetry_class="C0", receipt_class="C0")
    bundle["grants"].append(grant)
    platform.activate(platform.compile(bundle))
    platform.submit("castle-c0", "C0-content-canary", "operator", "castle-job", is_operator=True, input_class="C0")
    job = Worker(platform).claim()
    assert job is not None
    scope = SyntheticScopeOwner()
    monkeypatch.setenv("SOVITE_CASTLE_OWNER_TOKEN", OWNER)
    monkeypatch.setenv("SOVITE_CASTLE_RECIPIENT_TOKEN", RECIPIENT)
    recipient_transport = RecipientTransport()
    owner_transport = OwnerTransport()
    verify = ssl.create_default_context()
    supervisor = CastleSupervisorClient("https://castle.test", RECIPIENT, verify=verify, transport=recipient_transport)
    owner = InteractiveSessionOwner(supervisor, scope)
    control_app = create_app(platform.settings, platform, interactive_session_owner=owner)
    owner_transport.app = control_app
    permits = CastleOwnerPermitClient("https://owner.test", OWNER, verify=verify, transport=owner_transport)
    directory = tmp_path / "castle-journal"
    recipient_app = create_recipient_app(directory=directory, recipient_token=RECIPIENT, owner=permits)
    args = {"job_id": job.id, "target_id": "target-a", "enrollment_revision": ENROLLMENT,
            "expected_generation": job.generation, "expected_attempt": job.attempts, "idempotency_key": "open-a"}
    with TestClient(control_app) as api, ExitStack() as stack:
        recipient_stack = stack.enter_context(ExitStack())
        recipient = recipient_stack.enter_context(TestClient(recipient_app))
        recipient_transport.client = recipient
        def restart():
            recipient_stack.close()
            recipient_transport.client = recipient_stack.enter_context(TestClient(recipient_app))
            return recipient_transport.client
        recipient_transport.restart = restart
        yield platform, owner, scope, args, api, recipient, recipient_transport, owner_transport, directory


def wait_for(predicate, seconds=4):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.025)
    assert predicate(), "bounded observation not reached"


def _intent(platform, owner, row, name="attach", key="attach"):
    _, intent = owner._intent(platform, "operator", row["id"], row["revision"], name, key, None)
    return intent


def post_recipient(client, action, body, token=RECIPIENT):
    return client.post(PREFIX + "/" + action, json=body, headers={"Authorization": "Bearer " + token})


def test_exact_receipt_path_and_explicit_capability(composition):
    platform, owner, scope, args, api, recipient, transport, owner_transport, directory = composition
    capabilities = api.get(BASE + "/capability", headers=HEADERS).json()
    assert capabilities["recipient"]["terminal"] is False and capabilities["recipient"]["checkpoint"] is False
    assert capabilities["recipient"]["operations"] == ["attach", "close", "turn"]
    row = api.post(BASE, headers=HEADERS, json=args).json()
    active = transition(owner, platform, row, "attach")
    assert active["state"] == "active" and active["runtime_observation"] == "resident"
    assert len(transport.operations) == 1
    assert transition(owner, platform, row, "attach")["state"] == "active"
    assert len(transport.operations) == 1
    with pytest.raises(SessionOwnerError) as err:
        transition(owner, platform, active, "suspend")
    assert err.value.code == "session_capability_blocked"
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", row["id"])).value
    ref = scope.prepare(record | {"session_id": row["id"]}, receipt_id="c0-receipt", kind="turn-input",
                        attempt_id=active["attempt_id"], operation_id=None, data_class="C0")
    turned = transition(owner, platform, active, "turn", input_receipt=ref)
    assert turned["state"] == "active" and turned["turn_id"], (
        [entry.get("state", entry.get("code")) if entry else None for entry in transport.operations],
        owner_transport.observations[-12:], turned.get("runtime_observation"))
    closed = transition(owner, platform, turned, "close")
    assert closed["state"] == "closed" and closed["runtime_observation"] == "absent"
    assert len(transport.operations) == 3
    assert all(b"C0-content-canary" not in request for request in owner_transport.checks)
    assert b"C0-content-canary" not in (directory / "recipient.db").read_bytes()
    assert platform.db.verify_audit()["valid"]
    durations = [item[1] for item in owner_transport.observations if item[0] == 200]
    print(f"Castle healthy permit round trips: {len(durations)} samples, min={min(durations):.3f}s max={max(durations):.3f}s")


def test_concurrent_exact_intent_and_read_only_reconciliation(composition):
    platform, owner, _, args, api, recipient, transport, owner_transport, directory = composition
    row = opened(owner, platform, args)
    intent = _intent(platform, owner, row)
    # The initiating owner process has not completed its call. A recipient
    # request independently reads the committed intent through its own permit.
    with ThreadPoolExecutor(4) as pool:
        replies = list(pool.map(lambda _: post_recipient(recipient, "transition", intent), range(4)))
    acknowledged = [r.json() for r in replies if r.status_code == 200 and r.json() is not None]
    assert acknowledged and all(r == acknowledged[0] for r in acknowledged)
    with sqlite3.connect(directory / "recipient.db") as journal:
        assert journal.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
        assert journal.execute("SELECT count(*) FROM residents").fetchone()[0] == 1
    previous_checks = len([body for body in owner_transport.checks if intent["operation_id"].encode() in body])
    changed = deepcopy(intent)
    changed["request_digest"] = "sha256:" + "e" * 64
    assert post_recipient(recipient, "transition", changed).status_code == 409
    assert post_recipient(recipient, "reconcile", changed).status_code == 409
    assert post_recipient(recipient, "reconcile", intent).json() == acknowledged[0]
    assert len([body for body in owner_transport.checks if intent["operation_id"].encode() in body]) == previous_checks == 1
    # Recreate the initiating owner without re-delivery.
    restarted = InteractiveSessionOwner(owner.supervisor, owner.scope_resolver)
    pending = restarted.read(platform, principal_id="operator", session_id=row["id"])
    active = restarted.reconcile(platform, principal_id="operator", session_id=row["id"], expected_revision=pending["revision"],
                                 operation_id=intent["operation_id"])
    assert active["state"] == "active" and active["runtime_observation"] == "resident"
    assert len(transport.operations) == 0


def test_lost_reply_revokes_resident_and_restart_cannot_redeliver(composition):
    platform, owner, _, args, api, recipient, transport, _, directory = composition
    row = opened(owner, platform, args)
    transport.lose_reply = True
    uncertain = transition(owner, platform, row, "attach")
    assert uncertain["state"] == "unknown" and len(transport.operations) == 1
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", row["id"])).value
    intent = owner._supervisor_request(record)
    subject = identity(intent)
    wait_for(lambda: post_recipient(recipient, "resident", subject).json() == {"status": "absent"})
    assert post_recipient(recipient, "reconcile", intent).json() is None
    assert post_recipient(recipient, "transition", intent).json() is None
    assert transition(owner, platform, row, "attach")["state"] == "unknown"
    # The same independent recipient process cannot be started twice.
    with pytest.raises(BlockingIOError):
        Journal(directory)
    with sqlite3.connect(directory / "recipient.db") as journal:
        assert journal.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_current_binding_refused_and_resident_revoked_during_partition(composition):
    platform, owner, scope, args, api, recipient, transport, owner_transport, directory = composition
    row = opened(owner, platform, args)
    intent = _intent(platform, owner, row)
    subject = identity(intent)
    permit = permit_body(subject, intent)
    token_header = {"Authorization": "Bearer " + OWNER}
    assert api.post(PERMIT_PATH, json=permit, headers=HEADERS).status_code == 403
    wrong = deepcopy(permit)
    wrong["identity"]["attempt_id"] = "attempt_wrong"
    assert api.post(PERMIT_PATH, json=wrong, headers=token_header).status_code == 403
    wrong = deepcopy(permit)
    wrong["operation_digest"] = "sha256:" + "d" * 64
    assert api.post(PERMIT_PATH, json=wrong, headers=token_header).status_code == 403
    assert post_recipient(recipient, "transition", intent, token=OWNER).status_code == 403
    assert post_recipient(recipient, "transition", intent | {"task": "forbidden"}).status_code == 403
    ack = post_recipient(recipient, "transition", intent).json()
    owner._complete(platform, "operator", intent, ack)
    assert post_recipient(recipient, "resident", subject).json()["status"] == "resident"
    owner_transport.partition = True
    began = time.monotonic()
    wait_for(lambda: post_recipient(recipient, "resident", subject).json()["status"] == "absent", seconds=3)
    assert time.monotonic() - began < 2.5
    owner_transport.partition = False
    time.sleep(0.3)
    assert post_recipient(recipient, "resident", subject).json()["status"] == "absent"
    assert post_recipient(recipient, "reconcile", intent).json() is None
    assert owner.read(platform, principal_id="operator", session_id=row["id"])["runtime_observation"] == "absent"


def test_real_owner_scope_revocation_during_residence(composition):
    platform, owner, scope, args, api, recipient, transport, _, directory = composition
    row = opened(owner, platform, args)
    active = transition(owner, platform, row, "attach")
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", row["id"])).value
    subject = {"principal_id": "operator", "session_id": row["id"], "binding_digest": record["binding_digest"], "attempt_id": active["attempt_id"]}
    scope.allowed = False
    wait_for(lambda: post_recipient(recipient, "resident", subject).json()["status"] == "absent")
    assert api.post(PERMIT_PATH, json=permit_body(subject), headers={"Authorization": "Bearer " + OWNER}).status_code == 403


def test_pending_owner_refusal_never_reissues_recipient_intent(composition):
    platform, owner, scope, args, api, recipient, transport, _, directory = composition
    row = opened(owner, platform, args)
    intent = _intent(platform, owner, row)
    scope.allowed = False
    assert post_recipient(recipient, "transition", intent).status_code == 503
    scope.allowed = True
    assert post_recipient(recipient, "transition", intent).json() is None
    assert post_recipient(recipient, "reconcile", intent).json() is None
    with sqlite3.connect(directory / "recipient.db") as journal:
        assert journal.execute("SELECT count(*) FROM operations WHERE acknowledgement IS NULL").fetchone()[0] == 1
        assert journal.execute("SELECT count(*) FROM residents").fetchone()[0] == 0


def test_delayed_turn_permit_holds_unknown_without_replaying(composition):
    platform, owner, scope, args, api, recipient, transport, owner_transport, directory = composition
    row = opened(owner, platform, args)
    active = transition(owner, platform, row, "attach")
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", row["id"])).value
    ref = scope.prepare(record | {"session_id": row["id"]}, receipt_id="delayed-input", kind="turn-input",
                        attempt_id=active["attempt_id"], operation_id=None, data_class="C0")
    # Owner still has a current Job and independent heartbeat. The exact
    # effect-permit check is delayed beyond its fixed one-second deadline.
    owner_transport.effect_delay = 1.2
    began = time.monotonic()
    unknown = transition(owner, platform, active, "turn", input_receipt=ref)
    elapsed = time.monotonic() - began
    assert unknown["state"] == "unknown" and unknown["pending_operation"]["operation"] == "turn"
    interrupted = [item[1] for item in owner_transport.observations if item[0] == "interrupted" and item[2] == "effect"]
    assert interrupted and 0.9 <= interrupted[-1] < 1.2
    print(f"Castle delayed turn: permit interrupted after {interrupted[-1]:.3f}s; owner returned unknown after {elapsed:.3f}s")
    owner_transport.effect_delay = 0
    wait_for(lambda: owner.read(platform, principal_id="operator", session_id=row["id"])["runtime_observation"] == "absent")
    reconciled = owner.reconcile(platform, principal_id="operator", session_id=row["id"], expected_revision=unknown["revision"],
                                 operation_id=unknown["pending_operation"]["operation_id"])
    assert reconciled["state"] == "unknown" and reconciled["runtime_observation"] == "absent"
    assert transition(owner, platform, active, "turn", input_receipt=ref)["state"] == "unknown"
    assert len(transport.operations) == 2
    with sqlite3.connect(directory / "recipient.db") as journal:
        assert journal.execute("SELECT count(*) FROM operations WHERE acknowledgement IS NULL").fetchone()[0] == 1


def test_job_cancellation_revokes_resident(composition):
    platform, owner, scope, args, api, recipient, transport, _, directory = composition
    row = opened(owner, platform, args)
    active = transition(owner, platform, row, "attach")
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", row["id"])).value
    subject = {"principal_id": "operator", "session_id": row["id"], "binding_digest": record["binding_digest"], "attempt_id": active["attempt_id"]}
    platform.cancel(args["job_id"])
    wait_for(lambda: post_recipient(recipient, "resident", subject).json()["status"] == "absent")
    assert owner.read(platform, principal_id="operator", session_id=row["id"])["authority_current"] is False


def test_recipient_does_not_admit_higher_class(composition):
    platform, owner, scope, args, api, recipient, transport, _, directory = composition
    platform.submit("change-assessment", "C2-canary", "operator", "C2-job", is_operator=True, input_class="C2")
    job = Worker(platform).claim()
    assert job is not None
    result = api.post(BASE, headers=HEADERS, json=args | {"job_id": job.id, "expected_generation": job.generation,
                           "expected_attempt": job.attempts, "idempotency_key": "C2-open"})
    assert result.status_code == 403 and result.json()["detail"]["code"] == "session_capability_blocked"
    assert not transport.operations


def test_receiver_restart_cannot_revive_confirmed_runtime(composition):
    platform, owner, _, args, api, recipient, transport, _, directory = composition
    row = opened(owner, platform, args)
    intent = _intent(platform, owner, row)
    ack = post_recipient(recipient, "transition", intent).json()
    assert ack["state"] == "active"
    owner._complete(platform, "operator", intent, ack)
    receiver = transport.restart()
    assert post_recipient(receiver, "resident", identity(intent)).json()["status"] == "absent"
    assert post_recipient(receiver, "reconcile", intent).json() is None
    assert post_recipient(receiver, "transition", intent).json() is None
    active = owner.read(platform, principal_id="operator", session_id=row["id"])
    assert active["state"] == "active" and active["runtime_observation"] == "absent"
    closed = transition(owner, platform, active, "close")
    assert closed["state"] == "closed"


def test_journal_restart_holds_unknown_and_previous_resident(tmp_path):
    # Journal crash-shaped fixture: no actual provider/child exists after the
    # C0 process dies. An old operation remains recorded and no live handle
    # may be inferred from its previous acknowledgement.
    directory = tmp_path / "journal"
    journal = Journal(directory)
    from sovite.interactive_sessions import _hash
    subject = {"principal_id": "operator", "session_id": "is_" + "a" * 40,
               "binding_digest": "sha256:" + "b" * 64, "attempt_id": "attempt_a"}
    with journal.db:
        journal.db.execute("INSERT INTO residents VALUES (?,?,?,'resident')", (subject["session_id"], _hash(subject), "c0_a"))
        journal.db.execute("INSERT INTO operations VALUES (?,?,NULL)", ("op_a", "digest_a"))
    journal.close()
    reopened = Journal(directory)
    try:
        assert reopened.resident(subject)[2] == "absent"
        assert reopened.db.execute("SELECT acknowledgement FROM operations WHERE id='op_a'").fetchone() == (None,)
    finally:
        reopened.close()
