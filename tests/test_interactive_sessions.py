"""Private session intent, current Job authority and receipt-bound lifecycle."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import threading

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import inspect

from sovite.api import create_app
from sovite.db import Database, MetadataRow, WorkerExecutionLease
from sovite.interactive_sessions import InteractiveSessionOwner, SessionOwnerError, _session_key
from sovite.service import Platform
from sovite.worker import Worker
from test_operator_recipes import CALLER, TOKEN, installed  # noqa: F401

BASE = "/api/interactive-sessions"
HEADERS = {"Authorization": "Bearer " + TOKEN}
ENROLLMENT = "sha256:" + "b" * 64
CHECKSUM = "sha256:" + "c" * 64


class SyntheticScopeOwner:
    def __init__(self):
        self.enrollment = ENROLLMENT
        self.allowed = True
        self.receipts = {}

    def resolve(self, *, session, principal_id, job, lease, target_id):
        if not self.allowed or principal_id != "operator" or target_id != "target-a" or job.caller != "operator":
            return None
        return {"principal_id": principal_id, "job_id": job.id, "target_id": target_id,
                "enrollment_revision": self.enrollment, "scope_id": "private-scope-a", "owner_id": "keep-fixture"}

    def receipt(self, *, session, scope, receipt_id):
        return deepcopy(self.receipts.get(receipt_id))

    def prepare(self, record, *, receipt_id, kind, attempt_id, operation_id, data_class):
        binding = record["binding"]
        scope = binding["scope"]
        value = {"id": receipt_id, "sha256": CHECKSUM, "data_class": data_class, "owner_id": scope["owner_id"],
                 "scope_id": scope["scope_id"], "session_id": record["session_id"], "job_id": binding["job_id"],
                 "job_attempt": binding["job_attempt"], "kind": kind, "runtime_attempt_id": attempt_id,
                 "operation_id": operation_id, "binding_digest": record["binding_digest"]}
        self.receipts[receipt_id] = value
        return {"id": receipt_id, "sha256": CHECKSUM}


class SyntheticSupervisor:
    def __init__(self, scope, platform):
        self.scope = scope
        self.platform = platform
        self.calls = []
        self.observed = {}
        self.queries = []
        self.lose_reply = False
        self.after_effect = None
        self.corrupt_checkpoint = False
        self.runtime_checks = {}

    def available(self):
        return True

    def transition(self, *, operation, authorization_check, runtime_authorization_check):
        # An independent connection must already see the committed intent.
        with self.platform.db.sessions() as session:
            record = session.get(MetadataRow, _session_key("operator", operation["session_id"])).value
            assert record["pending"]["operation_id"] == operation["operation_id"]
            assert record["state"] == "pending"
        assert authorization_check()
        self.calls.append(deepcopy(operation))
        name = operation["operation"]
        self.runtime_checks[operation["attempt_id"]] = runtime_authorization_check
        assert runtime_authorization_check() is (name != "close")
        state = {"attach": "active", "turn": "active", "suspend": "suspended", "resume": "active", "close": "closed"}[name]
        checkpoint = None
        if name == "suspend":
            checkpoint = self.scope.prepare(operation, receipt_id="checkpoint-a", kind="checkpoint",
                                            attempt_id=operation["attempt_id"], operation_id=operation["operation_id"],
                                            data_class=operation["binding"]["checkpoint_class"])
            if self.corrupt_checkpoint:
                self.scope.receipts["checkpoint-a"]["scope_id"] = "foreign"
        observed = {key: operation[key] for key in ("schema_version", "operation_id", "session_id", "binding_digest", "attempt_id", "turn_id")}
        observed.update(state=state, runtime_handle="native-private-handle" if state == "active" else None, checkpoint=checkpoint)
        self.observed[operation["operation_id"]] = observed
        if self.after_effect:
            self.after_effect()
        if self.lose_reply:
            raise TimeoutError("private error data")
        return deepcopy(observed)

    def reconcile(self, *, operation):
        self.queries.append(deepcopy(operation))
        return deepcopy(self.observed.get(operation["operation_id"]))


@pytest.fixture
def session_owner(installed):
    platform, _, _ = installed
    platform.submit("change-assessment", "private-task-canary", "operator", "session-job", is_operator=True, input_class="C2")
    job = Worker(platform).claim()
    assert job is not None
    scope = SyntheticScopeOwner()
    supervisor = SyntheticSupervisor(scope, platform)
    owner = InteractiveSessionOwner(supervisor, scope)
    request = {"job_id": job.id, "target_id": "target-a", "enrollment_revision": ENROLLMENT,
               "expected_generation": job.generation, "expected_attempt": job.attempts, "idempotency_key": "open-a"}
    return platform, job, owner, scope, supervisor, request


def opened(owner, platform, request):
    return owner.open(platform, principal_id="operator", **request)


def transition(owner, platform, row, name, key=None, **extra):
    return owner.transition(platform, principal_id="operator", session_id=row["id"], expected_revision=row["revision"],
                            operation=name, idempotency_key=key or name, **extra)


def test_actual_private_operator_api_lifecycle_and_protected_receipts(session_owner):
    platform, job, owner, scope, supervisor, request = session_owner
    assert Database.schema_version == 10
    assert not {"interactive_sessions", "interactive_session_events"} & set(inspect(platform.db.engine).get_table_names(schema=platform.db.schema))
    with TestClient(create_app(platform.settings, platform, interactive_session_owner=owner)) as client:
        caller = {"Authorization": "Bearer " + CALLER}
        assert client.get(BASE + "/capability", headers=caller).status_code == 403
        assert client.post(BASE, headers=caller, json=request).status_code == 403
        assert client.post(BASE, headers=HEADERS, json=request | {"scope": {"foreign": True}}).status_code == 422
        assert client.get(BASE + "/capability", headers=HEADERS).json()["available"] is True
        response = client.post(BASE, headers=HEADERS, json=request)
        assert response.status_code == 200, response.text
        row = response.json()
        assert row["job_id"] == job.id and row["state"] == "open" and row["authority_current"] is True
        assert client.post(BASE, headers=HEADERS, json=request).json()["id"] == row["id"]
        assert client.post(BASE, headers=HEADERS, json=request | {"idempotency_key": "different"}).status_code == 409
        path = f"{BASE}/{row['id']}"
        assert client.get(path, headers=caller).status_code == 403
        assert client.get(BASE, headers=HEADERS).json()["items"][0]["id"] == row["id"]
        def move(operation, current, extra=None):
            response = client.post(path + "/transition", headers=HEADERS, json={"operation": operation,
                "expected_revision": current["revision"], "idempotency_key": operation, **(extra or {})})
            assert response.status_code == 200, response.text
            assert "native-private-handle" not in response.text and "private-task-canary" not in response.text
            return response.json()
        active = move("attach", row)
        assert active["state"] == "active" and active["attempt_id"] == row["attempt_id"]
        first_runtime = supervisor.runtime_checks[active["attempt_id"]]
        assert first_runtime()
        with platform.db.sessions() as db:
            internal = db.get(MetadataRow, _session_key("operator", row["id"])).value
        turn_input = scope.prepare({**internal, "session_id": row["id"]}, receipt_id="input-a", kind="turn-input",
                                   attempt_id=active["attempt_id"], operation_id=None, data_class=active["input_class"])
        turn = move("turn", active, {"input_receipt": turn_input})
        assert turn["turn_id"] != active["turn_id"]
        with pytest.raises(SessionOwnerError):
            transition(owner, platform, turn, "turn", "new-turn-key", input_receipt=turn_input)
        suspended = move("suspend", turn)
        assert suspended["state"] == "suspended" and not first_runtime()
        assert suspended["checkpoint_refs"] == [{"id": "checkpoint-a", "sha256": CHECKSUM, "data_class": suspended["checkpoint_class"],
                                                "owner_id": "keep-fixture", "runtime_attempt_id": active["attempt_id"]}]
        resumed = move("resume", suspended)
        assert resumed["state"] == "active" and resumed["attempt_id"] != suspended["attempt_id"]
        assert not first_runtime() and supervisor.runtime_checks[resumed["attempt_id"]]()
        closed = move("close", resumed)
        assert closed["state"] == "closed" and not supervisor.runtime_checks[resumed["attempt_id"]]()
        assert client.get(path, headers=HEADERS).json() == closed
        assert client.post(path + "/transition", headers=HEADERS, json={"operation": "attach", "expected_revision": closed["revision"], "idempotency_key": "new-start"}).status_code == 409
    assert len(supervisor.calls) == 5
    assert platform.db.verify_audit()["valid"]


def test_concurrent_lost_response_restart_and_same_key_observation_only(session_owner):
    platform, _, owner, scope, supervisor, request = session_owner
    row = opened(owner, platform, request)
    entered, finish = threading.Event(), threading.Event()
    def delay():
        entered.set()
        assert finish.wait(10)
    supervisor.after_effect = delay
    supervisor.lose_reply = True
    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            first = pool.submit(transition, owner, platform, row, "attach", "stable-key")
            assert entered.wait(10)
            repeated = transition(owner, platform, row, "attach", "stable-key")
            assert repeated["state"] == "pending"
            with pytest.raises(SessionOwnerError):
                transition(owner, platform, repeated, "attach", "new-key")
        finally:
            finish.set()
        unknown = first.result(timeout=10)
    assert unknown["state"] == "unknown"
    assert len(supervisor.calls) == 1
    restarted = Platform(platform.settings)
    restarted.initialize()
    fresh = InteractiveSessionOwner(supervisor, scope)
    try:
        status = fresh.read(restarted, principal_id="operator", session_id=row["id"])
        assert status == unknown
        with pytest.raises(SessionOwnerError):
            fresh.reconcile(restarted, principal_id="operator", session_id=row["id"],
                            expected_revision=status["revision"], operation_id="sha256:" + "0" * 64)
        recovered = fresh.reconcile(restarted, principal_id="operator", session_id=row["id"],
                                    expected_revision=status["revision"], operation_id=status["pending_operation"]["operation_id"])
        assert recovered["state"] == "active"
        assert len(supervisor.calls) == 1 and len(supervisor.queries) == 1
        replay = transition(fresh, restarted, row, "attach", "stable-key")
        assert replay == recovered and len(supervisor.calls) == 1
        with pytest.raises(SessionOwnerError, match="refused"):
            transition(fresh, restarted, row, "suspend", "stable-key")
    finally:
        restarted.db.engine.dispose()


@pytest.mark.parametrize("change", ["grant", "fence", "scope", "enrollment"])
def test_revoked_scope_or_old_worker_fence_rejects_effect(session_owner, change):
    platform, job, owner, scope, supervisor, request = session_owner
    row = opened(owner, platform, request)
    if change == "grant":
        platform.inhibit(job.grant_id, "test revocation")
    elif change == "fence":
        with platform.db.sessions.begin() as db:
            db.get(WorkerExecutionLease, job.id).fence = "d" * 32
    elif change == "scope":
        scope.allowed = False
    else:
        scope.enrollment = "sha256:" + "d" * 64
    with pytest.raises(SessionOwnerError) as error:
        transition(owner, platform, row, "attach")
    assert error.value.status == 403 and not supervisor.calls
    with pytest.raises(SessionOwnerError):
        owner.read(platform, principal_id="foreign", session_id=row["id"])
    if change in {"grant", "fence"}:
        assert owner.read(platform, principal_id="operator", session_id=row["id"])["authority_current"] is False
    else:
        with pytest.raises(SessionOwnerError):
            owner.read(platform, principal_id="operator", session_id=row["id"])


def test_revocation_during_effect_keeps_uncertain_intent_and_no_new_effect(session_owner):
    platform, job, owner, _, supervisor, request = session_owner
    row = opened(owner, platform, request)
    supervisor.after_effect = lambda: platform.inhibit(job.grant_id, "revoked during supervisor operation")
    result = transition(owner, platform, row, "attach")
    assert result["state"] == "unknown" and not result["authority_current"]
    assert not supervisor.runtime_checks[row["attempt_id"]]()
    with pytest.raises(SessionOwnerError):
        owner.reconcile(platform, principal_id="operator", session_id=row["id"], expected_revision=result["revision"],
                        operation_id=result["pending_operation"]["operation_id"])
    assert len(supervisor.calls) == 1 and not supervisor.queries


def test_bad_checkpoint_receipt_holds_and_exact_receipt_can_reconcile(session_owner):
    platform, _, owner, scope, supervisor, request = session_owner
    row = transition(owner, platform, opened(owner, platform, request), "attach")
    supervisor.corrupt_checkpoint = True
    unknown = transition(owner, platform, row, "suspend")
    assert unknown["state"] == "unknown" and unknown["checkpoint_refs"] == []
    assert len(supervisor.calls) == 2
    scope.receipts["checkpoint-a"]["scope_id"] = "private-scope-a"
    result = owner.reconcile(platform, principal_id="operator", session_id=row["id"], expected_revision=unknown["revision"],
                             operation_id=unknown["pending_operation"]["operation_id"])
    assert result["state"] == "suspended" and result["checkpoint_refs"][0]["sha256"] == CHECKSUM
    assert len(supervisor.calls) == 2
    scope.receipts["checkpoint-a"]["data_class"] = "C0"
    with pytest.raises(SessionOwnerError):
        transition(owner, platform, result, "resume")


def test_default_unavailable_hosted_denial_and_wrong_expected_binding(session_owner):
    platform, _, owner, _, supervisor, request = session_owner
    with TestClient(create_app(platform.settings, platform)) as client:
        assert client.get(BASE + "/capability", headers=HEADERS).json()["available"] is False
        assert client.post(BASE, headers=HEADERS, json=request).status_code == 503
        assert client.get(BASE, headers=HEADERS).status_code == 503
    for changed in ({"expected_attempt": request["expected_attempt"] + 1}, {"expected_generation": "sha256:" + "0" * 64},
                    {"enrollment_revision": "sha256:" + "0" * 64}):
        with pytest.raises(SessionOwnerError):
            opened(owner, platform, request | changed)
    with TestClient(create_app(platform.settings, platform, interactive_session_owner=owner), base_url="https://testserver") as client:
        assert client.post("/api/auth/session", json={"token": TOKEN}).status_code == 200
        assert client.post(BASE, json=request).status_code == 403  # cookie mutation requires exact origin
        platform.settings.hosting_envelope_path = "/synthetic/hosted-envelope"
        try:
            assert client.get(BASE + "/capability", headers=HEADERS).status_code == 403
            assert client.post(BASE, headers=HEADERS, json=request).status_code == 403
        finally:
            platform.settings.hosting_envelope_path = None
    assert not supervisor.calls


def test_restart_after_committed_intent_never_dispatches_again(session_owner):
    platform, _, owner, scope, supervisor, request = session_owner
    row = opened(owner, platform, request)
    # Model process death at the exact boundary after durable intent and before
    # any supervisor request. The next process cannot prove that boundary.
    result, intent = owner._intent(platform, "operator", row["id"], row["revision"], "attach", "crash-key", None)
    assert result is None and not supervisor.calls
    restarted = Platform(platform.settings)
    restarted.initialize()
    fresh = InteractiveSessionOwner(supervisor, scope)
    try:
        pending = fresh.read(restarted, principal_id="operator", session_id=row["id"])
        assert pending["state"] == "pending"
        assert pending["pending_operation"]["operation_id"] == intent["operation_id"]
        assert transition(fresh, restarted, row, "attach", "crash-key")["state"] == "pending"
        unknown = fresh.reconcile(restarted, principal_id="operator", session_id=row["id"],
                                  expected_revision=pending["revision"], operation_id=intent["operation_id"])
        assert unknown["state"] == "unknown" and not supervisor.calls and len(supervisor.queries) == 1
        with pytest.raises(SessionOwnerError):
            transition(fresh, restarted, unknown, "close", "new-key")
    finally:
        restarted.db.engine.dispose()


def test_retracted_schema11_and_corrupt_session_metadata_fail_closed(session_owner):
    from sovite.db import DatabaseSchemaError
    platform, _, owner, _, supervisor, request = session_owner
    row = opened(owner, platform, request)
    before = set(inspect(platform.db.engine).get_table_names(schema=platform.db.schema))
    with platform.db.sessions.begin() as db:
        db.get(MetadataRow, "schema_version").value = {"version": 11}
    try:
        for action in (platform.db.check, platform.db.migrate):
            with pytest.raises(DatabaseSchemaError) as error:
                action()
            assert error.value.code == "database_schema_newer"
        assert set(inspect(platform.db.engine).get_table_names(schema=platform.db.schema)) == before
    finally:
        with platform.db.sessions.begin() as db:
            db.get(MetadataRow, "schema_version").value = {"version": 10}
    with platform.db.sessions.begin() as db:
        entry = db.get(MetadataRow, _session_key("operator", row["id"]))
        entry.value = {**entry.value, "state": ["malformed"]}
    with pytest.raises(SessionOwnerError) as error:
        owner.read(platform, principal_id="operator", session_id=row["id"])
    assert error.value.status == 503 and not supervisor.calls
