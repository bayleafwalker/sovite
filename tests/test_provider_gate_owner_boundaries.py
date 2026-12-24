"""The program ledger gate fences private owner effects on already-running Jobs."""
from copy import deepcopy
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from sovite.db import Job, MetadataRow, WorkerExecutionLease
from sovite.dispatch_coordinator import DispatchUncertain, _key
from sovite.interactive_sessions import SessionOwnerError, _hash, _operation_key, _session_key
from sovite.provider_effects import MEDIATED, ROUTES, request_allowed, route_allowed, route_for
from sovite.service import PlatformError
from test_dispatch_coordinator import _gateway_setup, _proof, _setup, TASK, gateway_bundle  # noqa: F401
from test_interactive_sessions import opened, session_owner, transition  # noqa: F401
from test_operator_recipes import installed  # noqa: F401
from test_provider_effects import set_gate
from test_repository_currentness_gateway import attach

MODES = ["census", "active", "inhibited"]


def assert_mediated_lease(platform, job, *, governed):
    with platform.db.sessions() as session:
        current = session.get(Job, job.id)
        lease = session.get(WorkerExecutionLease, job.id)
        assert current.status == "running" and current.attempts == 1
        assert lease.phase == "started" and current.lease_owner == job.lease_owner
        assert ROUTES[route_for(current.resolved)] == MEDIATED
        # A mediated Job may still finish under the gate. The permission to
        # make another provider request is deliberately stricter.
        assert route_allowed(session, current.resolved)
        assert request_allowed(session, current.resolved) == (not governed)
        assert current.artifact_key is None and current.artifact_sha256 is None


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("point,state,reserves,marks,entries", [
    ("before-reserve", None, 0, 0, 0),
    ("after-reserve", "held", 1, 0, 0),
    ("after-mark", "dispatched", 1, 1, 0),
    ("provider-callback", "worker_uncertain", 1, 1, 1),
])
def test_mediated_dispatch_gate_denies_new_request(installed, mode, point, state, reserves, marks, entries):
    platform, coordinator, deps, job = _setup(installed)
    attach(SimpleNamespace(platform=platform, job=job))
    assert_mediated_lease(platform, job, governed=False)
    key, proof = _key(job.id, _proof(job).attempt_id), _proof(job)
    budget, worker = deps[1], deps[2]
    mark_calls, worker_entries, provider_calls = [], [], []
    reserve, mark = budget.reserve, budget.mark_dispatched

    def reserve_with_gate(**kwargs):
        reservation = reserve(**kwargs)
        if point == "after-reserve":
            set_gate(platform.db, mode)
        return reservation

    def mark_with_gate(**kwargs):
        mark_calls.append((kwargs["key"], kwargs["reservation_id"]))
        result = mark(**kwargs)
        if point == "after-mark":
            set_gate(platform.db, mode)
        return result

    def provider_boundary(**kwargs):
        worker_entries.append(kwargs["job"].id)
        if point == "provider-callback":
            set_gate(platform.db, mode)
        kwargs["authorization_check"]()
        provider_calls.append(kwargs["job"].id)
        raise AssertionError("governing gate admitted a synthetic provider effect")

    budget.reserve, budget.mark_dispatched, worker.dispatch = reserve_with_gate, mark_with_gate, provider_boundary
    if point == "before-reserve":
        set_gate(platform.db, mode)
    with pytest.raises(DispatchUncertain):
        coordinator.dispatch(job.id, proof)
    assert_mediated_lease(platform, job, governed=True)
    assert len(budget.calls) == reserves and len(mark_calls) == marks and len(worker_entries) == entries
    assert provider_calls == []
    before = coordinator._read(key)
    if state is None:
        assert before is None
    else:
        assert before["state"] == state and before["reservation_id"] == "reservation-synthetic"
        assert budget.calls[0][1] == before["reserve_key"]
        if marks:
            assert mark_calls == [(before["dispatch_key"], before["reservation_id"])]
    # Retry must preserve the same durable state and external effect identity.
    with pytest.raises(DispatchUncertain):
        coordinator.dispatch(job.id, proof)
    assert coordinator._read(key) == before
    assert len(budget.calls) == reserves and len(mark_calls) == marks and len(worker_entries) == entries
    assert provider_calls == []


@pytest.mark.parametrize("mode", ["absent", "disabled"])
def test_mediated_dispatch_boundary_permitted_without_governing_gate(installed, mode):
    platform, coordinator, deps, job = _setup(installed)
    attach(SimpleNamespace(platform=platform, job=job))
    if mode == "disabled":
        set_gate(platform.db, mode)
    assert_mediated_lease(platform, job, governed=False)
    assert coordinator._boundary_recheck(job.id, deps[0].value, _proof(job)) is True


@pytest.mark.parametrize("mode", MODES)
def test_new_gateway_occurrence_gate_refuses_before_reservation(installed, gateway_bundle, mode):
    platform, coordinator, owner = _gateway_setup(installed, gateway_bundle)
    set_gate(platform.db, mode)
    with pytest.raises(PlatformError) as error:
        coordinator.admit(owner.occurrence, TASK)
    assert error.value.code == "dispatch_route_unavailable"
    assert coordinator.budget.calls == [] and coordinator.budget.mark_calls == [] and coordinator.worker.calls == 0
    with platform.db.sessions() as session:
        assert session.scalars(select(Job)).all() == []
        assert session.scalars(select(MetadataRow).where(MetadataRow.key.startswith("dispatch_occ_", autoescape=True))).all() == []


def session_record(platform, row):
    with platform.db.sessions() as session:
        return deepcopy(session.get(MetadataRow, _session_key("operator", row["id"])).value)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("operation", ["attach", "turn"])
def test_mediated_interactive_gate_denies_before_intent(session_owner, mode, operation):
    platform, job, owner, scope, supervisor, request = session_owner
    attach(SimpleNamespace(platform=platform, job=job))
    assert_mediated_lease(platform, job, governed=False)
    row = opened(owner, platform, request)
    options = {}
    runtime_check = None
    if operation == "turn":
        row = transition(owner, platform, row, "attach")
        runtime_check = supervisor.runtime_checks[row["attempt_id"]]
        assert runtime_check()
        record = session_record(platform, row)
        options["input_receipt"] = scope.prepare({**record, "session_id": row["id"]}, receipt_id="gate-input",
            kind="turn-input", attempt_id=row["attempt_id"], operation_id=None, data_class=row["input_class"])
    before = session_record(platform, row)
    count = len(supervisor.calls)
    set_gate(platform.db, mode)
    assert_mediated_lease(platform, job, governed=True)
    with pytest.raises(SessionOwnerError) as error:
        transition(owner, platform, row, operation, "gate-request", **options)
    assert error.value.status == 403 and error.value.code == "session_authority_stale"
    assert len(supervisor.calls) == count and supervisor.queries == []
    assert session_record(platform, row) == before
    with platform.db.sessions() as session:
        operation_id = _hash({"session_id": row["id"], "key": "gate-request"})
        assert session.get(MetadataRow, _operation_key(operation_id)) is None
    projection = owner.read(platform, principal_id="operator", session_id=row["id"])
    assert projection["authority_current"] is False and projection["revision"] == row["revision"]
    if runtime_check is not None:
        assert runtime_check() is False


def test_mediated_interactive_gate_after_committed_intent_denies_supervisor(session_owner, monkeypatch):
    platform, job, owner, _, supervisor, request = session_owner
    attach(SimpleNamespace(platform=platform, job=job))
    row = opened(owner, platform, request)
    authorize = owner._authorization

    def authorize_with_gate(*args, **kwargs):
        # The intent is committed but no supervisor has been contacted yet.
        assert session_record(platform, row)["state"] == "pending"
        set_gate(platform.db, "active")
        return authorize(*args, **kwargs)

    monkeypatch.setattr(owner, "_authorization", authorize_with_gate)
    result = transition(owner, platform, row, "attach", "gate-intent")
    assert result["state"] == "unknown" and result["authority_current"] is False
    assert supervisor.calls == [] and supervisor.queries == []
    before = session_record(platform, row)
    with pytest.raises(SessionOwnerError) as error:
        owner.reconcile(platform, principal_id="operator", session_id=row["id"], expected_revision=result["revision"],
                        operation_id=result["pending_operation"]["operation_id"])
    assert error.value.status == 403 and error.value.code == "session_authority_stale"
    assert supervisor.calls == [] and supervisor.queries == [] and session_record(platform, row) == before
