"""Adversarial races and lost responses for remote lease mutations.

pull and start races live in test_execution_leases. These cases cover renew,
handback and complete through the same owner rows. The lock-wait cases run on
PostgreSQL, where the losing transaction is observed waiting on a real lock.
The interleaving cases run on both databases: they commit a competing change
between the artifact write and the final completion transaction.
"""
from __future__ import annotations

import time

import pytest
from sqlalchemy import select

from sovite.db import AuditEvent, GrantState, Job, WorkerExecutionLease, WorkerExecutionOperation
from sovite.lease_service import ExecutionContext, LeaseService
from sovite.remote_execution import RemoteExecution
from sovite.service import PlatformError
from test_execution_leases import _pg_race, owner, snapshot  # noqa: F401
from test_migrations import database  # noqa: F401
from test_policy_v1alpha2 import bundle as gateway_bundle  # noqa: F401
from test_worker_remote_boundary import admit_agent_http_owner

# The agent-http profile replaces the bundle, so one starting bundle is enough.
pytestmark = pytest.mark.parametrize("owner", ["direct"], indirect=True)
POSTGRESQL = pytest.mark.parametrize("database", ["postgresql"], indirect=True)
RESULT = {"output": "synthetic result"}
# complete() checks authority, writes the artifact, then takes the lock again to
# commit. A completion that must win holds the lock in that second transaction.
FINAL = 2


@pytest.fixture
def started(owner):  # noqa: F811
    """One started agent-http attempt, held by an external worker."""
    admit_agent_http_owner(owner)
    job = owner.platform.submit("native-code-review", "synthetic race task", "operations",
                                "race-submit", input_class="C2")
    owner.remote = RemoteExecution(owner.platform)
    owner.job_id = job.id
    owner.attempt = begin(owner, owner.instance)
    return owner


def begin(owner, instance):  # noqa: F811
    owner.clock[0] = max(owner.clock[0], time.time() + 1)
    reserved = owner.remote.leases.reserve(principal=owner.principal, instance_id=instance,
        operation_id="pull", external_profile="agent-http-v1")
    assert reserved["state"] == "reserved"
    identity = {key: reserved["job"][key] for key in ("job_id", "generation", "fence")}
    begun = owner.remote.leases.start(principal=owner.principal,
        context=ExecutionContext(instance, "start", **identity), external_profile="agent-http-v1")
    assert begun["state"] == "started"
    return {"instance_id": instance, **identity}


def context(owner, operation):  # noqa: F811
    return ExecutionContext(operation_id=operation, **owner.attempt)


def complete(owner, operation="complete", *, outcome="completed", error=None, result=RESULT):  # noqa: F811
    return owner.remote.complete(owner.principal, context(owner, operation), outcome=outcome,
        result_value=result if outcome == "completed" else None, error_code=error)


def renew(owner, operation="renew"):  # noqa: F811
    return owner.remote.renew(owner.principal, context(owner, operation))


def handback(owner, operation="handback"):  # noqa: F811
    return owner.remote.handback(owner.principal, context(owner, operation))


def cancel(owner):  # noqa: F811
    owner.platform.cancel(owner.job_id)
    return {"state": "control"}


def inhibit(owner):  # noqa: F811
    owner.platform.inhibit(owner.platform.get_job(owner.job_id).grant_id, "race fixture stop")
    return {"state": "control"}


def rows(owner):  # noqa: F811
    with owner.platform.db.sessions() as session:
        return (session.get(Job, owner.job_id), session.get(WorkerExecutionLease, owner.job_id),
                {row.operation_id: row for row in session.scalars(select(WorkerExecutionOperation))},
                [row.action for row in session.scalars(select(AuditEvent).order_by(AuditEvent.sequence))])


def split(results):
    refusals = [value for value in results if isinstance(value, PlatformError)]
    accepted = [value for value in results if isinstance(value, dict)]
    assert len(refusals) + len(accepted) == len(results), results
    return accepted, refusals


def assert_one_terminal_transition(owner):  # noqa: F811
    _job, lease, journal, actions = rows(owner)
    assert lease.phase == "finished" and lease.lease_until == 0
    ended = [row for row in journal.values() if row.operation_kind in {"complete", "handback"}]
    assert len(ended) == 1
    assert (actions.count("task.execution_completed")
            + actions.count("task.execution_handed_back")) == 1
    assert owner.platform.db.verify_audit()["valid"]


@POSTGRESQL
def test_pg_same_key_completions_commit_once_and_agree(started, monkeypatch):
    results = _pg_race(started, monkeypatch, lambda: complete(started), lambda: complete(started),
                       hold_on=FINAL)
    assert results[0] == results[1] and results[0]["state"] == "completed"
    assert_one_terminal_transition(started)
    assert rows(started)[3].count("result.release_authorized") == 1


@POSTGRESQL
def test_pg_same_key_different_result_conflicts(started, monkeypatch):
    accepted, refusals = split(_pg_race(started, monkeypatch, lambda: complete(started),
        lambda: complete(started, result={"output": "other"}), allow_refusal=True, hold_on=FINAL))
    assert len(accepted) == 1 and [item.code for item in refusals] == ["idempotency_conflict"]
    assert rows(started)[0].artifact_sha256 == accepted[0]["artifact_sha256"]
    assert_one_terminal_transition(started)


@POSTGRESQL
@pytest.mark.parametrize("first,second", [
    ("completed", "failed"), ("failed", "completed"), ("complete", "handback"),
    ("handback", "complete"), ("handback", "handback-2")])
def test_pg_competing_terminal_operations_have_one_winner(started, monkeypatch, first, second):
    calls = {
        "completed": lambda: complete(started, "completed"),
        "failed": lambda: complete(started, "failed", outcome="failed", error="execution_failed"),
        "complete": lambda: complete(started),
        "handback": lambda: handback(started),
        "handback-2": lambda: handback(started, "handback-2"),
    }
    accepted, refusals = split(_pg_race(started, monkeypatch, calls[first], calls[second],
        allow_refusal=True, hold_on=1 if first == "handback" else FINAL))
    assert len(accepted) == 1 and [item.code for item in refusals] == ["execution_fenced"]
    assert_one_terminal_transition(started)
    job, _lease, journal, _actions = rows(started)
    assert first in journal and second not in journal, "the lock holder must win"
    assert job.status == accepted[0].get("disposition", accepted[0]["state"])
    assert (job.status == "completed") is (job.artifact_sha256 is not None)


@POSTGRESQL
@pytest.mark.parametrize("control", [cancel, inhibit])
@pytest.mark.parametrize("operation", [renew, complete, handback])
def test_pg_control_change_first_never_renews_or_releases(started, monkeypatch, control, operation):
    results = _pg_race(started, monkeypatch, lambda: control(started), lambda: operation(started),
                       allow_refusal=True)
    accepted, _refusals = split(results)
    job, lease, journal, actions = rows(started)
    assert {"state": "control"} in accepted
    assert job.cancel_requested and job.artifact_sha256 is None and job.public_projection is None
    assert "result.release_authorized" not in actions
    if operation is renew:
        assert "renew" not in journal and lease.phase == "started"
    else:
        assert job.status not in {"completed", "retry_wait", "queued"}


@POSTGRESQL
@pytest.mark.parametrize("other", [complete, handback])
def test_pg_renewal_never_revives_an_ended_attempt(started, monkeypatch, other):
    accepted, refusals = split(_pg_race(started, monkeypatch, lambda: other(started),
        lambda: renew(started), allow_refusal=True, hold_on=FINAL if other is complete else 1))
    assert len(accepted) == 1 and [item.code for item in refusals] == ["execution_fenced"]
    assert_one_terminal_transition(started)
    assert rows(started)[0].lease_until is None


@POSTGRESQL
def test_pg_one_operation_key_cannot_name_two_operations(started, monkeypatch):
    accepted, refusals = split(_pg_race(started, monkeypatch, lambda: renew(started, "shared"),
        lambda: handback(started, "shared"), allow_refusal=True))
    assert [item["state"] for item in accepted] == ["renewed"]
    assert [item.code for item in refusals] == ["idempotency_conflict"]
    assert rows(started)[1].phase == "started"


def interleave(owner, monkeypatch, competitor):  # noqa: F811
    """Commit ``competitor`` after the artifact write, before completion."""
    original = owner.platform.store.put
    seen = []

    def put(job_id, value):
        stored = original(job_id, value)
        if not seen:
            seen.append(stored)
            competitor()
        return stored

    monkeypatch.setattr(owner.platform.store, "put", put)
    return seen


@pytest.mark.parametrize("control", [cancel, inhibit])
def test_control_change_after_artifact_write_prevents_release(started, monkeypatch, control):
    stored = interleave(started, monkeypatch, lambda: control(started))
    result = complete(started)
    assert stored, "the competing change did not run"
    job, _lease, _journal, actions = rows(started)
    assert result["state"] in {"cancelled", "blocked"} and "artifact_sha256" not in result
    assert job.artifact_key is None and job.artifact_sha256 is None and job.public_projection is None
    assert "result.release_authorized" not in actions


def test_same_key_completion_during_artifact_write_returns_one_result(started, monkeypatch):
    inner = []
    interleave(started, monkeypatch, lambda: inner.append(complete(started)))
    assert complete(started) == inner[0] and inner[0]["state"] == "completed"
    assert_one_terminal_transition(started)


def test_grant_revoked_without_cancellation_still_prevents_release(started, monkeypatch):
    # platform.inhibit also requests cancellation. Revoke only the grant row, so
    # the final authority check is the one guard left.
    def revoke():
        with started.platform.db.sessions.begin() as session:
            grant_id = session.get(Job, started.job_id).grant_id
            row = session.get(GrantState, grant_id)
            if row is None:
                row = GrantState(id=grant_id)
                session.add(row)
            row.inhibited, row.reason, row.updated_at = True, "race fixture revoke", time.time()

    interleave(started, monkeypatch, revoke)
    result = complete(started)
    assert (result["state"], result["error_code"]) == ("blocked", "grant_inhibited")
    job, _lease, _journal, actions = rows(started)
    assert job.artifact_sha256 is None and "result.release_authorized" not in actions


@pytest.mark.parametrize("field", ["lease_until", "execution_deadline"])
def test_renewal_cannot_extend_an_expired_attempt(started, field):
    with started.platform.db.sessions.begin() as session:
        past = time.time() - 1
        setattr(session.get(WorkerExecutionLease, started.job_id), field, past)
        if field == "lease_until":
            session.get(Job, started.job_id).lease_until = past
    before = snapshot(started.platform)
    with pytest.raises(PlatformError) as caught:
        renew(started)
    assert caught.value.code == "execution_fenced"
    assert snapshot(started.platform) == before


def test_handback_after_artifact_write_fences_the_completion(started, monkeypatch):
    interleave(started, monkeypatch, lambda: handback(started))
    with pytest.raises(PlatformError) as caught:
        complete(started)
    assert caught.value.code == "execution_fenced"
    assert rows(started)[0].artifact_sha256 is None
    assert_one_terminal_transition(started)


def test_expiry_during_artifact_write_fences_the_completion(started, monkeypatch):
    def expire():
        with started.platform.db.sessions.begin() as session:
            past = time.time() - 1
            session.get(Job, started.job_id).lease_until = past
            session.get(WorkerExecutionLease, started.job_id).lease_until = past

    interleave(started, monkeypatch, expire)
    with pytest.raises(PlatformError) as caught:
        complete(started)
    assert caught.value.code == "execution_fenced"
    job, lease, journal, actions = rows(started)
    assert job.status == "running" and job.artifact_sha256 is None and lease.phase == "started"
    assert "complete" not in journal and "result.release_authorized" not in actions


@pytest.mark.parametrize("operation", [renew, handback, complete])
def test_lost_response_replays_the_committed_result(started, operation):
    first = operation(started)
    committed = snapshot(started.platform)
    reopened = RemoteExecution(started.platform)
    started.remote = reopened
    assert operation(started) == first
    assert snapshot(started.platform) == committed


@pytest.mark.parametrize("operation", [renew, handback, complete])
def test_rolled_back_operation_leaves_no_trace_and_can_be_retried(started, monkeypatch, operation):
    before = snapshot(started.platform)
    original = started.platform.db.audit
    with monkeypatch.context() as patch:
        def fail(session, *args, **kwargs):
            original(session, *args, **kwargs)
            raise RuntimeError("synthetic failure before commit")
        patch.setattr(started.platform.db, "audit", fail)
        with pytest.raises(RuntimeError, match="before commit"):
            operation(started)
    assert snapshot(started.platform) == before
    assert operation(started)["state"] in {"renewed", "handed_back", "completed"}


def test_uncertain_external_execution_is_never_offered_again(started):
    result = complete(started, outcome="retryable_failure", error="external_execution_uncertain")
    assert (result["state"], result["error_code"]) == ("blocked", "execution_uncertain")
    # The clock is well past any retry delay, so only the hold prevents a pull.
    started.clock[0] += 86400
    again = started.remote.leases.reserve(principal=started.principal, instance_id="second",
        operation_id="pull", external_profile="agent-http-v1")
    assert again == {"state": "idle"}
    assert rows(started)[0].attempts == 1


def test_expired_external_attempt_is_held_and_its_worker_stays_fenced(started):
    with started.platform.db.sessions.begin() as session:
        past = time.time() - 1
        session.get(Job, started.job_id).lease_until = past
        session.get(WorkerExecutionLease, started.job_id).lease_until = past
    LeaseService(started.platform, "sweeper", {}).recover_expired()
    job = rows(started)[0]
    assert (job.status, job.error_code) == ("blocked", "execution_uncertain")
    before = snapshot(started.platform)
    for operation in (renew, handback, complete):
        with pytest.raises(PlatformError) as caught:
            operation(started)
        assert caught.value.code in {"execution_fenced", "execution_scope_denied"}
    assert snapshot(started.platform) == before
