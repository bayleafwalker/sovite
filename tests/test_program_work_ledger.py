"""Work ledger writers on synthetic rows; no provider or production authority."""
import ast
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Barrier

import pytest
from sqlalchemy import delete, event, insert, select, update
from sqlalchemy.exc import InvalidRequestError

from sovite.collection_transaction import owner_transaction
from sovite.db import Job, digest
from sovite.program_ledger import _mark_work_projection_unknown_in_transaction
from sovite.program_work_ledger import (_record_work_known_in_transaction as settle_in,
                                        _reserve_work_call_in_transaction as reserve_in)
from sovite.work_projection import (MAX_JOB_JSON_BYTES, _compare_actual_work_projection, _WorkProjectionUnavailable,
                                    projection_digest, validate_payload, work_projections_from_job)
from test_program_ledger_transactions import _prepare_args, _receipt_args, _seed_prepare_ready, schema  # noqa: F401

LEDGER = ("program_reservations", "program_slots", "program_call_intents", "program_work_projection_bindings",
          "program_call_receipts", "program_overflow_evidence")


@pytest.fixture
def ledger(schema):
    """An active synthetic gate and one started Work attempt with no calls yet."""
    _seed_prepare_ready(schema)
    db, tables, _ = schema
    with db.sessions.begin() as session:
        for name in ("program_call_intents", "program_slots", "program_reservations"):
            session.execute(delete(tables[name]))
        for name in ("program_budget_scopes", "program_policy_revisions"):
            session.execute(update(tables[name]).values(usd_limit_micro=10, allowance_limit_micro=10))
        job = session.get(Job, "job")
        job.resolved = {"repository_run": {**job.resolved["repository_run"], "max_cost_usd": 0.00001, "concurrency": 2}}
    return db, tables


def reserve_args(suffix="a", **changes):
    args = _prepare_args(suffix)
    context = args.pop("context")
    args.pop("purpose")
    args["job_id"] = args.pop("subject_id")
    return {**args, "usd_micro": 5, "allowance_micro": 5, **context, **changes}


def receipt_args(usd="3", allowance="4", call_id="new-call-a", **changes):
    value = {**_receipt_args(usd, allowance), "call_id": call_id, **changes}
    value.pop("receipt_digest")
    return {**value, "receipt_digest": digest(value), "job_id": "job"}


def reserve(db, suffix="a", **changes):
    with owner_transaction(db) as session:
        return reserve_in(db, session, **reserve_args(suffix, **changes))


def settle(db, *args, **kwargs):
    with owner_transaction(db) as session:
        return settle_in(db, session, **receipt_args(*args, **kwargs))


def snapshot(db, tables):
    with db.sessions() as session:
        state = {name: [dict(row) for row in session.execute(select(tables[name])).mappings()] for name in LEDGER}
        state["job"] = session.get(Job, "job").resolved
        state["audit"] = len(session.execute(select(tables["audit_events"].c.sequence)).all())
        state["gate"] = session.scalar(select(tables["program_gate_state"].c.mode))
    return state


def projections(db):
    return {item["call_id"]: item for item in
            snapshot_job(db)["repository_run"].get("program_ledger_projections_v1", [])}


def snapshot_job(db):
    with db.sessions() as session:
        return session.get(Job, "job").resolved


def edit_job(db, change):
    with db.sessions.begin() as session:
        job = session.get(Job, "job")
        value = json.loads(json.dumps(job.resolved))
        change(value["repository_run"])
        job.resolved = value


def agrees(db, call_id="new-call-a"):
    with owner_transaction(db) as session:
        return _compare_actual_work_projection(session, scope_id="scope", call_id=call_id)


def test_reserve_writes_rows_projection_and_binding_together(ledger):
    db, tables = ledger
    assert reserve(db) == ("created", "new-call-a")
    state = snapshot(db, tables)
    item = projections(db)["new-call-a"]
    assert (item["intent_state"], item["reservation_state"], item["slot_state"]) == ("committed", "reserved", "held")
    assert (item["reserved_usd_micro"], item["actual_usd_micro"], item["receipt_id"]) == ("5", None, None)
    assert state["program_work_projection_bindings"][0]["projection_digest"] == projection_digest(item)
    assert agrees(db) == "canonical_rows_agree"
    # The rest of the run record is preserved.
    assert state["job"]["repository_run"]["attempts"][0]["id"] == "attempt"


def test_repeated_reserve_changes_nothing_and_a_different_request_is_refused(ledger):
    db, tables = ledger
    reserve(db)
    before = snapshot(db, tables)
    assert reserve(db) == ("existing", "new-call-a")
    with pytest.raises(ValueError, match="idempotency conflict"):
        reserve(db, usd_micro=4)
    assert snapshot(db, tables) == before


def test_settlement_within_the_reservation_frees_the_slot(ledger):
    db, tables = ledger
    reserve(db)
    assert settle(db)[0] == "known_settled_unverified"
    item = projections(db)["new-call-a"]
    assert (item["intent_state"], item["reservation_state"], item["slot_state"]) == ("known", "settled", "released")
    assert (item["actual_usd_micro"], item["actual_allowance_micro"], item["projection_revision"]) == ("3", "4", "2")
    assert agrees(db) == "canonical_rows_agree"
    before = snapshot(db, tables)
    assert before["gate"] == "active"
    assert settle(db)[0] == "existing"
    with pytest.raises(ValueError, match="conflicting prior actual"):
        settle(db, "2", "4")
    assert snapshot(db, tables) == before


@pytest.mark.parametrize("actual", [("6", "1"), ("1", "6"), ("6", "6")])
def test_overrun_keeps_the_hold_and_inhibits_the_scope(ledger, actual):
    db, tables = ledger
    reserve(db)
    assert settle(db, *actual)[0] == "known_unresolved_unverified"
    item = projections(db)["new-call-a"]
    assert (item["reservation_state"], item["slot_state"], item["receipt_id"]) == ("unknown", "unknown", "receipt")
    assert (item["actual_usd_micro"], item["actual_allowance_micro"]) == actual
    assert agrees(db) == "canonical_rows_agree"
    assert snapshot(db, tables)["gate"] == "inhibited"
    with pytest.raises(ValueError, match="gate unavailable"):
        reserve(db, "b")


def test_overflow_keeps_exact_evidence_and_blocks_later_comparison(ledger):
    db, tables = ledger
    reserve(db)
    assert settle(db, str(1 << 63), "1")[0] == "known_unresolved_unverified"
    state = snapshot(db, tables)
    assert state["program_overflow_evidence"][0]["usd_decimal"] == str(1 << 63) and state["gate"] == "inhibited"
    item = projections(db)["new-call-a"]
    assert (item["slot_state"], item["actual_usd_micro"], item["receipt_id"]) == ("unknown", None, None)
    with pytest.raises(_WorkProjectionUnavailable):
        agrees(db)


def test_late_receipt_after_the_attempt_ended_keeps_the_unknown_hold(ledger):
    db, tables = ledger
    reserve(db)
    with owner_transaction(db) as session:
        payload = _mark_work_projection_unknown_in_transaction(
            db, session, validate_payload(projections(db)["new-call-a"]), job_id="job", attempt_id="attempt")
        job = session.get(Job, "job", with_for_update=True)
        value = json.loads(json.dumps(job.resolved))
        value["repository_run"]["program_ledger_projections_v1"] = [payload]
        value["repository_run"]["attempts"][0]["state"] = "uncertain"
        job.resolved, job.status, job.lease_owner, job.lease_until = value, "blocked", None, None
        session.execute(delete(tables["worker_execution_leases"]))
    assert settle(db)[0] == "known_unresolved_unverified"
    item = projections(db)["new-call-a"]
    assert (item["slot_state"], item["actual_usd_micro"], item["projection_revision"]) == ("unknown", "3", "3")
    with pytest.raises(ValueError):
        reserve(db, "b")


def test_calls_stay_sorted_and_an_unrelated_call_is_unchanged(ledger):
    db, tables = ledger
    reserve(db, "b", usd_micro=1)
    first = projections(db)["new-call-b"]
    reserve(db, "a")
    settle(db)
    with db.sessions() as session:
        raw = json.dumps(session.get(Job, "job").resolved)
    assert [item.call_id for item in work_projections_from_job(raw)] == ["new-call-a", "new-call-b"]
    assert projections(db)["new-call-b"] == first
    assert agrees(db, "new-call-b") == "canonical_rows_agree"


def tamper_amount(db, tables):
    edit_job(db, lambda run: run["program_ledger_projections_v1"][0].update(reserved_usd_micro="1"))


def drop_projection(db, tables):
    edit_job(db, lambda run: run.pop("program_ledger_projections_v1"))


def duplicate_projection(db, tables):
    edit_job(db, lambda run: run["program_ledger_projections_v1"].append(run["program_ledger_projections_v1"][0]))


def stale_binding(db, tables):
    with db.sessions.begin() as session:
        session.execute(update(tables["program_work_projection_bindings"]).values(projection_revision=2))


def drop_binding(db, tables):
    with db.sessions.begin() as session:
        session.execute(delete(tables["program_work_projection_bindings"]))


def change_reservation(db, tables):
    with db.sessions.begin() as session:
        session.execute(update(tables["program_reservations"]).values(reserved_usd_micro=4))


@pytest.mark.parametrize("damage", [change_reservation, tamper_amount, drop_projection, duplicate_projection, stale_binding, drop_binding])
def test_damaged_projection_blocks_reserve_and_settlement(ledger, damage):
    db, tables = ledger
    reserve(db)
    damage(db, tables)
    before = snapshot(db, tables)
    for operation in (lambda: reserve(db, "b"), lambda: reserve(db), lambda: settle(db)):
        with pytest.raises(ValueError):
            operation()
        assert snapshot(db, tables) == before


def test_call_without_a_projection_blocks_new_work_calls(ledger):
    from sovite.program_ledger_core import _prepare_in_transaction
    db, tables = ledger
    with owner_transaction(db) as session:
        _prepare_in_transaction(db, session, tables, **_prepare_args("bare"))
    before = snapshot(db, tables)
    with pytest.raises(ValueError, match="Work projection set mismatch"):
        reserve(db)
    assert snapshot(db, tables) == before


def test_consistent_projection_with_a_wrong_policy_period_is_refused(ledger):
    db, tables = ledger
    reserve(db)
    edit_job(db, lambda run: run["program_ledger_projections_v1"][0].update(period_end_ms="21"))
    with db.sessions.begin() as session:
        session.execute(update(tables["program_work_projection_bindings"]).values(
            projection_digest=projection_digest(projections(db)["new-call-a"])))
    with pytest.raises(_WorkProjectionUnavailable):
        reserve(db)


def test_full_job_record_refuses_a_new_call(ledger):
    db, tables = ledger
    edit_job(db, lambda run: run.update(padding="x" * (MAX_JOB_JSON_BYTES - 700)))
    before = snapshot(db, tables)
    with pytest.raises(ValueError, match="Work projection unavailable"):
        reserve(db)
    assert snapshot(db, tables) == before


def test_settlement_refuses_a_job_that_changed_while_it_waited(ledger, monkeypatch):
    import sovite.program_work_ledger as writers
    db, tables = ledger
    reserve(db)
    before = snapshot(db, tables)
    lock = writers.lock_work_projection_set
    def change_first(session, *args, **kwargs):
        job = session.get(Job, "job")
        value = json.loads(json.dumps(job.resolved))
        value["repository_run"]["note"] = "changed"
        job.resolved = value
        session.flush()
        return lock(session, *args, **kwargs)
    monkeypatch.setattr(writers, "lock_work_projection_set", change_first)
    with pytest.raises(ValueError, match="Work Job changed"):
        settle(db)
    assert snapshot(db, tables) == before


@pytest.mark.parametrize("operation", ["reserve", "settle"])
@pytest.mark.parametrize("point", ["audit_events", "program_reservations", "program_slots", "program_call_intents",
                                   "program_work_projection_bindings", "jobs", "commit"])
def test_failure_after_any_write_leaves_no_partial_call(ledger, operation, point):
    db, tables = ledger
    if operation == "settle":
        reserve(db)
    before = snapshot(db, tables)
    hits = []
    def after(_conn, _cursor, statement, *_rest):
        text = statement.lstrip().replace('"', "")
        if text.startswith(("INSERT INTO", "UPDATE")) and point in text.split("(")[0].split(" SET ")[0]:
            hits.append(statement)
            raise RuntimeError("injected")
    def commit(_session):
        hits.append("commit")
        raise RuntimeError("injected")
    target, name, listener = ((db.sessions, "before_commit", commit) if point == "commit"
                              else (db.engine, "after_cursor_execute", after))
    event.listen(target, name, listener)
    try:
        with pytest.raises(RuntimeError, match="injected"):
            reserve(db) if operation == "reserve" else settle(db)
    finally:
        event.remove(target, name, listener)
    assert hits and snapshot(db, tables) == before
    assert (reserve(db)[0] if operation == "reserve" else settle(db)[0]) in {"created", "known_settled_unverified"}


def test_lost_commit_reply_is_reconciled_without_a_second_call(ledger):
    db, tables = ledger
    def lost(_session):
        raise RuntimeError("lost reply")
    event.listen(db.sessions, "after_commit", lost)
    try:
        # SQLAlchemy reports the failed clean-up; the database has committed.
        with pytest.raises((RuntimeError, InvalidRequestError)):
            reserve(db)
    finally:
        event.remove(db.sessions, "after_commit", lost)
    assert reserve(db) == ("existing", "new-call-a")
    assert len(snapshot(db, tables)["program_reservations"]) == 1


def test_work_and_collection_race_for_the_last_slot(ledger):
    from sovite.program_ledger_core import _prepare_in_transaction
    db, tables = ledger
    h = "a" * 64
    with db.sessions.begin() as session:
        for name in ("program_budget_scopes", "program_policy_revisions"):
            session.execute(update(tables[name]).values(slot_limit=1))
        session.execute(insert(tables["program_budget_subjects"]), dict(
            scope_id="scope", subject_id="collect", purpose="collection", binding_digest=h))
        session.execute(insert(tables["program_subject_registry"]), dict(
            scope_id="scope", subject_id="collect", purpose="collection", binding_digest=h, audit_sequence=1))
        session.execute(insert(tables["collection_sessions"]), dict(
            id="collect", principal_id="principal", idempotency_key="key", scope_id="scope", workspace_id="workspace",
            repository_id="repository", schema_version="test/v1", purpose="operator_c0_collection",
            generation="sha256:" + h, suite_version="v1", suite_digest=h, seed_digest=h, base_sha=h, paths_digest=h,
            deployment_digest=h, permit_digest=h, immutable_digest=h, immutable_payload={}, deadline_ms=20,
            retain_until_ms=100, state="active", revision=1, current_epoch=1))
        session.execute(insert(tables["collection_epochs"]), dict(
            session_id="collect", epoch=1, epoch_purpose="execution", principal_id="principal",
            authorization_digest=h, deadline_ms=20, retain_until_ms=100, state="active"))
        session.execute(insert(tables["collection_epoch_guards"]), dict(session_id="collect", active_epoch=1, revision=1))
    collection = {**_prepare_args("collection"), "subject_id": "collect", "purpose": "collection", "context": {
        "epoch": 1, "context_digest": digest({"scope_id": "scope", "session_id": "collect", "epoch": 1,
                                              "session_digest": h, "authorization_digest": h})}}
    def collect():
        with owner_transaction(db) as session:
            return _prepare_in_transaction(db, session, tables, **collection)
    barrier = Barrier(2)
    def run(operation):
        barrier.wait(timeout=10)
        try:
            return operation()[0]
        except ValueError as error:
            return str(error)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(run, (lambda: reserve(db), collect)))
    assert sorted(results) == ["capacity unavailable", "created"]
    # Only a winning Work call has a projection.
    assert len(projections(db)) == (results[0] == "created")


def test_writers_refuse_a_plain_session(ledger):
    db, _ = ledger
    with db.sessions.begin() as session:
        with pytest.raises(ValueError, match="owner transaction unavailable"):
            reserve_in(db, session, **reserve_args())
        with pytest.raises(ValueError, match="owner transaction unavailable"):
            settle_in(db, session, **receipt_args())


def test_no_product_module_uses_the_writers():
    root = Path(__file__).resolve().parents[1] / "sovite"
    users = []
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names = ([node.module or "", *(alias.name for alias in node.names)] if isinstance(node, ast.ImportFrom)
                     else [alias.name for alias in node.names] if isinstance(node, ast.Import) else [])
            if any(name.split(".")[-1] == "program_work_ledger" for name in names):
                users.append(path.name)
    assert users == []
