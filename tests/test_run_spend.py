"""One run limit over legacy and ledger effects, including gate changes mid-run.

The legacy budget and the executor's own writer run against real ledger rows.
Limits are tiny: the run may spend ten micro-USD.
"""
import threading
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import text, update

from sovite.adapters import RuntimeFailure
from sovite.db import Job
from sovite.repository_runs import RepositoryRunAttemptExecutor, RepositoryRunBudget
from test_program_ledger_transactions import schema  # noqa: F401
from test_program_work_ledger import edit_job, ledger, projections, reserve, settle, snapshot_job  # noqa: F401

FENCE = "d" * 32
RUN = {"workspace_id": "w", "repository_id": "r", "principal_id": "job", "base_sha": "a" * 40, "grant_id": "g",
       "generation": "sha256:" + "a" * 64, "executor_id": "e", "binding_id": "b", "usage_usd": 0.0,
       "budget_reservations": [], "active_slots": [], "peak_concurrency": 0}


@pytest.fixture
def run(ledger, tmp_path):  # noqa: F811
    db, tables = ledger
    edit_job(db, lambda record: record.update(RUN))
    executor = RepositoryRunAttemptExecutor(SimpleNamespace(db=db), None, tmp_path, lambda *_: None)

    def gate(mode):
        with db.sessions.begin() as session:
            db.authority_lock(session)
            session.execute(update(tables["program_gate_state"]).values(mode=mode))

    def budget():
        # As the executor builds it. The amounts in memory are those at the start.
        record = snapshot_job(db)["repository_run"]
        return RepositoryRunBudget(record["max_cost_usd"], record["concurrency"], used_usd=record["usage_usd"],
            reservations=record["budget_reservations"], active_slots=record["active_slots"], peak_concurrency=0,
            authorization_check=lambda: True, persist=lambda change: executor._persist("job", FENCE, change),
            quota_persist=lambda change, quota: executor._persist("job", FENCE, change, quota=quota),
            effect_persist=lambda change: executor._persist("job", FENCE, change, provider_effect=True))
    return SimpleNamespace(db=db, tables=tables, gate=gate, budget=budget(), executor=executor,
                           stored=lambda: snapshot_job(db)["repository_run"])


def refused(code, call):
    with pytest.raises(RuntimeFailure) as caught:
        call()
    assert caught.value.code == code


def exactly(run, micro):
    """Check that the run can still spend ``micro`` and not one more."""
    refused("repository_cost_limit_exceeded", lambda: run.budget.reserve_cost("over", (micro + 1) / 1e6))
    assert all(row["call_id"] != "over" for row in run.stored()["budget_reservations"])
    run.budget.reserve_cost("fits", micro / 1e6)


def test_settled_ledger_cost_counts_after_the_gate_is_disabled_again(run):
    reserve(run.db)
    settle(run.db)  # 3 of the 5 reserved
    run.gate("disabled")
    exactly(run, 7)


def test_replayed_and_late_receipts_count_once(run):
    reserve(run.db)
    run.gate("disabled")
    run.budget.reserve_cost("early", 5 / 1e6)  # 5 held by the ledger, 5 here
    refused("repository_cost_limit_exceeded", lambda: run.budget.reserve_cost("full", 1 / 1e6))
    assert settle(run.db)[0] == "known_settled_unverified"
    assert settle(run.db)[0] == "existing"
    exactly(run, 2)
    assert run.stored()["usage_usd"] == 0  # Ledger cost is never copied.


def test_an_unknown_ledger_outcome_keeps_its_whole_reservation(run):
    reserve(run.db)
    run.gate("disabled")
    exactly(run, 5)


def test_an_overrun_counts_at_its_actual_amount(run):
    reserve(run.db)
    settle(run.db, "9", "4")
    run.gate("disabled")
    exactly(run, 1)


def test_cost_counts_once_in_both_directions(run):
    run.gate("disabled")
    run.budget.reserve_cost("before", 4 / 1e6)
    run.budget.settle_cost("before", 2 / 1e6)
    run.gate("active")
    reserve(run.db)
    settle(run.db)
    with pytest.raises(ValueError, match="cost limit"):
        reserve(run.db, "b", usd_micro=6, allowance_micro=1)  # 2 + 3 + 6
    run.gate("disabled")
    exactly(run, 5)


def test_a_held_ledger_slot_counts_as_running(run):
    reserve(run.db)
    run.gate("disabled")
    run.budget.acquire_slot("one")
    refused("repository_concurrency_limit_exceeded", lambda: run.budget.acquire_slot("two"))
    settle(run.db)
    run.budget.acquire_slot("two")


def test_ledger_allowance_counts_toward_the_root_allowance(run):
    reserve(run.db)
    settle(run.db)  # 4 micro-units of allowance
    run.gate("disabled")

    def spend(name, micro):
        run.budget.reserve_cost(name, 1 / 1e6, quota={"unit": "opencode-go-allowance", "reserved": micro / 1e6,
                                                      "limit": 10 / 1e6, "actual": None})
    refused("repository_quota_limit_exceeded", lambda: spend("over", 7))
    spend("fits", 6)


def test_a_reservation_with_an_allowance_still_obeys_the_cost_limit(run):
    reserve(run.db)
    settle(run.db)  # 3 micro-USD
    run.gate("disabled")
    quota = {"unit": "opencode-go-allowance", "reserved": 1e-6, "limit": 1e-5, "actual": None}
    refused("repository_cost_limit_exceeded", lambda: run.budget.reserve_cost("over", 8 / 1e6, quota=quota))
    run.budget.reserve_cost("fits", 7 / 1e6, quota=quota)


def test_damaged_ledger_calls_stop_new_effects(run):
    reserve(run.db)
    run.gate("disabled")
    edit_job(run.db, lambda record: record["program_ledger_projections_v1"][0].update(actual_usd_micro="1"))
    refused("repository_run_invalid", lambda: run.budget.reserve_cost("new", 1 / 1e6))


@pytest.mark.parametrize("quota", [None, {"unit": "opencode-go-allowance", "reserved": 1e-6, "limit": 1e-5,
                                          "actual": None}])
def test_pg_reservation_waits_for_an_uncommitted_gate_change(run, quota):
    if run.db.engine.dialect.name != "postgresql":
        pytest.skip("SQLite allows one writer at a time")
    run.gate("disabled")
    results = []

    def attempt():
        try:
            results.append(run.budget.reserve_cost("raced", 1e-6, quota=quota))
        except RuntimeFailure as error:
            results.append(error.code)

    thread = threading.Thread(target=attempt, daemon=True)
    with run.db.sessions.begin() as session:
        run.db.authority_lock(session)
        session.execute(update(run.tables["program_gate_state"]).values(mode="census"))
        pid = session.execute(text("SELECT pg_backend_pid()")).scalar_one()
        thread.start()
        deadline = time.monotonic() + 10
        waiting = False
        while thread.is_alive() and not waiting and time.monotonic() < deadline:
            with run.db.engine.connect() as connection:
                waiting = connection.execute(text("SELECT EXISTS(SELECT 1 FROM pg_stat_activity "
                    "WHERE :pid = ANY(pg_blocking_pids(pid)))"), {"pid": pid}).scalar_one()
            time.sleep(.01)
    thread.join(10)
    assert results == ["program_ledger_required"] and waiting
    assert run.stored()["budget_reservations"] == []
