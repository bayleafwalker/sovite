"""Provider routes under the program gate. All owners and transports are synthetic."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
from threading import Barrier
import time
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import insert, select, update

from sovite.adapters import RuntimeFailure
from sovite.collection_transaction import owner_transaction
from sovite.db import Job
from sovite.program_ledger import ProgramLedgerUnavailable
from sovite.program_work_ledger import (_record_work_known_in_transaction as settle_in,
                                        _reserve_work_call_in_transaction as reserve_in)
from sovite.provider_effects import (INHIBITED, MEDIATED, OUTSIDE_SCOPE, ROUTES, UnavailableOwner, governed,
                                     micro_units, request_allowed, route_allowed, route_for)
from sovite.remote_execution import RemoteExecution
from sovite.repository_native_inference import Accounting, NativeInferenceBridge
from sovite.repository_runs import RepositoryRunAttemptExecutor, RepositoryRunBudget
from sovite.worker import Worker
from test_execution_leases import owner, pull, refused, start, submit  # noqa: F401
from test_execution_leases import context, database, gateway_bundle  # noqa: F401
from test_program_ledger_transactions import schema  # noqa: F401
from test_program_work_ledger import ledger, projections, receipt_args, reserve_args, snapshot  # noqa: F401
from test_repository_runs import setup  # noqa: F401
from test_repository_native_inference import fixture as bridge_parts  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]


def set_gate(db, mode):
    """Create or change a synthetic gate for a scope that has no work in it."""
    from sovite.db import Base
    t, h = Base.metadata.tables, "a" * 64
    with db.sessions.begin() as session:
        if session.execute(select(t["program_gate_state"].c.scope_id)).first() is None:
            row = db.audit(session, "test", "gate", "scope")
            session.flush()
            window = dict(window_start_ms=1, window_end_ms=20, usd_limit_micro=1, allowance_limit_micro=1, slot_limit=1,
                          allowance_unit="opencode-go-allowance", policy_digest=h)
            session.execute(insert(t["program_budget_scopes"]), dict(id="gate", policy_revision=1, **window))
            session.execute(insert(t["program_policy_revisions"]), dict(
                scope_id="gate", revision=1, policy_canonical="{}", currency="USD", price_policy_digest=h,
                meter_policy_digest=h, permit_policy_digest=h, manifest_digest=h, source_identity_digest=h,
                audit_sequence=row.sequence, **window))
            counts = {name: 0 for name in ("source_count", "mapped_count", "unmatched_count", "reserved_usd_micro",
                "settled_usd_micro", "unknown_usd_micro", "reserved_allowance_micro", "settled_allowance_micro",
                "unknown_allowance_micro", "held_slots", "unknown_slots")}
            session.execute(insert(t["program_census_batches"]), dict(
                scope_id="gate", batch_id="batch", policy_revision=1, policy_digest=h, census_generation="c" * 32,
                snapshot_digest=h, fence_digest=h, owner_epoch=1, state="complete", audit_sequence=row.sequence, **counts))
            session.execute(insert(t["program_gate_state"]), dict(
                scope_id="gate", policy_revision=1, policy_digest=h, mode="disabled", revision=0,
                cutover_batch_id="batch", cutover_digest=h, cutover_generation="c" * 32, cutover_fence_digest=h,
                cutover_owner_epoch=1, audit_sequence=row.sequence))
        session.execute(update(t["program_gate_state"]).values(mode=mode))


@pytest.mark.parametrize("resolved,route", [
    ({"repository_run": {}, "model": {"connection": {"kind": "model-gateway"}}}, "repository-native-gateway"),
    ({"repository_run": {}, "model": {}}, "repository-native-direct"),
    ({"harness": {"kind": "tool-agent"}, "model": {"adapter": "ollama"}}, "tool-agent-direct"),
    ({"harness": {"kind": "tool-agent"}, "model": {"connection": {"kind": "model-gateway"}}}, "tool-agent-gateway"),
    ({"harness": {"kind": "agent-http"}, "model": {}}, "external-agent"),
    ({"harness": {"kind": "native-codex"}}, "native-subprocess"),
    ({"harness": {"kind": "native-claude"}}, "native-subprocess"),
    ({"harness": {"kind": "native-opencode"}}, "native-subprocess"),
    ({"harness": {"kind": "coordinator-codex"}}, "native-subprocess"),
    ({"harness": {"kind": "coordinator-claude"}}, "native-subprocess"),
    ({"harness": {"kind": "demo"}, "model": {"adapter": "demo"}}, "synthetic"),
    ({"harness": {"kind": "demo"}, "model": {"adapter": "ollama"}}, "unclassified"),
    ({"harness": {"kind": "future"}}, "unclassified"), ({"harness": []}, "unclassified"),
    ({}, "unclassified"), (None, "unclassified"), ([], "unclassified"),
])
def test_every_job_has_one_listed_route(resolved, route):
    assert route_for(resolved) == route and route in ROUTES


def test_only_the_native_bridge_is_mediated_and_only_the_demo_is_outside_scope():
    assert {name for name, handling in ROUTES.items() if handling == MEDIATED} == {
        "repository-native-direct", "repository-native-gateway"}
    assert {name for name, handling in ROUTES.items() if handling == OUTSIDE_SCOPE} == {"synthetic"}
    assert set(ROUTES.values()) == {MEDIATED, INHIBITED, OUTSIDE_SCOPE}


# Every module that opens a network client or starts a process. A new one fails
# this test until its provider access has been decided and listed.
EFFECT_MODULES = {
    # Job provider routes, refused through route_allowed or the run budget.
    "adapters.py", "model_gateway_client.py", "repository_native_isolation.py", "repository_native_isolation_child.py",
    "repository_native_vm.py",
    "coordinator_proxy.py",  # Development CLI and CONNECT relay under the inhibited native-subprocess route.
    "landing_forge.py",  # Post-session owner Git and forge operations only. No model request.
    # The helper engine, reached only with a permit for a running lease.
    "connector/helper.py",
    # A separate operator tool; it runs no Job and needs a deployment fence.
    "local_evaluation.py", "runtime_pilot/substrate.py",
    # Owner, resource, gateway-control, result and Git traffic; no model request.
    "castle_client.py",  # Private C0 recipient and read-only owner permit; no provider.
    "keep_s3.py",  # Dedicated protected Keep material storage; no provider.
    "control_client.py", "execution_client.py", "gateway/client.py", "native_permit_client.py",
    "repository_native_git.py", "repository_sessions.py", "resource_gateway_service.py", "resource_gateway_v2.py",
    "resource_target_executors.py", "vuoro_adapter.py", "vuoro_commitment_budget.py",
    "vuoro_budget_dispatch.py",
    "vuoro_work_proof.py",  # Current Work owner read-only proof resolution; no provider.
    # Separately approved Work create/register/claim/heartbeat calls; no model request or provider credential.
    "review_issuer_actuator.py",
    "opencode_catalog.py",
    # Witness traffic observes scoped owner, engine and model identity only.
    "model_peer_host.py", "model_peer_witness.py", "model_peer_scope.py",
}


def test_every_module_with_an_external_effect_is_listed():
    pattern = re.compile(r"httpx\.(Async)?Client\(|HTTPTransport\(|create_subprocess_|subprocess\.(run|Popen|check_)"
                         r"|create_connection\(|open_connection\(|urlopen\(|aiohttp|import requests")
    found = {str(path.relative_to(ROOT / "sovite")) for path in (ROOT / "sovite").rglob("*.py")
             if "_contract/" not in str(path) and pattern.search(path.read_text())}
    assert found == EFFECT_MODULES


@pytest.mark.parametrize("mode", ["census", "active", "inhibited"])
def test_gate_modes_control_routes(owner, mode):
    db = owner.platform.db
    chat, native = {"harness": {"kind": "tool-agent"}}, {"repository_run": {}}
    synthetic = {"harness": {"kind": "demo"}, "model": {"adapter": "demo"}}
    with db.sessions() as session:
        assert not governed(session) and route_allowed(session, chat, starting=True)
        assert request_allowed(session, chat) and request_allowed(session, native)
    set_gate(db, "disabled")
    with db.sessions() as session:
        assert not governed(session) and route_allowed(session, chat, starting=True)
        assert request_allowed(session, chat) and request_allowed(session, native)
    set_gate(db, mode)
    with db.sessions() as session:
        assert governed(session)
        assert not route_allowed(session, chat) and not route_allowed(session, None)
        assert route_allowed(session, native) and not route_allowed(session, native, starting=True)
        assert route_allowed(session, synthetic, starting=True)
        assert request_allowed(session, synthetic)
        assert not request_allowed(session, native) and not request_allowed(session, chat) and not request_allowed(session, None)
        for kind in ("coordinator-codex", "coordinator-claude"):
            recipe = {"harness": {"kind": kind}}
            assert not route_allowed(session, recipe, starting=True)
            assert not route_allowed(session, recipe)
            assert not request_allowed(session, recipe)


@pytest.mark.parametrize("mode", ["census", "active", "inhibited"])
def test_inhibited_job_stays_queued_and_runs_after_the_gate_is_disabled(owner, mode):
    submit(owner)
    set_gate(owner.platform.db, mode)
    if owner.model == "direct":  # This bundle runs the demo, which contacts no provider.
        assert pull(owner)["state"] == "reserved"
        return
    assert pull(owner)["state"] == "idle"
    with owner.platform.db.sessions() as session:
        job = session.scalars(select(Job)).one()
        assert (job.status, job.error_code) == ("queued", None)
    set_gate(owner.platform.db, "disabled")
    assert pull(owner, operation="pull-2")["state"] == "reserved"


def test_gate_change_refuses_start_and_renewal_but_not_hand_back(owner):
    if owner.model == "direct":
        pytest.skip("the demo route is outside the gate")
    submit(owner)
    held = pull(owner)
    set_gate(owner.platform.db, "census")
    refused("authorization_revoked", start, owner, held, status=403)
    set_gate(owner.platform.db, "disabled")
    start(owner, held)
    job_id, fence = held["job"]["job_id"], held["job"]["fence"]
    assert owner.service.renew(job_id, fence=fence)
    set_gate(owner.platform.db, "census")
    assert not owner.service.renew(job_id, fence=fence)
    remote = RemoteExecution(owner.platform)
    refused("authorization_revoked", remote.renew, owner.principal,
            context(owner, held, operation="renew-1"), status=403)
    assert remote.status(owner.principal, context(owner, held, operation="status-1"))["state"] == "superseded"
    assert remote.handback(owner.principal, context(owner, held, operation="handback-1"))["state"] == "handed_back"


@pytest.mark.parametrize("ending", ["complete", "cancel"])
def test_started_job_can_still_be_closed(owner, ending):
    if owner.model == "direct":
        pytest.skip("the demo route is outside the gate")
    submit(owner)
    held = pull(owner)
    start(owner, held)
    set_gate(owner.platform.db, "census")
    if ending == "complete":
        RemoteExecution(owner.platform).complete(owner.principal, context(owner, held, operation="complete-1"),
            outcome="failed", result_value=None, error_code="upstream_rejected")
    else:
        owner.platform.cancel(held["job"]["job_id"])
    with owner.platform.db.sessions() as session:
        job = session.get(Job, held["job"]["job_id"])
        assert job.status == "failed" if ending == "complete" else job.cancel_requested


def budget_with(parts, provider_owner, is_governed=lambda: True):
    record = parts[2]
    def refuse(_mutate):
        raise RuntimeFailure("program_ledger_required")
    return RepositoryRunBudget(2., 1, used_usd=0., reservations=[], active_slots=[], peak_concurrency=0,
        authorization_check=lambda: True, persist=lambda change: change(record), effect_persist=refuse,
        governed=is_governed, provider_owner=provider_owner)


def request_bridge(parts, budget, *, count=1, accounting=None):
    call_context, _, _, facts, payload, transport = parts
    call_context.job_id, call_context.attempt_id = "job", "attempt"
    async def scenario():
        bridge = NativeInferenceBridge(call_context, budget, lambda: True, accounting or facts, transport=transport)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=bridge.app), base_url="http://bridge") as client:
            return [(await client.post("/v1/responses", json=payload,
                                       headers={"Authorization": "Bearer " + bridge.token})).status_code
                    for _ in range(count)]
    return asyncio.run(scenario())


def test_driver_fingerprint_covers_the_route_gate(monkeypatch):
    import sovite.repository_native_vm as vm
    actual, original = vm._source_digest(), Path.read_bytes
    monkeypatch.setattr(Path, "read_bytes", lambda path: original(path)
                        + (b"\n# changed" if path.name == "provider_effects.py" else b""))
    assert vm._source_digest() != actual


def test_production_owner_refuses_before_any_provider_request(bridge_parts):
    for call in (lambda: UnavailableOwner().prepare(None),
                 lambda: UnavailableOwner().settle(None, usd_micro=0, allowance_micro=0, observation={})):
        with pytest.raises(ProgramLedgerUnavailable):
            call()
    assert request_bridge(bridge_parts, budget_with(bridge_parts, UnavailableOwner())) == [409]
    transport, record = bridge_parts[5], bridge_parts[2]
    assert transport.calls == [] and record["budget_reservations"] == [] and record["active_slots"] == []


def test_legacy_records_are_refused_when_the_gate_changes_after_the_check(bridge_parts):
    budget = budget_with(bridge_parts, UnavailableOwner(), is_governed=lambda: False)
    assert request_bridge(bridge_parts, budget) == [409]
    assert bridge_parts[5].calls == [] and bridge_parts[2]["budget_reservations"] == []


class LedgerOwner:
    """Synthetic owner that uses the real ledger writers and fixed test facts."""
    def __init__(self, db, transport, *, call_id=None):
        self.db, self.transport, self.fixed, self.calls = db, transport, call_id, []

    def prepare(self, call):
        assert len(self.transport.calls) == len(self.calls), "a request was sent before its call was prepared"
        name = self.fixed or call.call_id
        args = reserve_args("x", job_id=call.job_id, attempt_id=call.attempt_id, call_id=name, slot_id=name,
            effect_key=name, idempotency_key=name, request_digest=call.request_digest, usd_micro=call.usd_micro,
            allowance_micro=call.allowance_micro, run_allowance_limit_micro=call.run_allowance_limit_micro)
        with owner_transaction(self.db) as session:
            state, _ = reserve_in(self.db, session, **args)
        if state != "created":
            raise RuntimeFailure("external_execution_uncertain")
        self.calls.append(call)

    def settle(self, call, *, usd_micro, allowance_micro, observation):
        args = receipt_args(str(usd_micro), str(allowance_micro), call_id=self.fixed or call.call_id)
        with owner_transaction(self.db) as session:
            return settle_in(self.db, session, **args)[0] == "known_settled_unverified"


@pytest.fixture
def mediated(ledger, bridge_parts):
    """The bridge, a governed budget and an owner over real ledger rows."""
    db, tables = ledger
    facts = bridge_parts[3]
    # Eight micro-USD: small enough for the fixture scope limit of ten.
    facts.update(maximum_input_tokens=4, maximum_output_tokens=2, reservation_usd=.000008)
    provider = LedgerOwner(db, bridge_parts[5])
    return SimpleNamespace(db=db, tables=tables, parts=bridge_parts, transport=bridge_parts[5], owner=provider,
                           budget=budget_with(bridge_parts, provider))


def test_mediated_request_has_one_canonical_call_and_no_legacy_record(mediated):
    assert request_bridge(mediated.parts, mediated.budget) == [200]
    (item,) = projections(mediated.db).values()
    assert (item["reserved_usd_micro"], item["actual_usd_micro"], item["slot_state"]) == ("8", "7", "released")
    (call,) = mediated.owner.calls
    assert call.maximum_output_tokens == mediated.transport.calls[0]["max_output_tokens"] == 2
    assert item["request_digest"] == call.request_digest
    record = mediated.parts[2]
    assert record["budget_reservations"] == [] and record["active_slots"] == [] and record["usage_usd"] == 0


def test_second_request_over_the_scope_limit_is_not_sent(mediated):
    # 7 of 10 micro-USD are settled; another 8 do not fit.
    assert request_bridge(mediated.parts, mediated.budget, count=2) == [200, 409]
    assert len(mediated.transport.calls) == 1 and len(projections(mediated.db)) == 1


@pytest.mark.parametrize("problem", ["lost-response", "missing-usage", "usage-above-limit"])
def test_unknown_outcome_keeps_the_hold_and_is_not_retried(mediated, problem):
    if problem == "lost-response":
        mediated.transport.failure = "external_execution_uncertain"
    else:
        mediated.transport.usage = None if problem == "missing-usage" else {"input_tokens": 5, "output_tokens": 2}
    assert request_bridge(mediated.parts, mediated.budget, count=2) == [409, 409]
    assert len(mediated.transport.calls) == 1
    (item,) = projections(mediated.db).values()
    assert (item["reservation_state"], item["slot_state"], item["actual_usd_micro"]) == ("reserved", "held", None)
    # A receipt that arrives later settles the same call without a new request.
    assert mediated.owner.settle(mediated.owner.calls[0], usd_micro=7, allowance_micro=0, observation={})
    assert len(mediated.transport.calls) == 1


def test_existing_call_is_never_sent_again(mediated):
    mediated.owner.fixed = "fixed-call"
    assert request_bridge(mediated.parts, mediated.budget) == [200]
    before = snapshot(mediated.db, mediated.tables)
    assert request_bridge(mediated.parts, budget_with(mediated.parts, mediated.owner)) == [409]
    assert len(mediated.transport.calls) == 1 and snapshot(mediated.db, mediated.tables) == before


@pytest.mark.parametrize("change", [{"max_cost_usd": .000007}, {"concurrency": 0}, {"usage_usd": .000003},
    {"active_slots": ["old-1", "old-2"]}, {"repair": {"root_run_id": "root"}}, {"max_cost_usd": None}, {"max_cost_usd": "0.00001"},
    {"budget_reservations": [{"call_id": "old", "state": "reserved", "reserved_usd": .000003}]}])
def test_run_limits_still_apply_to_canonical_calls(mediated, change):
    with mediated.db.sessions.begin() as session:
        job = session.get(Job, "job")
        run = {**job.resolved["repository_run"], "max_cost_usd": .00001, **change}
        job.resolved = {"repository_run": run}
    before = snapshot(mediated.db, mediated.tables)
    assert request_bridge(mediated.parts, mediated.budget) == [409]
    assert mediated.transport.calls == [] and snapshot(mediated.db, mediated.tables) == before


def test_go_allowance_limit_covers_earlier_calls_of_the_run(ledger):
    db, _ = ledger
    def reserve(suffix, limit):
        with owner_transaction(db) as session:
            return reserve_in(db, session, **reserve_args(suffix, usd_micro=1, allowance_micro=3,
                                                          run_allowance_limit_micro=limit))[0]
    assert reserve("a", 5) == "created"
    with pytest.raises(ValueError, match="allowance limit"):
        reserve("b", 5)
    assert reserve("b", 6) == "created"


def test_go_call_binds_allowance_and_rounds_up():
    now = time.time()
    accounting = Accounting({"model_id": "m", "valid_until": now+60, "maximum_request_bytes": 1000,
        "maximum_input_tokens": 1, "maximum_output_tokens": 1, "reservation_usd": .0000051, "input_usd_per_million": 1.,
        "output_usd_per_million": 1., "opencode_go": {"billing_source": "go", "reservation_allowance": .0000301,
        "maximum_root_allowance": .0000509, "maximum_allowance_per_list_usd": 3.}}, "m", adapter="opencode-go")
    call = accounting.canonical_call(SimpleNamespace(job_id="job", attempt_id="attempt"), "call",
                                     {"max_output_tokens": 1})
    # Reserved amounts round up and the limit rounds down.
    assert (call.usd_micro, call.allowance_micro, call.run_allowance_limit_micro) == (6, 31, 50)
    from decimal import Decimal
    assert [micro_units(Decimal(value)) for value in ("0", "0.000001", "0.0000010001")] == [0, 1, 2]


def test_two_requests_race_for_the_last_capacity(mediated):
    barrier = Barrier(2)
    template = {"model_id": "m", "maximum_input_tokens": 1, "maximum_output_tokens": 1, "allowance_micro": 0,
                "run_allowance_limit_micro": None, "job_id": "job", "attempt_id": "attempt", "request_digest": "a" * 64}
    def run(name):
        barrier.wait(timeout=10)
        try:
            LedgerOwner(mediated.db, mediated.transport).prepare(
                SimpleNamespace(call_id=name, usd_micro=6, **template))
            return "created"
        except ValueError as error:
            return str(error)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(run, ("one", "two"))) == ["capacity unavailable", "created"]
    assert len(projections(mediated.db)) == 1


@pytest.mark.parametrize("when", ["before-pull", "during-run"])
def test_repository_worker_stores_no_legacy_effect_once_governed(tmp_path, setup, when):
    from test_repository_runs import BindingResolver, make_owner, make_repo, packet, submit as submit_run
    _, platform = setup
    mirror, base = make_repo(tmp_path)
    resolver = BindingResolver(mirror, base, platform.active()[1])
    codes, seen = [], []
    async def stub(worktree, goal, deadline, budget, authorize):
        budget.acquire_slot("before")
        budget.reserve_cost("before", .1)
        set_gate(platform.db, "census")
        seen.append((budget.governed(), type(budget.provider_owner)))
        for effect in (lambda: budget.acquire_slot("after"), lambda: budget.reserve_cost("after", .1),
                       lambda: budget.reserve_cost("quota", .1, quota={"unit": "opencode-go-allowance",
                           "reserved": 1, "limit": 2, "actual": None})):
            budget.maximum_concurrency = 5
            with pytest.raises(RuntimeFailure) as caught:
                effect()
            codes.append(caught.value.code)
        # The effect stored before the change can still be closed.
        budget.settle_cost("before", .05)
        budget.release_slot("before")
        authorize()
        raise RuntimeFailure("stop")
    lifecycle = RepositoryRunAttemptExecutor(platform, resolver, tmp_path / "state", stub)
    run = submit_run(make_owner(platform, resolver, executor=lifecycle), packet(base), principal_id="cloud-codex",
                     idempotency_key="governed-run-00000000")
    if when == "before-pull":
        set_gate(platform.db, "active")
    ran = asyncio.run(Worker(platform, repository_run_executor=lifecycle).run_once())
    with platform.db.sessions() as session:
        job = session.get(Job, run["id"])
        stored = job.resolved["repository_run"]
        if when == "before-pull":
            assert not ran and job.status == "queued" and seen == []
            return
    assert seen == [(True, UnavailableOwner)] and codes == ["program_ledger_required"] * 3
    assert [row["call_id"] for row in stored["budget_reservations"]] == ["before"]
    assert stored["budget_reservations"][0]["state"] == "settled" and stored["active_slots"] == []
