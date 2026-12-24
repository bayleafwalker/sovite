"""Synthetic owner/budget/worker coverage for the private dispatch seam."""
from dataclasses import replace
import copy
import time
from concurrent.futures import ThreadPoolExecutor
import hashlib
import threading

import pytest

from sovite.dispatch_coordinator import (
    DispatchCoordinator, DispatchRefused, DispatchUncertain, OwnerOccurrenceProof, OwnerRunProof, TrustedRouteEvidence,
)
from sovite.route_policy_store import read_policy, save_policy
from sovite.route_policy import trial_cohort
from sovite.db import Job, MetadataRow, digest
from sovite.lease_service import LeaseService
from sqlalchemy import select
from sovite.service import PlatformError
from sovite.worker import Worker
from test_operator_recipes import installed
from test_policy_v1alpha2 import bundle as gateway_bundle


class Evidence:
    def __init__(self, value):
        self.value = value
        self.checks = 0

    def grants(self, *, generation, route):
        return [self.value.grant_id]

    def resolve(self, *, grant_id, generation, input_class, job, proof):
        self.checks += 1
        return self.value if grant_id == self.value.grant_id else None

    def recheck(self, evidence, *, job, proof):
        return evidence.expires_at > time.time() and proof.lease_active


class Budget:
    def __init__(self):
        self.calls = []
        self.marked = set()
        self.lose_reserve_response = False
        self.lose_mark_response = False

    def reserve(self, *, proof, key, evidence):
        self.calls.append(("reserve", key, evidence.grant_id, proof.run_id))
        if self.lose_reserve_response:
            self.lose_reserve_response = False
            raise TimeoutError("synthetic response lost")
        return "reservation-synthetic"

    def reconcile_reserve(self, *, proof, key):
        return "reservation-synthetic" if any(row[1] == key for row in self.calls) else None

    def mark_dispatched(self, *, proof, key, reservation_id):
        self.marked.add(key)
        if self.lose_mark_response:
            self.lose_mark_response = False
            raise TimeoutError("synthetic response lost")
        return True

    def reconcile_dispatched(self, *, proof, key, reservation_id):
        return key in self.marked


class WorkerBoundary:
    def __init__(self, platform, leases=None):
        self.platform, self.leases = platform, leases
        self.calls = 0
        self.entered = threading.Event()
        self.release = threading.Event()
        self.block = False

    def dispatch(self, *, job, evidence, proof, authorization_check):
        assert authorization_check() is True
        self.calls += 1
        if self.block:
            self.entered.set()
            self.release.wait(timeout=5)
        result = {"kind": "synthetic-assessment", "synthetic": True, "task": job.task,
                  "answer": "private synthetic result"}
        self.leases.finish(job.id, artifact=self.platform.store.put(job.id, result),
                           fence=job.execution_fence if hasattr(job, "execution_fence") else self.leases.execution_fences[job.id])
        return result


class OwnerProofs:
    def __init__(self):
        self.active = True

    def resolve(self, proof):
        return proof if self.active else None


def _proof(job):
    return OwnerRunProof("run-test", "attempt-test", "invocation-test", 42,
                         "lease-test", job.id, "fence-test", job.generation, "operator",
                         "workspace-test", "repo-test", True, True, job_fence=job.execution_fence,
                         task_digest=digest(job.task))


def _setup(installed, *, route=None):
    platform, bundle, _ = installed
    grant_id = "incident-forensics"
    grant = next(row for row in bundle["grants"] if row["id"] == grant_id)
    agent = next(row for row in bundle["agents"] if row["id"] == grant["agent"])
    model = next(row for row in bundle["models"] if row["id"] == agent["model"])
    harness = next(row for row in bundle["harnesses"] if row["id"] == agent["harness"])
    generation = platform.active()[1]
    now = time.time()
    evidence = TrustedRouteEvidence(
        grant_id, generation, model["id"], model["model"], model["adapter"],
        model.get("family", "family-test"), model.get("class", "class-test"),
        harness["id"], tuple(harness.get("capabilities", [])), "provider-test", True, True,
        now + 300, now - 1, now + 300, "account-entitlement", "1.25", (1, 2, 3, ()),
    )
    route = route or {"id": "preferred", "grant_ids": [grant_id], "selection": "specific"}
    save_policy(platform, "dispatch-test", None,
                {"schema_version": "sovite.route-policy/v1", "routes": [route]}, actor="operator")
    job = platform.submit(grant_id, "Synthetic routed task", "operator", "dispatch-test-job", "C2", is_operator=True)
    worker = Worker(platform)
    claimed = worker.claim()
    assert claimed.id == job.id
    deps = Evidence(evidence), Budget(), WorkerBoundary(platform, worker.leases)
    proofs = OwnerProofs()
    coordinator = DispatchCoordinator(platform, policy_id="dispatch-test", evidence=deps[0],
                                      budget=deps[1], worker=deps[2], owner_proof=proofs)
    return platform, coordinator, deps, claimed


def test_owner_accepts_exact_preview_billing_basis_with_spaces(installed):
    basis = "eligible API unit cost"
    _, coordinator, deps, job = _setup(installed, route={"id": "billing-basis", "selection": "specific",
        "grant_ids": ["incident-forensics"], "required_billing_basis": basis})
    deps[0].value = replace(deps[0].value, billing_basis=basis)
    assert coordinator.dispatch(job.id, _proof(job))["status"] == "completed"
    assert len(deps[1].calls) == 1


def test_dispatch_requires_typed_authenticated_owner_proof_and_ignores_preview_claims(installed):
    platform, coordinator, deps, job = _setup(installed)
    with pytest.raises(PlatformError) as error:
        coordinator.dispatch(job.id, replace(_proof(job), lease_active=False))
    assert error.value.code == "dispatch_owner_proof_required"
    assert deps[1].calls == [] and deps[2].calls == 0
    # Preferences reject observations. Operator preview observations cannot enter
    # the store or influence the fresh trusted resolver above.
    with pytest.raises(PlatformError):
        save_policy(platform, "dispatch-test", None,
                    {"schema_version": "sovite.route-policy/v1", "routes": [], "observations": []},
                    actor="operator")
    assert coordinator.dispatch(job.id, _proof(job)) == {"job_id": job.id, "status": "completed"}
    assert deps[1].calls[0][0] == "reserve" and len(deps[1].marked) == 1
    assert deps[2].calls == 1
    assert coordinator.dispatch(job.id, _proof(job)) is None
    assert deps[2].calls == 1


def test_route_class_mismatch_fails_closed_before_budget(installed):
    _, coordinator, deps, job = _setup(installed, route={
        "id": "wrong-class", "grant_ids": ["incident-forensics"],
        "selection": "specific", "model_class": "not-the-owner-class"})
    with pytest.raises(PlatformError) as error:
        coordinator.dispatch(job.id, _proof(job))
    assert error.value.code == "dispatch_route_unavailable"
    assert deps[1].calls == [] and deps[2].calls == 0


def test_positive_pre_dispatch_budget_refusal_does_not_contact_worker(installed):
    _, coordinator, deps, job = _setup(installed)
    def refused(**kwargs):
        raise DispatchRefused("synthetic refusal")
    deps[1].reserve = refused
    with pytest.raises(PlatformError) as error:
        coordinator.dispatch(job.id, _proof(job))
    assert error.value.code == "dispatch_pre_dispatch_refused"
    assert deps[2].calls == 0


@pytest.mark.parametrize("lost", ["reserve", "mark"])
def test_lost_budget_response_reconciles_same_operation_before_worker(installed, lost):
    _, coordinator, deps, job = _setup(installed)
    setattr(deps[1], f"lose_{lost}_response", True)
    assert coordinator.dispatch(job.id, _proof(job)) == {"job_id": job.id, "status": "completed"}
    assert deps[2].calls == 1
    assert sum(call[0] == "reserve" for call in deps[1].calls) == 1


def test_policy_change_after_uncertain_reserve_cannot_replace_attempt_binding(installed):
    platform, coordinator, deps, job = _setup(installed)
    calls = []
    deps[1].reserve = lambda **kwargs: (calls.append(kwargs["key"]),
                                        (_ for _ in ()).throw(TimeoutError("response lost")))[1]
    deps[1].reconcile_reserve = lambda **kwargs: None
    proof = _proof(job)
    with pytest.raises(Exception):
        coordinator.dispatch(job.id, proof)
    key = "dispatch_" + hashlib.sha256(
        "\0".join(("sovite.dispatch/v1", job.id, proof.attempt_id)).encode()).hexdigest()
    with platform.db.sessions() as session:
        before = dict(session.get(MetadataRow, key).value)
    current = read_policy(platform, "dispatch-test")
    save_policy(platform, "dispatch-test", current["revision"],
                {"schema_version": "sovite.route-policy/v1", "routes": [
                    {"id": "changed", "grant_ids": ["incident-forensics"], "selection": "specific"}]},
                actor="operator")
    with pytest.raises(Exception):
        coordinator.dispatch(job.id, proof)
    with platform.db.sessions() as session:
        after = session.get(MetadataRow, key).value
    assert before == after
    assert len(calls) == 1 and deps[2].calls == 0


def test_stale_actual_owner_fence_blocks_provider_boundary(installed):
    _, coordinator, deps, job = _setup(installed)
    coordinator.owner_proof.active = False
    with pytest.raises(Exception):
        coordinator.dispatch(job.id, _proof(job))
    assert deps[2].calls == 0


def test_worker_result_content_is_not_persisted(installed):
    platform, coordinator, deps, job = _setup(installed)
    original = deps[2].dispatch
    def result(**kwargs):
        original(**kwargs)
        return {"raw_task": "secret transcript result", "status": "ok"}
    deps[2].dispatch = result
    assert coordinator.dispatch(job.id, _proof(job)) == {"job_id": job.id, "status": "completed"}
    key = "dispatch_" + hashlib.sha256(
        "\0".join(("sovite.dispatch/v1", job.id, _proof(job).attempt_id)).encode()).hexdigest()
    with platform.db.sessions() as session:
        state = session.get(MetadataRow, key).value
    assert state["state"] == "completed" and state["worker_status"] == "completed"
    assert "result" not in state and "secret transcript result" not in repr(state)


def test_unconfirmed_mark_never_contacts_worker_and_restart_stays_uncertain(installed):
    _, coordinator, deps, job = _setup(installed)
    deps[1].mark_dispatched = lambda **kwargs: False
    deps[1].reconcile_dispatched = lambda **kwargs: False
    with pytest.raises(Exception):
        coordinator.dispatch(job.id, _proof(job))
    assert deps[2].calls == 0
    # A fresh coordinator over the same database must not replay the effect.
    restarted = DispatchCoordinator(coordinator.platform, policy_id="dispatch-test",
                                    evidence=deps[0], budget=deps[1], worker=deps[2],
                                    owner_proof=coordinator.owner_proof)
    with pytest.raises(Exception):
        restarted.dispatch(job.id, _proof(job))
    assert deps[2].calls == 0


def test_expired_owner_evidence_is_not_reserved(installed):
    _, coordinator, deps, job = _setup(installed)
    deps[0].value = replace(deps[0].value, expires_at=time.time() - 1)
    with pytest.raises(PlatformError) as error:
        coordinator.dispatch(job.id, _proof(job))
    assert error.value.code == "dispatch_route_unavailable"
    assert deps[1].calls == [] and deps[2].calls == 0


def test_temporal_override_and_latest_qualified_are_owner_evidence_driven(installed):
    platform, coordinator, deps, job = _setup(installed)
    now = time.time()
    document = {"schema_version": "sovite.route-policy/v1", "routes": [
        {"id": "ordinary", "grant_ids": ["incident-forensics"], "selection": "specific"},
        {"id": "promoted", "grant_ids": ["incident-forensics"], "selection": "latest_qualified",
         "model_family": deps[0].value.model_family,
         "priority_override": {"priority": -9, "starts_at": now - 1, "ends_at": now + 60}},
    ]}
    current = read_policy(platform, "dispatch-test")
    save_policy(platform, "dispatch-test", current["revision"], document, actor="operator")
    coordinator.dispatch(job.id, _proof(job))
    row_key = "dispatch_" + hashlib.sha256(
        "\0".join(("sovite.dispatch/v1", job.id, _proof(job).attempt_id)).encode()).hexdigest()
    with platform.db.sessions() as session:
        state = session.get(MetadataRow, row_key).value
    assert state["route_id"] == "promoted"
    assert deps[2].calls == 1


def test_concurrent_retries_have_one_durable_worker_entry(installed):
    _, coordinator, deps, job = _setup(installed)
    deps[2].block = True
    def invoke(_):
        try:
            coordinator.dispatch(job.id, _proof(job))
            return "ok"
        except Exception:
            return "uncertain"
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(invoke, 0)
        assert deps[2].entered.wait(timeout=5)
        second = pool.submit(invoke, 1)
        second_result = second.result(timeout=5)
        deps[2].release.set()
        outcomes = [first.result(timeout=5), second_result]
    assert outcomes.count("ok") == 1
    assert deps[2].calls == 1


class ScopedOwner:
    def __init__(self, occurrence):
        self.occurrence = occurrence
        self.run = None
        self.active = True

    def resolve_occurrence(self, proof):
        return self.occurrence if self.active and proof == self.occurrence else None

    def resolve(self, proof):
        return self.run if self.active and proof == self.run else None


class MultiEvidence:
    def __init__(self, values):
        self.values = values

    def resolve_occurrence(self, *, grant_id, generation, input_class, recipe, proof):
        assert proof.generation == generation and proof.input_class == input_class
        assert recipe["grant"]["id"] == grant_id
        return self.values.get(grant_id)

    def resolve(self, *, grant_id, generation, input_class, job, proof):
        assert job.id == proof.job_id and job.grant_id == grant_id
        return self.values.get(grant_id)

    def recheck(self, evidence, *, job, proof):
        return self.values.get(job.grant_id) == evidence and evidence.valid(time.time())


class SharedBudget(Budget):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        self.reserved = {}
        self.refuse = set()
        self.hide_reserve = False
        self.hide_mark = False
        self.mark_calls = []

    def reserve(self, *, proof, key, evidence):
        assert self.owner.resolve_occurrence(proof) == proof or self.owner.resolve(proof) == proof
        self.calls.append(("reserve", key, evidence.grant_id, proof.run_id))
        if evidence.grant_id in self.refuse:
            raise DispatchRefused("synthetic positive refusal")
        self.reserved[key] = "reservation-" + digest(key)[:32]
        if self.lose_reserve_response:
            raise TimeoutError("synthetic response lost")
        return self.reserved[key]

    def reconcile_reserve(self, *, proof, key):
        assert self.owner.resolve_occurrence(proof) == proof or self.owner.resolve(proof) == proof
        return None if self.hide_reserve else self.reserved.get(key)

    def mark_dispatched(self, *, proof, key, reservation_id):
        assert self.owner.resolve(proof) == proof and reservation_id in self.reserved.values()
        self.mark_calls.append((key, reservation_id))
        self.marked.add(key)
        if self.lose_mark_response:
            raise TimeoutError("synthetic response lost")
        return True

    def reconcile_dispatched(self, *, proof, key, reservation_id):
        assert self.owner.resolve(proof) == proof and reservation_id in self.reserved.values()
        return not self.hide_mark and key in self.marked


TASK = "Private owner synthetic occurrence content"


def _multi(installed, routes, *, input_class="C2"):
    platform, original, _ = installed
    bundle = copy.deepcopy(original)
    second = {**bundle["models"][0], "id": "new-assessment-model", "model": "synthetic-assessment-v2"}
    bundle["models"].append(second)
    bundle["agents"][1]["model"] = second["id"]
    generation = platform.activate(platform.compile(bundle))
    now = time.time()
    values = {}
    for number, (grant, model) in enumerate(zip(bundle["grants"], bundle["models"]), 1):
        harness = bundle["harnesses"][0]
        values[grant["id"]] = TrustedRouteEvidence(grant["id"], generation, model["id"], model["model"],
            model["adapter"], "assessment-family", "assessment-class", harness["id"], tuple(harness["capabilities"]),
            "private-provider", True, True, now + 300, now - 1, now + 300,
            "owner-entitlement", "1.25", (number, 0, 0, ()))
    proof = OwnerOccurrenceProof("occurrence-1", "run-1", "attempt-1", "invocation-1", 72,
        "owner-lease-1", "owner-fence-1", generation, "operator", "workspace-1", "repository-1",
        digest(TASK), input_class, True, True, True)
    owner = ScopedOwner(proof)
    budget = SharedBudget(owner)
    worker = WorkerBoundary(platform)
    record = save_policy(platform, "dispatch-test", None,
        {"schema_version": "sovite.route-policy/v1", "routes": routes}, actor="operator")
    coordinator = DispatchCoordinator(platform, policy_id="dispatch-test", evidence=MultiEvidence(values),
        budget=budget, worker=worker, owner_proof=owner)
    return platform, coordinator, owner, record


def _run_proof(coordinator, owner, job):
    # Ordinary local/remote lease owners cannot claim the private routed Job.
    assert Worker(coordinator.platform).claim() is None
    leases = LeaseService(coordinator.platform, "private-dispatch-test", {},
        dispatch_occurrence_key=job.resolved["dispatch_occurrence"]["key"])
    claimed = leases.claim()
    assert claimed.id == job.id
    coordinator.worker.leases = leases
    occurrence = owner.occurrence
    owner.run = OwnerRunProof(occurrence.run_id, occurrence.attempt_id, occurrence.invocation_id,
        occurrence.work_item_id, occurrence.lease_id, job.id, occurrence.fence, occurrence.generation,
        occurrence.principal_id, occurrence.workspace_id, occurrence.repository_id, True, True,
        occurrence.occurrence_id, claimed.execution_fence, occurrence.task_digest)
    return owner.run


def _specific():
    return [{"id": "first", "selection": "specific", "grant_ids": ["incident-forensics"]},
            {"id": "second", "selection": "specific", "grant_ids": ["change-assessment"]}]


@pytest.mark.parametrize("selection,expected", [("priority", "incident-forensics"), ("override", "change-assessment"),
    ("latest", "change-assessment"), ("refused", "change-assessment"), ("restricted", "incident-forensics")])
def test_distinct_grants_pre_admission_and_one_owner_effect(installed, selection, expected):
    routes = _specific()
    if selection == "override":
        now = time.time()
        routes[1]["priority_override"] = {"priority": -1, "starts_at": now - 1, "ends_at": now + 30}
    if selection in {"latest", "restricted"}:
        routes = [{"id": "latest", "selection": "latest_qualified", "selector": {},
                   "model_family": "assessment-family", "model_class": "assessment-class"}]
    platform, coordinator, owner, policy = _multi(installed, routes, input_class="C3" if selection == "restricted" else "C2")
    if selection == "refused":
        coordinator.budget.refuse.add("incident-forensics")
    first = coordinator.admit(owner.occurrence, TASK)
    assert first.grant_id == expected
    assert first.resolved["dispatch_occurrence"]["policy_revision"] == policy["revision"]
    assert coordinator.admit(owner.occurrence, TASK).id == first.id
    assert len(coordinator.budget.calls) == (2 if selection == "refused" else 1)
    assert len(coordinator.budget.reserved) == 1
    proof = _run_proof(coordinator, owner, first)
    assert coordinator.dispatch(first.id, proof) == {"job_id": first.id, "status": "completed"}
    assert len(coordinator.budget.reserved) == 1 and len(coordinator.budget.mark_calls) == 1
    assert coordinator.worker.calls == 1 and coordinator.dispatch(first.id, proof) is None
    with platform.db.sessions() as session:
        actual = session.get(Job, first.id)
        assert actual.status == "completed" and actual.grant_id == expected
        assert b"private synthetic result" in platform.store.get(actual.artifact_key, actual.artifact_sha256)
        journal = session.scalars(select(MetadataRow).where(MetadataRow.key.startswith("dispatch_"))).all()
        assert all(TASK not in repr(row.value) and "private synthetic result" not in repr(row.value) for row in journal)


def test_occurrence_uncertain_reserve_reconciles_exact_key_after_restart(installed):
    platform, coordinator, owner, policy = _multi(installed, _specific())
    coordinator.budget.lose_reserve_response = coordinator.budget.hide_reserve = True
    with pytest.raises(DispatchUncertain):
        coordinator.admit(owner.occurrence, TASK)
    assert len(coordinator.budget.calls) == 1
    with platform.db.sessions() as session:
        assert session.scalars(select(Job)).all() == []
    save_policy(platform, "dispatch-test", policy["revision"],
        {"schema_version": "sovite.route-policy/v1", "routes": list(reversed(_specific()))}, actor="operator")
    restarted = DispatchCoordinator(platform, policy_id="dispatch-test", evidence=coordinator.evidence,
        budget=coordinator.budget, worker=coordinator.worker, owner_proof=owner)
    coordinator.budget.hide_reserve = False
    job = restarted.admit(owner.occurrence, TASK)
    assert job.grant_id == "incident-forensics" and len(coordinator.budget.calls) == 1
    assert job.resolved["dispatch_occurrence"]["policy_revision"] == policy["revision"]
    proof = _run_proof(restarted, owner, job)
    coordinator.budget.lose_mark_response = coordinator.budget.hide_mark = True
    with pytest.raises(DispatchUncertain):
        restarted.dispatch(job.id, proof)
    assert restarted.worker.calls == 0 and len(coordinator.budget.mark_calls) == 1
    coordinator.budget.hide_mark = False
    owner.active = False
    with pytest.raises(PlatformError):
        restarted.dispatch(job.id, proof)
    assert restarted.worker.calls == 0
    owner.active = True
    restarted = DispatchCoordinator(platform, policy_id="dispatch-test", evidence=coordinator.evidence,
        budget=coordinator.budget, worker=coordinator.worker, owner_proof=owner)
    assert restarted.dispatch(job.id, proof) == {"job_id": job.id, "status": "completed"}
    assert restarted.worker.calls == 1 and len(coordinator.budget.mark_calls) == 1


def test_occurrence_binding_refuses_task_scope_and_lease_changes(installed):
    platform, coordinator, owner, _ = _multi(installed, _specific())
    with pytest.raises(PlatformError):
        coordinator.admit(owner.occurrence, TASK + "changed")
    assert coordinator.budget.calls == []
    job = coordinator.admit(owner.occurrence, TASK)
    owner.occurrence = replace(owner.occurrence, invocation_id="another-invocation")
    with pytest.raises(DispatchUncertain):
        coordinator.admit(owner.occurrence, TASK)
    owner.occurrence = replace(owner.occurrence, invocation_id="invocation-1")
    proof = _run_proof(coordinator, owner, job)
    owner.run = replace(proof, job_fence="a" * 32 if proof.job_fence != "a" * 32 else "b" * 32)
    with pytest.raises(DispatchUncertain):
        coordinator.dispatch(job.id, owner.run)
    assert not coordinator.budget.mark_calls and coordinator.worker.calls == 0
    owner.run = proof
    platform.inhibit(job.grant_id, "fixture revocation")
    with pytest.raises(Exception):
        coordinator.dispatch(job.id, proof)
    assert not coordinator.budget.mark_calls and coordinator.worker.calls == 0


def test_concurrent_occurrence_admission_uses_one_hold_and_job(installed):
    platform, coordinator, owner, _ = _multi(installed, _specific())
    def admit_one(_):
        try:
            return coordinator.admit(owner.occurrence, TASK).id
        except DispatchUncertain:
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(admit_one, range(4)))
    first = coordinator.admit(owner.occurrence, TASK)
    assert all(result is None or result == first.id for result in results)
    assert len(coordinator.budget.calls) == 1
    with platform.db.sessions() as session:
        assert [row.id for row in session.scalars(select(Job)).all()] == [first.id]


def test_missing_private_composition_has_no_admission(installed):
    platform, coordinator, owner, _ = _multi(installed, _specific())
    coordinator.owner_proof = None
    with pytest.raises(PlatformError) as error:
        coordinator.admit(owner.occurrence, TASK)
    assert error.value.code == "dispatch_owner_proof_required"
    assert coordinator.budget.calls == []
    with platform.db.sessions() as session:
        assert session.scalars(select(Job)).all() == []


def test_legacy_uncertain_reserve_recovers_only_original_key(installed):
    platform, coordinator, deps, job = _setup(installed)
    original_resolve = deps[1].reconcile_reserve
    deps[1].lose_reserve_response = True
    deps[1].reconcile_reserve = lambda **kwargs: None
    proof = _proof(job)
    with pytest.raises(DispatchUncertain):
        coordinator.dispatch(job.id, proof)
    current = read_policy(platform, "dispatch-test")
    save_policy(platform, "dispatch-test", current["revision"],
        {"schema_version": "sovite.route-policy/v1", "routes": _specific()}, actor="operator")
    deps[1].reconcile_reserve = original_resolve
    restarted = DispatchCoordinator(platform, policy_id="dispatch-test", evidence=deps[0],
        budget=deps[1], worker=deps[2], owner_proof=coordinator.owner_proof)
    assert restarted.dispatch(job.id, proof) == {"job_id": job.id, "status": "completed"}
    assert len(deps[1].calls) == 1 and len(deps[1].marked) == 1 and deps[2].calls == 1


@pytest.mark.parametrize("phase", ["reserve", "mark"])
def test_owner_process_interruption_during_pending_operation_is_reconciled(installed, phase):
    class Interrupted(BaseException):
        pass

    platform, coordinator, owner, _ = _multi(installed, _specific())
    budget = coordinator.budget
    if phase == "reserve":
        original = budget.reserve
        def interrupted(**kwargs):
            original(**kwargs)
            raise Interrupted()
        budget.reserve = interrupted
        with pytest.raises(Interrupted):
            coordinator.admit(owner.occurrence, TASK)
        budget.reserve = original
    job = coordinator.admit(owner.occurrence, TASK)
    proof = _run_proof(coordinator, owner, job)
    if phase == "mark":
        original = budget.mark_dispatched
        def interrupted(**kwargs):
            original(**kwargs)
            raise Interrupted()
        budget.mark_dispatched = interrupted
        with pytest.raises(Interrupted):
            coordinator.dispatch(job.id, proof)
        budget.mark_dispatched = original
    restarted = DispatchCoordinator(platform, policy_id="dispatch-test", evidence=coordinator.evidence,
        budget=budget, worker=coordinator.worker, owner_proof=owner)
    assert restarted.dispatch(job.id, proof) == {"job_id": job.id, "status": "completed"}
    assert len(budget.calls) == len(budget.mark_calls) == coordinator.worker.calls == 1


def _gateway_setup(installed, gateway_bundle):
    platform, _, _ = installed
    bundle = copy.deepcopy(gateway_bundle)
    bundle["mode"] = "development"
    generation = platform.activate(platform.compile(bundle))
    grant = "incident-forensics"
    model, harness = bundle["models"][0], bundle["harnesses"][0]
    now = time.time()
    evidence = TrustedRouteEvidence(grant, generation, model["id"], model["model"], model["adapter"],
        "family", "class", harness["id"], tuple(harness["capabilities"]), "private-provider", True, True,
        now + 300, now - 1, now + 300, "owner-entitlement", "1.25", (1, 0, 0, ()))
    occurrence = OwnerOccurrenceProof("gateway-occurrence", "run-1", "attempt-1", "invocation-1", 72,
        "owner-lease-1", "owner-fence-1", generation, "operator", "workspace-1", "repository-1",
        digest(TASK), "C2", True, True, True)
    owner = ScopedOwner(occurrence)
    budget = SharedBudget(owner)
    worker = WorkerBoundary(platform)
    save_policy(platform, "dispatch-test", None,
        {"schema_version": "sovite.route-policy/v1", "routes": _specific()}, actor="operator")
    coordinator = DispatchCoordinator(platform, policy_id="dispatch-test", evidence=MultiEvidence({grant: evidence}),
        budget=budget, worker=worker, owner_proof=owner)
    return platform, coordinator, owner


def test_gateway_capability_only_after_durable_mark(installed, gateway_bundle):
    from sovite.authority import checksum
    from sovite.db import ExecutionAuthority

    platform, coordinator, owner = _gateway_setup(installed, gateway_bundle)
    budget, worker = coordinator.budget, coordinator.worker
    job = coordinator.admit(owner.occurrence, TASK)
    proof = _run_proof(coordinator, owner, job)
    with platform.db.sessions() as session:
        assert session.get(ExecutionAuthority, job.id) is None
    budget.lose_mark_response = budget.hide_mark = True
    with pytest.raises(DispatchUncertain):
        coordinator.dispatch(job.id, proof)
    with platform.db.sessions() as session:
        assert session.get(ExecutionAuthority, job.id) is None
    wrap = worker.dispatch
    def scoped_worker(**kwargs):
        claimed = kwargs["job"]
        assert len(budget.mark_calls) == 1
        with platform.db.sessions() as session:
            execution = session.get(ExecutionAuthority, job.id)
            assert execution.capability_digest == checksum(claimed.execution_capability)
            assert execution.fence == proof.job_fence
        return wrap(**kwargs)
    worker.dispatch = scoped_worker
    budget.hide_mark = False
    assert coordinator.dispatch(job.id, proof) == {"job_id": job.id, "status": "completed"}
    with platform.db.sessions() as session:
        assert session.get(ExecutionAuthority, job.id).capability_digest == ""


def test_latest_qualified_uses_release_order_and_excludes_inhibited_binding(installed):
    routes = [{"id": "latest", "selection": "latest_qualified", "selector": {},
               "model_family": "assessment-family", "model_class": "assessment-class"}]
    platform, coordinator, owner, _ = _multi(installed, routes)
    first, second = "incident-forensics", "change-assessment"
    coordinator.evidence.values[first] = replace(coordinator.evidence.values[first], release=(3, 0, 0, ()))
    coordinator.evidence.values[second] = replace(coordinator.evidence.values[second], release=(3, 0, 0, ("rc", 1)))
    # The stable exact installed release outranks the prerelease.
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.grant_id == first
    # A separate owner occurrence cannot pick the inhibited binding.
    platform.inhibit_binding(coordinator.evidence.values[first].model_id, "fixture inhibit")
    owner.occurrence = replace(owner.occurrence, occurrence_id="occurrence-2", run_id="run-2", attempt_id="attempt-2")
    assert coordinator.admit(owner.occurrence, TASK).grant_id == second


def test_original_reserve_status_positive_refusal_may_advance_captured_order(installed):
    platform, coordinator, owner, policy = _multi(installed, _specific())
    budget = coordinator.budget
    original_reserve = budget.reserve
    original_reconcile = budget.reconcile_reserve
    uncertain = []
    def reserve(**kwargs):
        if kwargs["evidence"].grant_id == "incident-forensics":
            uncertain.append(kwargs["key"])
            raise TimeoutError("synthetic refusal status delayed")
        return original_reserve(**kwargs)
    budget.reserve = reserve
    with pytest.raises(DispatchUncertain):
        coordinator.admit(owner.occurrence, TASK)
    def reconcile(**kwargs):
        if kwargs["key"] == uncertain[0]:
            raise DispatchRefused("owner positively confirmed refusal of this key")
        return original_reconcile(**kwargs)
    budget.reconcile_reserve = reconcile
    save_policy(platform, "dispatch-test", policy["revision"],
        {"schema_version": "sovite.route-policy/v1", "routes": _specific()[:1]}, actor="operator")
    assert coordinator.admit(owner.occurrence, TASK).grant_id == "change-assessment"
    assert len(uncertain) == 1 and len(budget.reserved) == 1


def test_scoped_caller_and_task_owner_proof_remain_exact(installed):
    platform, coordinator, owner, _ = _multi(installed, list(reversed(_specific())))
    owner.occurrence = replace(owner.occurrence, principal_id="cloud-codex", is_operator=False)
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.caller == "cloud-codex" and job.grant_id == "incident-forensics"
    with platform.db.sessions() as session:
        record = session.get(MetadataRow, job.resolved["dispatch_occurrence"]["key"]).value
        assert owner.occurrence.fence not in repr(record) and owner.occurrence.lease_id not in repr(record)
    proof = _run_proof(coordinator, owner, job)
    with platform.db.sessions.begin() as session:
        actual = session.get(Job, job.id)
        actual.resolved = {**actual.resolved, "model": {**actual.resolved["model"], "model": "changed-model"}}
    with pytest.raises(DispatchUncertain):
        coordinator.dispatch(job.id, proof)
    assert coordinator.worker.calls == 0 and not coordinator.budget.mark_calls


def test_scoped_claim_does_not_change_ordinary_fairness_progress(installed):
    platform, coordinator, owner, _ = _multi(installed, _specific())
    ordinary_job = platform.submit("incident-forensics", "ordinary fixture task", "operator", "ordinary-task", "C2", True)
    ordinary_worker = Worker(platform)
    ordinary = ordinary_worker.claim()
    assert ordinary.id == ordinary_job.id
    ordinary_worker.finish(ordinary.id, artifact=platform.store.put(ordinary.id, {"answer": "fixture"}),
                           fence=ordinary.execution_fence)
    def cursor_snapshot():
        with platform.db.sessions() as session:
            return {row.key: row.value for row in session.scalars(select(MetadataRow).where(
                MetadataRow.key.startswith("dispatch_fair:")))}
    before = cursor_snapshot()
    assert before
    job = coordinator.admit(owner.occurrence, TASK)
    private_leases = LeaseService(platform, "private-dispatch-fair-test", {},
        dispatch_occurrence_key=job.resolved["dispatch_occurrence"]["key"])
    assert private_leases.claim().id == job.id
    assert cursor_snapshot() == before


@pytest.mark.parametrize("trial_mode,expected", [("zero", "change-assessment"),
                                                   ("full", "incident-forensics"),
                                                   ("expired", "change-assessment")])
def test_trial_cohort_and_window_gate_actual_owner_admission(installed, trial_mode, expected):
    now = time.time()
    trial = {"id": "model-trial-public-a", "starts_at": now - 20, "ends_at": now + 60,
             "basis_points": 10000}
    if trial_mode == "zero":
        trial["basis_points"] = 0
    elif trial_mode == "expired":
        trial["starts_at"], trial["ends_at"] = now - 20, now
    routes = [{"id": "trial-model", "selection": "specific", "grant_ids": ["incident-forensics"],
               "trial": trial},
              {"id": "general", "selection": "specific", "grant_ids": ["change-assessment"]}]
    platform, coordinator, owner, _ = _multi(installed, routes)
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.grant_id == expected
    if trial_mode == "full":
        assert trial_cohort(owner.occurrence, trial["id"]) in range(10000)


@pytest.mark.parametrize("included", [True, False])
def test_partial_trial_cohort_boundary_uses_authenticated_occurrence(installed, included):
    now = time.time()
    trial = {"id": "partial-boundary", "starts_at": now - 20, "ends_at": now + 60, "basis_points": 10000}
    routes = [{"id": "trial-model", "selection": "specific", "grant_ids": ["incident-forensics"], "trial": trial},
              {"id": "general", "selection": "specific", "grant_ids": ["change-assessment"]}]
    platform, coordinator, owner, saved = _multi(installed, routes)
    bucket = trial_cohort(owner.occurrence, trial["id"])
    assert 0 < bucket < 9999
    trial["basis_points"] = bucket + int(included)
    save_policy(platform, "dispatch-test", saved["revision"],
                {"schema_version": "sovite.route-policy/v1", "routes": routes}, actor="operator")
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.grant_id == ("incident-forensics" if included else "change-assessment")


def test_legacy_job_without_occurrence_cannot_enter_trial(installed):
    now = time.time()
    _, coordinator, deps, job = _setup(installed, route={"id": "trial-only", "selection": "specific",
        "grant_ids": ["incident-forensics"], "trial": {"id": "legacy-refusal", "starts_at": now - 20,
        "ends_at": now + 60, "basis_points": 10000}})
    with pytest.raises(PlatformError):
        coordinator.dispatch(job.id, _proof(job))
    assert deps[1].calls == [] and deps[2].calls == 0


def test_expired_captured_fallback_cannot_start_new_reservation(installed):
    now = time.time()
    trial = {"id": "fallback-expiry", "starts_at": now - 20, "ends_at": now + 5, "basis_points": 10000}
    routes = [{"id": "general", "selection": "specific", "grant_ids": ["incident-forensics"]},
              {"id": "trial-model", "selection": "specific", "grant_ids": ["change-assessment"], "trial": trial}]
    _, coordinator, owner, _ = _multi(installed, routes)
    observed = [now]
    coordinator.clock = lambda: observed[0]
    calls = []

    def reserve(*, proof, key, evidence):
        calls.append(evidence.grant_id)
        observed[0] = now + 6
        raise DispatchRefused("synthetic ordinary route refusal")

    coordinator.budget.reserve = reserve
    with pytest.raises(PlatformError, match="Every captured route"):
        coordinator.admit(owner.occurrence, TASK)
    assert calls == ["incident-forensics"]


def test_trial_replay_keeps_captured_cohort_after_policy_edit(installed):
    now = time.time()
    trial = {"id": "replay-stable-trial", "starts_at": now - 10, "ends_at": now + 60,
             "basis_points": 10000}
    routes = [{"id": "trial-model", "selection": "specific", "grant_ids": ["incident-forensics"], "trial": trial},
              {"id": "general", "selection": "specific", "grant_ids": ["change-assessment"]}]
    platform, coordinator, owner, saved = _multi(installed, routes)
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.grant_id == "incident-forensics"
    save_policy(platform, "dispatch-test", saved["revision"],
                {"schema_version": "sovite.route-policy/v1", "routes": routes[1:]}, actor="operator")
    coordinator.clock = lambda: now + 120
    replay = coordinator.admit(owner.occurrence, TASK)
    assert replay.id == job.id and replay.grant_id == "incident-forensics"
    assert replay.resolved["dispatch_occurrence"]["policy_revision"] == saved["revision"]


def test_trial_cohort_uses_logical_scope_and_stable_trial_id_only(installed):
    _, _, owner, _ = _multi(installed, _specific())
    proof = owner.occurrence
    cohort = trial_cohort(proof, "stable-trial")
    assert 0 <= cohort < 10000
    assert trial_cohort(replace(proof, task_digest="f" * 64, run_id="another-run",
                                attempt_id="another-attempt"), "stable-trial") == cohort


@pytest.mark.parametrize("constraint", [{"model_boundary": "public"}, {"harness_kind": "tool-agent"}, {"native_harness_kind": "native-claude"}])
def test_route_binding_selector_denies_existing_job_before_budget_or_effect(installed, constraint):
    route = {"id": "foreign", "selector": {}, "selection": "specific", **constraint}
    _, coordinator, deps, job = _setup(installed, route=route)
    with pytest.raises(PlatformError, match="No owner-qualified route"):
        coordinator.dispatch(job.id, _proof(job))
    assert not deps[1].calls and deps[2].calls == 0


@pytest.mark.parametrize("constraint", [{"model_boundary": "public"}, {"harness_kind": "tool-agent"}, {"native_harness_kind": "native-claude"}])
def test_route_binding_selector_falls_back_before_reservation(installed, constraint):
    routes = [{"id": "foreign", "selector": {}, "selection": "specific", **constraint},
              {"id": "private", "selector": {}, "selection": "latest_qualified", "model_boundary": "private", "harness_kind": "demo"}]
    _, coordinator, owner, _ = _multi(installed, routes)
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.resolved["dispatch_occurrence"]["route_id"] == "private"
    assert len(coordinator.budget.calls) == 1
