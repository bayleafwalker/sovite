"""Private, fail-closed owner coordinator for preference-routed job attempts.

This module is a composition seam, not an API. Route observations are never read
here. The caller must inject trusted binding evidence, authenticated run proof,
the shared commitment-budget owner, and a worker boundary.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from decimal import Decimal
import hashlib
import re
import time
from typing import Protocol

from .db import BindingState, ExecutionAuthority, Job, MetadataRow, WorkerExecutionLease, digest
from .provider_effects import request_allowed
from .route_policy_store import read_policy
from .route_policy import installed_binding_exclusion, known_billing_basis, trial_exclusion
from .service import PlatformError

_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def _valid_budget_scope_digest(value):
    return value is None or (type(value) is str and bool(re.fullmatch(r"[a-f0-9]{64}", value)))


def proof_digest(proof):
    """Preserve recorded lineage of proofs made before the Cloud adjunct."""
    value = asdict(proof)
    if value.get("budget_dispatch_scope_digest") is None:
        value.pop("budget_dispatch_scope_digest", None)
    return digest(value)


class DispatchRefused(Exception):
    """A positive, pre-effect refusal. Only this permits trying another route."""


class DispatchUncertain(Exception):
    """An owner operation may have committed; reconcile by the same key."""


@dataclass(frozen=True)
class OwnerRunProof:
    """Authenticated task-owner assertion, never caller supplied job metadata."""
    run_id: str
    attempt_id: str
    invocation_id: str
    work_item_id: int
    lease_id: str
    job_id: str
    fence: str
    generation: str
    principal_id: str
    workspace_id: str
    repository_id: str
    lease_active: bool
    authenticated: bool
    occurrence_id: str | None = None
    job_fence: str | None = None
    task_digest: str | None = None
    budget_dispatch_scope_digest: str | None = None

    def valid(self) -> bool:
        return (all(type(v) is str and bool(_TOKEN.fullmatch(v)) for v in
                    (self.run_id, self.attempt_id, self.invocation_id,
                     self.lease_id, self.job_id, self.fence, self.generation,
                     self.principal_id, self.workspace_id, self.repository_id))
                and _valid_budget_scope_digest(self.budget_dispatch_scope_digest)
                and type(self.work_item_id) is int and self.work_item_id > 0
                and type(self.job_fence) is str and bool(re.fullmatch(r"[a-f0-9]{32}", self.job_fence))
                and type(self.task_digest) is str and bool(re.fullmatch(r"[a-f0-9]{64}", self.task_digest))
                and self.lease_active is True and self.authenticated is True)


class OwnerProofResolver(Protocol):
    def resolve(self, proof: OwnerRunProof) -> OwnerRunProof | None: ...
    def resolve_occurrence(self, proof: OwnerOccurrenceProof) -> OwnerOccurrenceProof | None: ...


@dataclass(frozen=True)
class OwnerOccurrenceProof:
    """Owner-verified logical task occurrence before a Sovite Job exists."""
    occurrence_id: str
    run_id: str
    attempt_id: str
    invocation_id: str
    work_item_id: int
    lease_id: str
    fence: str
    generation: str
    principal_id: str
    workspace_id: str
    repository_id: str
    task_digest: str
    input_class: str
    is_operator: bool
    lease_active: bool
    authenticated: bool
    budget_dispatch_scope_digest: str | None = None

    def valid(self) -> bool:
        return (all(type(v) is str and bool(_TOKEN.fullmatch(v)) for v in
                    (self.occurrence_id, self.run_id, self.attempt_id, self.invocation_id,
                     self.lease_id, self.fence, self.principal_id, self.workspace_id,
                     self.repository_id, self.input_class))
                and _valid_budget_scope_digest(self.budget_dispatch_scope_digest)
                and type(self.generation) is str and bool(re.fullmatch(r"sha256:[a-f0-9]{64}", self.generation))
                and type(self.task_digest) is str and bool(re.fullmatch(r"[a-f0-9]{64}", self.task_digest))
                and type(self.work_item_id) is int and self.work_item_id > 0
                and type(self.is_operator) is bool and (not self.is_operator or self.principal_id == "operator")
                and self.lease_active is True and self.authenticated is True)


@dataclass(frozen=True)
class TrustedRouteEvidence:
    """Fresh owner-resolved facts for one installed grant; excludes credentials."""
    grant_id: str
    generation: str
    model_id: str
    provider_model: str
    model_adapter: str
    model_family: str
    model_class: str
    harness_id: str
    harness_capabilities: tuple[str, ...]
    provider: str
    account_entitled: bool
    qualified: bool
    qualification_expires_at: float
    observed_at: float
    expires_at: float
    billing_basis: str
    hold_amount: str
    release: tuple[int, int, int, tuple] | None = None

    def valid(self, now: float) -> bool:
        try:
            amount = Decimal(self.hold_amount)
        except Exception:
            return False
        return (all(type(v) is str and bool(_TOKEN.fullmatch(v)) for v in
                    (self.grant_id, self.model_id, self.model_adapter, self.model_family,
                     self.model_class, self.harness_id, self.provider))
                and known_billing_basis(self.billing_basis)
                and type(self.provider_model) is str and 0 < len(self.provider_model) <= 512
                and self.provider_model.isprintable() and self.provider_model == self.provider_model.strip()
                and type(self.generation) is str and bool(re.fullmatch(r"sha256:[a-f0-9]{64}", self.generation))
                and type(self.account_entitled) is bool and type(self.qualified) is bool
                and self.account_entitled and self.qualified
                and all(type(value) in (float, int) and float("-inf") < value < float("inf")
                        for value in (self.observed_at, self.expires_at, self.qualification_expires_at))
                and self.observed_at <= now < self.expires_at
                and now < self.qualification_expires_at
                and type(self.harness_capabilities) is tuple and len(self.harness_capabilities) <= 64
                and all(type(value) is str and bool(_TOKEN.fullmatch(value)) for value in self.harness_capabilities)
                and amount.is_finite() and Decimal("0") < amount <= Decimal("1000000")
                and (self.release is None or _release_key(self.release) is not None))


class EvidenceResolver(Protocol):
    def grants(self, *, generation: str, route: dict) -> list[str]: ...
    def resolve(self, *, grant_id: str, generation: str, input_class: str,
                job: Job, proof: OwnerRunProof) -> TrustedRouteEvidence | None: ...
    def recheck(self, evidence: TrustedRouteEvidence, *, job: Job,
                proof: OwnerRunProof) -> bool: ...
    def resolve_occurrence(self, *, grant_id: str, generation: str, input_class: str,
                           recipe: dict, proof: OwnerOccurrenceProof) -> TrustedRouteEvidence | None: ...


class CommitmentBudget(Protocol):
    """Adapter to Vuoro budget reserve/status/mark-dispatched operations."""
    def reserve(self, *, proof: OwnerRunProof | OwnerOccurrenceProof, key: str, evidence: TrustedRouteEvidence) -> str: ...
    def reconcile_reserve(self, *, proof: OwnerRunProof | OwnerOccurrenceProof, key: str) -> str | None: ...
    def mark_dispatched(self, *, proof: OwnerRunProof, key: str, reservation_id: str) -> bool: ...
    def reconcile_dispatched(self, *, proof: OwnerRunProof, key: str, reservation_id: str) -> bool: ...


class DispatchWorker(Protocol):
    def dispatch(self, *, job: Job, evidence: TrustedRouteEvidence,
                 proof: OwnerRunProof, authorization_check) -> object: ...


def _stable(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def _key(job_id: str, attempt: str) -> str:
    return "dispatch_" + _stable("sovite.dispatch/v1", job_id, attempt)


def _row_key(key: str) -> str:
    return "dispatch_" + key.removeprefix("dispatch_")


def _release_key(value):
    if (type(value) is not tuple or len(value) != 4
            or any(type(number) is not int or not 0 <= number <= 2**31 - 1 for number in value[:3])
            or type(value[3]) is not tuple or len(value[3]) > 16):
        return None
    # Structured SemVer identifiers only; never compare display names or mixed
    # Python types. Stable releases sort above prereleases of the same version.
    pre = []
    for part in value[3]:
        if type(part) is int and 0 <= part <= 2**31 - 1:
            pre.append((0, part))
        elif type(part) is str and re.fullmatch(r"[A-Za-z0-9-]{1,64}", part):
            pre.append((1, part))
        else:
            return None
    return (*value[:3], (0, tuple(pre)) if pre else (1, ()))


def evidence_identity(evidence: TrustedRouteEvidence) -> str:
    # Fresh observations may be refreshed after a network failure. The exact
    # qualified route, release, entitlement, and amount may never change.
    value = asdict(evidence)
    for field in ("observed_at", "expires_at", "qualification_expires_at"):
        value.pop(field)
    return digest(value)


def exact_evidence(evidence, recipe, generation, now):
    return (isinstance(evidence, TrustedRouteEvidence) and evidence.valid(now)
            and evidence.generation == generation
            and evidence.grant_id == recipe["grant"]["id"]
            and evidence.model_id == recipe["model"]["id"]
            and evidence.provider_model == recipe["model"]["model"]
            and evidence.model_adapter == recipe["model"]["adapter"]
            and evidence.harness_id == recipe["harness"]["id"]
            and evidence.harness_capabilities == tuple(recipe["harness"].get("capabilities", ())))


def check_live_job_fence(session, job, proof):
    from .lease_service import LeaseService, execution_owner_key
    lease = session.get(WorkerExecutionLease, job.id)
    now = time.time()
    if (lease is None or lease.phase != "started" or job.status != "running" or job.cancel_requested
            or lease.fence != proof.job_fence or job.lease_until != lease.lease_until
            or not job.lease_until or job.lease_until <= now
            or not lease.execution_deadline or lease.execution_deadline <= now
            or digest(job.task) != proof.task_digest or not job.lease_owner):
        raise DispatchUncertain("Exact task or actual Sovite execution fence is unavailable")
    LeaseService._check_lease_finite(job, lease)
    if job.lease_owner.startswith("execution:"):
        owner_matches = job.lease_owner == execution_owner_key(workload_id=lease.workload_id, instance_id=lease.instance_id)
    else:
        owner_matches = hashlib.sha256(job.lease_owner.encode()).hexdigest() == lease.instance_id
    if not owner_matches:
        raise DispatchUncertain("Actual Sovite execution owner differs from its lease")
    return lease


def _priority(route: dict, index: int, now: float) -> int:
    window = route.get("priority_override")
    if window and window["starts_at"] <= now < window["ends_at"]:
        return window["priority"]
    return index


def _matches(route: dict, evidence: TrustedRouteEvidence) -> bool:
    selector = route.get("selector", {})
    return (evidence.grant_id in route.get("grant_ids", [evidence.grant_id])
            and evidence.model_id in selector.get("model_ids", [evidence.model_id])
            and evidence.harness_id in selector.get("harness_ids", [evidence.harness_id])
            and route.get("model_id", evidence.model_id) == evidence.model_id
            and route.get("model_adapter", evidence.model_adapter) == evidence.model_adapter
            and route.get("model_family", evidence.model_family) == evidence.model_family
            and route.get("model_class", evidence.model_class) == evidence.model_class
            and set(route.get("required_harness_capabilities", ())) <= set(evidence.harness_capabilities)
            and route.get("required_billing_basis", evidence.billing_basis) == evidence.billing_basis
            and (route["selection"] != "latest_qualified" or _release_key(evidence.release) is not None))


class DispatchCoordinator:
    """Durable, idempotent route selection and pre-dispatch commitment fence."""
    def __init__(self, platform, *, policy_id: str, evidence: EvidenceResolver,
                 budget: CommitmentBudget, worker: DispatchWorker,
                 owner_proof: OwnerProofResolver | None = None, clock=time.time, review_only: bool = False):
        self.platform, self.policy_id = platform, policy_id
        self.evidence, self.budget, self.worker = evidence, budget, worker
        self.owner_proof, self.clock = owner_proof, clock
        if type(review_only) is not bool:
            raise ValueError("Review-only dispatch must be explicit")
        self.review_only = review_only

    def admit(self, proof: OwnerOccurrenceProof, task: str, *, review=None):
        if self.review_only != (review is not None):
            raise PlatformError("review_dispatch_scope", "The private dispatcher requires its enrolled task class", 403)
        from .dispatch_admission import admit
        return admit(self, proof, task, review=review)

    def dispatch(self, job_id: str, proof: OwnerRunProof):
        if (self.platform.settings.hosting_envelope_path or self.owner_proof is None or not isinstance(proof, OwnerRunProof)
                or not proof.valid() or proof.job_id != job_id
                or self.owner_proof.resolve(proof) != proof):
            raise PlatformError("dispatch_owner_proof_required", "Authenticated active run and attempt proof is required", 403)
        key = _key(job_id, proof.attempt_id)
        prior = self._read(key)
        with self.platform.db.sessions() as session:
            job = session.get(Job, job_id)
            if job is None or (job.status != "running" and not (prior and prior["state"] == "completed")):
                raise PlatformError("dispatch_job_unavailable", "Running owner job is unavailable", 409)
            generation = job.generation
            occurrence = job.resolved.get("dispatch_occurrence")
            if self.review_only != (type(occurrence) is dict and "review_occurrence_digest" in occurrence):
                raise PlatformError("review_dispatch_scope", "The private dispatcher requires its enrolled task class", 403)
        if prior is not None:
            if (prior.get("schema") != "sovite.dispatch-state/v2"
                    or prior.get("proof_digest") != proof_digest(proof)
                    or prior.get("generation") != generation):
                raise DispatchUncertain("Stored dispatch lineage does not match the authenticated attempt")
            if prior["state"] in {"worker_uncertain", "refused", "held_stale"}:
                raise DispatchUncertain("This attempt has an unresolved or refused durable binding")
            if prior["state"] == "completed":
                return None
            evidence = self._resolve_job_evidence(job, proof, prior["route_snapshot"], prior["evidence_digest"])
            return self._resume(key, prior, job, evidence, proof)

        occurrence = job.resolved.get("dispatch_occurrence")
        if occurrence is not None:
            from .dispatch_admission import dispatch_binding
            binding = dispatch_binding(self, job, proof)
            route = binding["route"]
            evidence = self._resolve_job_evidence(job, proof, route, binding["evidence_digest"])
            state = self._new_state(job, proof, route, binding["policy_revision"], evidence,
                                    binding["reserve_key"], binding["dispatch_key"], binding["reservation_id"])
        else:
            policy = read_policy(self.platform, self.policy_id)
            candidates = []
            for index, route in enumerate(policy["policy"]["routes"]):
                if trial_exclusion(route, self.clock()) is not None:
                    continue
                try:
                    evidence = self._resolve_job_evidence(job, proof, route)
                except PlatformError:
                    continue
                candidates.append((_priority(route, index, self.clock()), index, route, evidence))
            if not candidates:
                raise PlatformError("dispatch_route_unavailable", "No owner-qualified route is currently available", 503)
            _, _, route, evidence = min(candidates, key=lambda item: item[:2])
            effect_key = key + "_" + _stable(route["id"], evidence.grant_id)[:20]
            state = self._new_state(job, proof, route, policy["revision"], evidence,
                                    effect_key + "_reserve", effect_key + "_dispatch", None)
        self._boundary_recheck(job.id, evidence, proof)
        if not self._write(key, state, expected=None):
            raise DispatchUncertain("Another retry already claimed this attempt")
        if state["state"] == "reserve_pending":
            try:
                reservation = self.budget.reserve(proof=proof, key=state["reserve_key"], evidence=evidence)
            except DispatchRefused as exc:
                self._transition(key, state, "refused")
                raise PlatformError("dispatch_pre_dispatch_refused", "The pinned route was positively refused", 503) from exc
            except Exception:
                reservation = None
            if not self._reservation_valid(reservation):
                state = self._transition(key, state, "reserve_uncertain")
            else:
                state = self._transition(key, state, "held", reservation_id=reservation)
        return self._resume(key, state, job, evidence, proof)

    def _resolve_job_evidence(self, job, proof, route, expected_digest=None):
        with self.platform.db.sessions() as session:
            current_job = session.get(Job, job.id)
            if current_job is None or current_job.status != "running" or current_job.cancel_requested:
                raise PlatformError("dispatch_job_unavailable", "Running owner job is unavailable", 409)
            recipe = self.platform.authorize_existing_job(session, current_job)
        if installed_binding_exclusion(route, recipe["model"], recipe["harness"], recipe["destinations"]) is not None:
            raise PlatformError("dispatch_route_unavailable", "No exact owner-qualified route is currently available", 503)
        evidence = self.evidence.resolve(grant_id=job.grant_id, generation=job.generation,
            input_class=recipe["input_class"], job=job, proof=proof)
        if (not exact_evidence(evidence, recipe, job.generation, self.clock())
                or not _matches(route, evidence)
                or (expected_digest is not None and evidence_identity(evidence) != expected_digest)):
            raise PlatformError("dispatch_route_unavailable", "No exact owner-qualified route is currently available", 503)
        self._boundary_recheck(job.id, evidence, proof)
        return evidence

    def _new_state(self, job, proof, route, revision, evidence, reserve_key, dispatch_key, reservation):
        return {"schema": "sovite.dispatch-state/v2", "job_id": job.id,
                "attempt_id": proof.attempt_id, "run_id": proof.run_id,
                "proof_digest": proof_digest(proof), "generation": job.generation,
                "grant_id": evidence.grant_id, "route_id": route["id"],
                "policy_revision": revision, "route_snapshot": dict(route),
                "evidence_digest": evidence_identity(evidence),
                "state": "held" if reservation else "reserve_pending",
                "reserve_key": reserve_key, "dispatch_key": dispatch_key,
                "reservation_id": reservation, "created_at": self.clock()}

    @staticmethod
    def _reservation_valid(value):
        return type(value) is str and bool(_TOKEN.fullmatch(value))

    def _resume(self, key, state, job, evidence, proof):
        self._boundary_recheck(job.id, evidence, proof)
        if state["state"] in {"reserve_pending", "reserve_uncertain"}:
            try:
                reservation = self.budget.reconcile_reserve(proof=proof, key=state["reserve_key"])
            except DispatchRefused as exc:
                self._boundary_recheck(job.id, evidence, proof)
                self._transition(key, state, "refused")
                raise PlatformError("dispatch_pre_dispatch_refused", "The pinned route was positively refused", 503) from exc
            except Exception:
                reservation = None
            if not self._reservation_valid(reservation):
                raise DispatchUncertain("Budget reservation response is uncertain")
            self._boundary_recheck(job.id, evidence, proof)
            state = self._transition(key, state, "held", reservation_id=reservation)
        if state["state"] == "held":
            self._boundary_recheck(job.id, evidence, proof)
            state = self._transition(key, state, "mark_pending")
            try:
                marked = self.budget.mark_dispatched(proof=proof, key=state["dispatch_key"],
                                                     reservation_id=state["reservation_id"])
            except Exception:
                marked = False
            state = self._transition(key, state, "dispatched" if marked is True else "dispatch_uncertain")
        if state["state"] in {"mark_pending", "dispatch_uncertain"}:
            try:
                marked = self.budget.reconcile_dispatched(proof=proof, key=state["dispatch_key"],
                                                          reservation_id=state["reservation_id"])
            except Exception:
                marked = False
            if marked is not True:
                raise DispatchUncertain("Budget dispatch mark is not positively confirmed")
            self._boundary_recheck(job.id, evidence, proof)
            state = self._transition(key, state, "dispatched")
        self._boundary_recheck(job.id, evidence, proof)
        state = self._transition(key, state, "worker_uncertain")
        self._boundary_recheck(job.id, evidence, proof)
        # A model-gateway capability for routed work must remain within the
        # owner until the budget mark and one worker-entry claim are durable.
        if job.resolved.get("dispatch_occurrence") is not None:
            job = self._prepare_routed_worker(key, state, job.id, proof)
            self._boundary_recheck(job.id, evidence, proof)
        # The worker must write results through the task owner artifact path.
        self.worker.dispatch(job=job, evidence=evidence, proof=proof,
                             authorization_check=lambda: self._boundary_recheck(job.id, evidence, proof))
        with self.platform.db.sessions() as session:
            finished = session.get(Job, job.id)
            if (finished is None or finished.status not in {"completed", "failed", "cancelled", "blocked"}
                    or (finished.status == "completed" and not (finished.artifact_key and finished.artifact_sha256))):
                raise DispatchUncertain("Worker did not confirm a terminal owner operation")
            status = finished.status
        self._transition(key, state, "completed", worker_status=status)
        return {"job_id": job.id, "status": status}

    def _prepare_routed_worker(self, key, state, job_id, proof):
        from .authority import check_execution_binding, issue_execution
        from .dispatch_admission import check_run_binding
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            journal = session.get(MetadataRow, _row_key(key))
            job = session.get(Job, job_id)
            if (job is None or job.status != "running" or job.cancel_requested or journal is None
                    or journal.value != state or state["state"] != "worker_uncertain"
                    or state["proof_digest"] != proof_digest(proof)):
                raise DispatchUncertain("Private owner worker-entry claim is no longer current")
            previous_authority = session.get(ExecutionAuthority, job_id)
            if previous_authority is not None and previous_authority.capability_digest:
                raise DispatchUncertain("An earlier execution capability may still exist")
            check_run_binding(session, job, proof)
            recipe = self.platform.authorize_existing_job(session, job)
            if any(job.resolved.get(field) != value for field, value in recipe.items()):
                raise DispatchUncertain("Stored Job recipe differs from current owner authorization")
            check_execution_binding(self.platform, session, job)
            lease = session.get(WorkerExecutionLease, job_id)
            now = time.time()
            job.execution_fence = lease.fence
            job.execution_deadline = lease.execution_deadline
            issue_execution(self.platform, session, job, fence=lease.fence,
                workload=lease.workload_id, now=now, deadline=lease.execution_deadline)
            return job

    _TRANSITIONS = {"reserve_pending": {"refused", "reserve_uncertain", "held"},
                    "reserve_uncertain": {"held", "refused"}, "held": {"mark_pending"},
                    "mark_pending": {"dispatch_uncertain", "dispatched"},
                    "dispatch_uncertain": {"dispatched"}, "dispatched": {"worker_uncertain"},
                    "worker_uncertain": {"completed"}, "refused": set(),
                    "held_stale": set(), "completed": set()}

    def _read(self, key):
        with self.platform.db.sessions() as session:
            row = session.get(MetadataRow, _row_key(key))
            value = row.value if row else None
            if value is not None and (type(value) is not dict or value.get("state") not in self._TRANSITIONS):
                raise DispatchUncertain("Stored dispatch state is invalid")
            return value

    def _write(self, key, value, *, expected):
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            row = session.get(MetadataRow, _row_key(key))
            if row is None:
                if expected is not None or value["state"] not in {"reserve_pending", "held"}:
                    return False
                session.add(MetadataRow(key=_row_key(key), value=value))
            else:
                current = row.value
                if current != expected:
                    return False
                mutable = {"state", "reservation_id", "worker_status"}
                if ({k: v for k, v in current.items() if k not in mutable}
                        != {k: v for k, v in value.items() if k not in mutable}):
                    raise DispatchUncertain("Attempt binding mutation rejected")
                if value["state"] not in self._TRANSITIONS[current["state"]]:
                    raise DispatchUncertain("Non-monotonic dispatch transition rejected")
                if current["reservation_id"] is not None and value["reservation_id"] != current["reservation_id"]:
                    raise DispatchUncertain("Reservation mutation rejected")
                row.value = value
            return True

    def _transition(self, key, state, next_state, **changes):
        value = {**state, **changes, "state": next_state}
        if not self._write(key, value, expected=state):
            raise DispatchUncertain("Concurrent attempt state change; reconcile the original operation")
        return value

    def _boundary_recheck(self, job_id, evidence, proof):
        current_proof = self.owner_proof.resolve(proof) if self.owner_proof is not None else None
        if (not proof.valid() or proof.job_id != job_id or proof.lease_active is not True
                or current_proof != proof or proof.generation != evidence.generation):
            raise DispatchUncertain("Task owner lease or invocation proof is no longer active")
        with self.platform.db.sessions() as session:
            job = session.get(Job, job_id)
            if job is None or job.status != "running" or job.cancel_requested:
                raise DispatchUncertain("Owner job is no longer runnable")
            recipe = self.platform.authorize_existing_job(session, job)
            if any(job.resolved.get(field) != value for field, value in recipe.items()):
                raise DispatchUncertain("Stored Job recipe differs from current owner authorization")
            check_live_job_fence(session, job, proof)
            if job.resolved.get("dispatch_occurrence") is not None:
                from .dispatch_admission import check_run_binding
                check_run_binding(session, job, proof)
            if proof.principal_id != job.caller:
                raise DispatchUncertain("Owner principal no longer matches the admitted caller")
            bundle, generation = self.platform.active(session)
            if generation != evidence.generation or job.generation != generation or job.grant_id != evidence.grant_id:
                raise DispatchUncertain("Installed grant or generation changed before provider dispatch")
            grants = {item["id"]: item for item in bundle["grants"]}
            agents = {item["id"]: item for item in bundle["agents"]}
            models = {item["id"]: item for item in bundle["models"]}
            harnesses = {item["id"]: item for item in bundle["harnesses"]}
            grant = grants.get(job.grant_id)
            if grant is None:
                raise DispatchUncertain("Installed grant was revoked")
            agent = agents[grant["agent"]]
            model, harness = models[agent["model"]], harnesses[agent["harness"]]
            binding_state = session.get(BindingState, model["id"])
            if (not model.get("enabled", True) or (binding_state and binding_state.inhibited)
                    or not request_allowed(session, job.resolved)
                    or model["id"] != evidence.model_id or model["model"] != evidence.provider_model
                    or model["adapter"] != evidence.model_adapter or harness["id"] != evidence.harness_id
                    or tuple(harness.get("capabilities", ())) != evidence.harness_capabilities
                    or not evidence.valid(self.clock())
                    or not self.evidence.recheck(evidence, job=job, proof=proof)):
                raise DispatchUncertain("Trusted provider evidence is stale or no longer exact")
            return True
