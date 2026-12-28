"""Execute a typed private review through one exact owner-authorized attempt."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock, get_ident
import time

from sqlalchemy import select

from .db import Job, digest
from .dispatch_admission import _bound_record, _candidate
from .dispatch_coordinator import (DispatchUncertain, OwnerOccurrenceProof, OwnerRunProof,
                                   evidence_identity, exact_evidence, proof_digest)
from .review_dispatch import ReviewDispatchOwner
from .lease_service import LeaseService
from .model_peer import PROTOCOL as OPERATOR_PEER
from .worker import Worker


class ScopedReviewWorker:
    """One reviewed occurrence, one scoped lease, one coordinator entry.

    This is a synchronous owner boundary. The owner proof and budget client may
    perform synchronous network reads. AdapterRunner runs on a separate event
    loop, and its synchronous authorization callbacks run on a dedicated thread
    so an asynchronous Work client can establish its own event loop.
    """

    def __init__(self, *, runner_factory=None):
        if runner_factory is not None and not callable(runner_factory):
            raise ValueError("An owner runner factory must be callable")
        self.runner_factory = runner_factory
        self._lock = Lock()
        self._current = None
        self._execution = None
        self._stop = Event()

    @staticmethod
    def accepts_recipe(recipe):
        """The trusted owner process may only issue a bounded no-tools peer call."""
        harness, model = recipe.get("harness", {}), recipe.get("model", {})
        if recipe.get("tools") != [] or recipe.get("agent", {}).get("tools") != []:
            return False
        if harness.get("kind") == "demo" and model.get("adapter") == "demo":
            return recipe.get("mode") == "development"
        destinations = [item for item in recipe.get("destinations", ()) if item.get("id") == model.get("destination")]
        return (recipe.get("mode") == "enforced" and harness.get("kind") == "tool-agent"
                and model.get("adapter") == "openai-compatible" and model.get("wire_api", "chat") == "chat"
                and model.get("identity_protocol") == OPERATOR_PEER
                and model.get("connection", {}).get("kind") != "model-gateway"
                and recipe.get("agent", {}).get("max_steps") == 1 and len(destinations) == 1
                and destinations[0].get("boundary") == "private")

    def request_stop(self):
        self._stop.set()
        running = self._execution
        if running is not None:
            loop, worker = running
            try:
                loop.call_soon_threadsafe(worker.stop.set)
            except RuntimeError:
                pass  # The exact execution loop has already closed.

    def recover_expired(self, owner: ReviewDispatchOwner):
        """Retire expired reviewed Jobs even after their Work enrollment was removed."""
        if not isinstance(owner, ReviewDispatchOwner) or owner.coordinator.worker is not self:
            raise DispatchUncertain("Private review recovery requires its owner scope")
        platform = owner.platform
        with platform.db.sessions() as session:
            rows = session.scalars(select(Job).where(Job.status == "running", Job.lease_until < time.time(),
                Job.caller == owner.enrollment.caller,
                Job.resolved["operator_occurrence"]["recipe_id"].as_string() == owner.enrollment.recipe_id,
                Job.resolved["dispatch_occurrence"]["key"].as_string().is_not(None)).order_by(Job.lease_until, Job.id).limit(128)).all()
            targets = []
            for job in rows:
                record = _bound_record(session, job)
                if record.get("policy_id") == owner.coordinator.policy_id and record.get("review_occurrence_digest"):
                    targets.append((job.id, record["key"]))
        retired = 0
        for job_id, key in targets:
            leases = LeaseService(platform, "private-review-recovery", {}, dispatch_occurrence_key=key)
            retired += int(leases.recover_dispatch_expired(job_id))
        return retired

    def run_occurrence(self, owner: ReviewDispatchOwner, occurrence: OwnerOccurrenceProof):
        """Poll a server-enrolled occurrence; absent or terminal Jobs are idle."""
        if (not isinstance(owner, ReviewDispatchOwner) or owner.coordinator.worker is not self
                or not isinstance(occurrence, OwnerOccurrenceProof) or not occurrence.valid()
                or occurrence.is_operator or (occurrence.principal_id, occurrence.workspace_id,
                    occurrence.repository_id) != (owner.enrollment.caller, owner.enrollment.workspace_id,
                                                owner.enrollment.repository_id)):
            raise DispatchUncertain("Private review worker occurrence scope differs from enrollment")
        coordinator, platform = owner.coordinator, owner.platform
        idempotency = digest({"caller": occurrence.principal_id, "key": occurrence.occurrence_id,
                              "domain": "operator-occurrence/v1"})
        with self._lock:
            if self._stop.is_set():
                return None
            with platform.db.sessions() as session:
                job = session.scalar(select(Job).where(Job.idempotency_key == idempotency))
                if job is None or job.status not in {"queued", "retry_wait", "running"}:
                    return None
                record = _bound_record(session, job)
                if (record.get("policy_id") != coordinator.policy_id
                        or not record.get("review_occurrence_digest")
                        or record["lineage"]["proof_digest"] != proof_digest(occurrence)
                        or job.resolved.get("operator_occurrence", {}).get("recipe_id") != owner.enrollment.recipe_id):
                    raise DispatchUncertain("Admitted review does not match the enrolled owner occurrence")
                job_id, key = job.id, record["key"]
                running = job.status == "running"
                expired = running and job.lease_until is not None and job.lease_until < time.time()
            if running:
                if expired:
                    leases = LeaseService(platform, "private-review-recovery", {}, dispatch_occurrence_key=key)
                    leases.recover_dispatch_expired(job_id)
                return None
            if not self.accepts_recipe(job.resolved):
                raise DispatchUncertain("The admitted review is outside the trusted no-tools worker profile")
            runner = self.runner_factory() if self.runner_factory is not None else None
            worker = Worker(platform, runner=runner, dispatch_occurrence_key=key)
            if coordinator.owner_proof.resolve_occurrence(occurrence) != occurrence:
                raise DispatchUncertain("The enrolled review Work occurrence changed before claim")
            owner.refresh_route_evidence(occurrence)
            evidence = coordinator.evidence.resolve_occurrence(grant_id=job.grant_id, generation=job.generation,
                input_class=occurrence.input_class, recipe=job.resolved, proof=occurrence)
            if (not exact_evidence(evidence, job.resolved, job.generation, coordinator.clock())
                    or evidence_identity(evidence) != _candidate(record)["evidence_digest"]):
                raise DispatchUncertain("The admitted route is unavailable before the scoped claim")
            claimed = worker.claim()
            if claimed is None:
                return None
            if claimed.id != job_id:
                raise DispatchUncertain("Scoped lease returned a foreign review Job")
            proof = OwnerRunProof(occurrence.run_id, occurrence.attempt_id, occurrence.invocation_id,
                occurrence.work_item_id, occurrence.lease_id, claimed.id, occurrence.fence, occurrence.generation,
                occurrence.principal_id, occurrence.workspace_id, occurrence.repository_id, True, True,
                occurrence.occurrence_id, claimed.execution_fence, occurrence.task_digest,
                occurrence.budget_dispatch_scope_digest)
            self._current = (worker, proof, get_ident())
            try:
                return coordinator.dispatch(claimed.id, proof)
            finally:
                self._current = None

    def dispatch(self, *, job, evidence, proof, authorization_check):
        """Called exclusively by the coordinator after a durable budget mark."""
        if self._current is None or not callable(authorization_check):
            raise DispatchUncertain("Review worker entry requires its current scoped lease")
        worker, expected, thread = self._current
        if (thread != get_ident() or proof != expected or job.id != proof.job_id or evidence.grant_id != job.grant_id
                or getattr(job, "execution_fence", None) != proof.job_fence
                or worker.execution_fences.get(job.id) != proof.job_fence or not self.accepts_recipe(job.resolved)):
            raise DispatchUncertain("Review worker attempt does not match the claimed lease")
        self._current = None
        # Never run the resolver's own asyncio.run inside the adapter event loop.
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="review-owner-proof") as checks:
            async def execute():
                self._execution = (asyncio.get_running_loop(), worker)
                if self._stop.is_set():
                    worker.stop.set()
                try:
                    await worker.execute(job, owner_authorization_check=lambda: checks.submit(authorization_check).result())
                finally:
                    self._execution = None
            asyncio.run(execute())
