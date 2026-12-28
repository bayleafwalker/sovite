"""Private composition of typed review admission and the existing owner dispatcher."""
from dataclasses import dataclass
import re

from sqlalchemy import select

from .db import Job, digest
from .dispatch_coordinator import DispatchCoordinator, DispatchUncertain, OwnerOccurrenceProof
from .operator_recipes import occurrence_identity
from .service import PlatformError

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def review_key(caller, occurrence):
    return digest({"caller": caller, "key": digest(occurrence_identity(occurrence)), "domain": "operator-occurrence/v1"})


@dataclass(frozen=True)
class ReviewDispatchEnrollment:
    recipe_id: str
    caller: str
    workspace_id: str
    repository_id: str


@dataclass(frozen=True)
class ReviewOwnerRequest:
    """The owner resolves an enrolled occurrence. No collector proof is accepted."""
    recipe_id: str
    caller: str
    workspace_id: str
    repository_id: str
    occurrence_id: str
    generation: str
    task_digest: str
    input_class: str


@dataclass(frozen=True)
class ReviewAdmission:
    occurrence: dict
    task: str
    grant_id: str
    policy_id: str

    def matches(self, proof, coordinator):
        return (type(self.occurrence) is dict and type(self.occurrence.get("review_packet")) is dict
                and self.policy_id == coordinator.policy_id and proof.is_operator is False
                and proof.occurrence_id == digest(occurrence_identity(self.occurrence))
                and proof.generation == self.occurrence.get("generation")
                and digest(self.task) == proof.task_digest)


def recover_review_job(platform, recipe, occurrence, task, caller):
    """Recover a prior receipt without requiring a current Work lease or reserve."""
    from .dispatch_admission import _bound_record
    with platform.db.sessions() as session:
        row = session.scalar(select(Job).where(Job.idempotency_key == review_key(caller, occurrence)))
        if row is None:
            return None
        metadata = row.resolved.get("dispatch_occurrence")
        request = {"grant_id": recipe["grant_id"], "task": task, "input_class": recipe["input_class"],
                   "operator_occurrence": occurrence, "dispatch_occurrence": metadata,
                   "expected_generation": occurrence["generation"]}
        if (row.caller != caller or row.generation != occurrence["generation"]
                or row.grant_id != recipe["grant_id"] or row.task != task
                or row.resolved.get("operator_occurrence") != occurrence or row.request_digest != digest(request)):
            raise PlatformError("review_dispatch_conflict", "Review occurrence differs from its stored owner receipt", 409)
        try:
            record = _bound_record(session, row)
        except DispatchUncertain:
            raise PlatformError("review_dispatch_uncertain", "Stored review dispatch binding is unavailable", 503) from None
        if record.get("policy_id") != recipe["owner_dispatch_policy"] or record.get("review_occurrence_digest") != digest(occurrence):
            raise PlatformError("review_dispatch_uncertain", "Stored review dispatch binding is unavailable", 503)
        return row


class ReviewDispatchOwner:
    """Explicit private API composition, bound to one exact issuer and Work scope.

    ``coordinator.owner_proof`` must supply a server-side
    resolve_review_occurrence(ReviewOwnerRequest) in addition to the existing
    current occurrence and run proof resolvers. It retrieves an independently
    enrolled Work mapping. The authenticated collector supplies no Work IDs,
    lease, fence, attestation, policy selection, or credential.
    """

    def __init__(self, coordinator: DispatchCoordinator, enrollment: ReviewDispatchEnrollment):
        if (not isinstance(coordinator, DispatchCoordinator) or not coordinator.review_only or coordinator.platform.settings.hosting_envelope_path
                or not isinstance(enrollment, ReviewDispatchEnrollment)
                or not all(type(value) is str and _ID.fullmatch(value) for value in (
                    enrollment.recipe_id, enrollment.caller, enrollment.workspace_id, enrollment.repository_id))
                or not callable(getattr(coordinator.owner_proof, "resolve_review_occurrence", None))):
            raise ValueError("An exact private enrolled review proof issuer is required")
        self.coordinator = coordinator
        self.platform = coordinator.platform
        self.enrollment = enrollment
        self.route_evidence_publisher = None
        self.runtime_supplier = None

    def refresh_route_evidence(self, proof):
        if self.route_evidence_publisher is not None:
            self.route_evidence_publisher(proof)

    def admit(self, recipe, occurrence, task, caller):
        if self.runtime_supplier is not None:
            try:
                current = self.runtime_supplier()
            except Exception:
                raise PlatformError("review_owner_proof_unavailable", "Current enrolled review owner is unavailable", 503) from None
            if current is not self:
                return current.admit(recipe, occurrence, task, caller)
        from .operator_recipes import check_admission
        from .review_enrollment_intents import record_intent
        enrollment = self.enrollment
        if (recipe["id"] != enrollment.recipe_id or caller != enrollment.caller
                or recipe.get("owner_dispatch_policy") != self.coordinator.policy_id):
            raise PlatformError("review_dispatch_forbidden", "Review dispatch is outside the installed owner enrollment", 403)
        request = ReviewOwnerRequest(recipe["id"], caller, enrollment.workspace_id, enrollment.repository_id,
                                     digest(occurrence_identity(occurrence)), occurrence["generation"],
                                     digest(task), recipe["input_class"])
        # Check owner packet admission, freshness, pause and due slot before
        # requesting an external proof or reserving any budget. Submit rechecks.
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            check_admission(self.platform, session, occurrence, grant_id=recipe["grant_id"], task=task,
                            input_class=recipe["input_class"], expected_generation=request.generation,
                            caller=caller, dispatch_policy_id=self.coordinator.policy_id)
            self.platform.authorize(session, recipe["grant_id"], caller, request.input_class,
                                    generation=request.generation, is_operator=False)
            record_intent(self.platform, session, request, recipe, occurrence, task)
        try:
            proof = self.coordinator.owner_proof.resolve_review_occurrence(request)
        except Exception:
            raise PlatformError("review_owner_proof_unavailable", "Current enrolled Work occurrence proof is unavailable", 503) from None
        if (not isinstance(proof, OwnerOccurrenceProof) or not proof.valid() or proof.is_operator
                or (proof.principal_id, proof.workspace_id, proof.repository_id, proof.occurrence_id,
                    proof.generation, proof.task_digest, proof.input_class) != (request.caller, request.workspace_id,
                    request.repository_id, request.occurrence_id, request.generation, request.task_digest, request.input_class)):
            raise PlatformError("review_owner_proof_unavailable", "Current enrolled Work occurrence proof is unavailable", 503)
        review = ReviewAdmission(occurrence, task, recipe["grant_id"], self.coordinator.policy_id)
        try:
            self.refresh_route_evidence(proof)
        except Exception:
            raise PlatformError("review_route_evidence_unavailable", "Current enrolled route evidence is unavailable", 503) from None
        try:
            return self.coordinator.admit(proof, task, review=review)
        except DispatchUncertain:
            raise PlatformError("review_dispatch_uncertain", "The original review dispatch remains held for reconciliation", 503) from None
