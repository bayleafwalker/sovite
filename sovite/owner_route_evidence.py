"""Private, opt-in current route evidence from an enrolled independent attestor.

The signed complete snapshot supplies the owner evidence seam. It does not
perform model calls or grant provider credentials. Ordinary operator policy
observations never enter this store.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, fields
import re
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .db import Job, MetadataRow, canonical, digest
from .dispatch_coordinator import (
    OwnerOccurrenceProof, OwnerRunProof, TrustedRouteEvidence, check_live_job_fence,
    evidence_identity, exact_evidence,
)
from .service import PlatformError

SCHEMA = "sovite.owner-route-evidence/v1"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_SHA = re.compile(r"sha256:[a-f0-9]{64}")
_FIELDS = {field.name for field in fields(TrustedRouteEvidence)}
_MAX_CANDIDATES = 256
_AMOUNT = re.compile(r"(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,12})?")


@dataclass(frozen=True)
class RouteEvidenceEnrollment:
    issuer_id: str
    public_key: Ed25519PublicKey
    principal_id: str
    workspace_id: str
    repository_id: str
    grant_ids: tuple[str, ...]
    max_ttl_seconds: int = 300


def _deny(message="Owner route evidence unavailable", code="route_evidence_unavailable", status=409):
    raise PlatformError(code, message, status)


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _time(value):
    return type(value) in (int, float) and 0 < value < 253402300800


def route_evidence_scope(proof, input_class):
    if not isinstance(proof, (OwnerOccurrenceProof, OwnerRunProof)) or not proof.valid():
        _deny()
    if not _id(proof.occurrence_id) or not _id(input_class):
        _deny()
    if isinstance(proof, OwnerOccurrenceProof) and input_class != proof.input_class:
        _deny()
    scope = {
        "principal_id": proof.principal_id, "workspace_id": proof.workspace_id,
        "repository_id": proof.repository_id, "work_item_id": proof.work_item_id,
        "run_id": proof.run_id, "attempt_id": proof.attempt_id,
        "invocation_id": proof.invocation_id, "lease_id": proof.lease_id,
        "fence": proof.fence, "occurrence_id": proof.occurrence_id,
        "generation": proof.generation, "task_digest": proof.task_digest,
        "input_class": input_class,
    }
    if proof.budget_dispatch_scope_digest is not None:
        scope["budget_dispatch_scope_digest"] = proof.budget_dispatch_scope_digest
    return "sha256:" + digest(scope)


def _candidate(value, now):
    if type(value) is not dict or set(value) != _FIELDS | {"references"}:
        _deny()
    refs = value["references"]
    if (type(refs) is not dict or set(refs) != {"qualification", "entitlement", "pricing"}
            or not all(_sha(ref) for ref in refs.values())):
        _deny()
    data = {key: value[key] for key in _FIELDS}
    if type(data["harness_capabilities"]) is not list or type(data["hold_amount"]) is not str:
        _deny()
    data["harness_capabilities"] = tuple(data["harness_capabilities"])
    release = data["release"]
    if release is not None:
        if type(release) is not list or len(release) != 4 or type(release[3]) is not list:
            _deny()
        data["release"] = (*release[:3], tuple(release[3]))
    if not _AMOUNT.fullmatch(data["hold_amount"]):
        _deny()
    evidence = TrustedRouteEvidence(**data)
    if not evidence.valid(now):
        _deny()
    return evidence


class OwnerRouteEvidence:
    """One current complete signed snapshot per exact owner occurrence scope.

    Enrollment is installed by Keep, separate from the operator preference API.
    Publication requires a fresh authenticated owner proof. The attestor obtains
    and verifies the referenced qualification, entitlement and pricing receipts
    before signing; this store accepts only that bounded attestation.
    """

    def __init__(self, platform, *, installation_id, enrollments, owner_proof, clock=time.time):
        if (platform.settings.hosting_envelope_path or not _id(installation_id)
                or platform.settings.installation_id != installation_id or owner_proof is None):
            _deny("A private installed owner evidence authority is required", status=403)
        self.platform = platform
        self.installation_id = installation_id
        self.owner_proof = owner_proof
        self.clock = clock
        self.enrollments = {}
        for entry in enrollments:
            if (not isinstance(entry, RouteEvidenceEnrollment)
                    or not isinstance(entry.public_key, Ed25519PublicKey)
                    or not all(_id(value) for value in (entry.issuer_id, entry.principal_id,
                                                       entry.workspace_id, entry.repository_id))
                    or type(entry.grant_ids) is not tuple or not 1 <= len(entry.grant_ids) <= _MAX_CANDIDATES
                    or not all(_id(value) for value in entry.grant_ids)
                    or len(set(entry.grant_ids)) != len(entry.grant_ids)
                    or type(entry.max_ttl_seconds) is not int or not 1 <= entry.max_ttl_seconds <= 3600):
                _deny("Invalid installed route evidence enrollment", status=403)
            scope = (entry.principal_id, entry.workspace_id, entry.repository_id)
            if scope in self.enrollments:
                _deny("Ambiguous installed route evidence enrollment", status=403)
            self.enrollments[scope] = entry

    def _enrollment(self, proof):
        return self.enrollments.get((proof.principal_id, proof.workspace_id, proof.repository_id))

    def _current_proof(self, proof):
        resolver = self.owner_proof.resolve_occurrence if isinstance(proof, OwnerOccurrenceProof) else self.owner_proof.resolve
        try:
            current = resolver(proof)
        except Exception:
            _deny("Owner occurrence is no longer authenticated", status=403)
        if current != proof:
            _deny("Owner occurrence is no longer authenticated", status=403)

    def _validated(self, envelope, proof, input_class, now):
        scope = route_evidence_scope(proof, input_class)
        entry = self._enrollment(proof)
        if entry is None or type(envelope) is not dict or set(envelope) != {"payload", "signature"}:
            _deny()
        payload, signature = envelope["payload"], envelope["signature"]
        required = {"schema", "installation_id", "issuer_id", "scope_digest", "generation",
                    "revision", "observed_at", "expires_at", "candidates"}
        if (type(payload) is not dict or set(payload) != required
                or payload["schema"] != SCHEMA or payload["installation_id"] != self.installation_id
                or payload["issuer_id"] != entry.issuer_id or payload["scope_digest"] != scope
                or payload["generation"] != proof.generation or not _sha(payload["generation"])
                or type(payload["revision"]) is not int or not 1 <= payload["revision"] < 2**63
                or not _time(payload["observed_at"]) or not _time(payload["expires_at"])
                or not payload["observed_at"] <= now < payload["expires_at"]
                or not 0 < payload["expires_at"] - payload["observed_at"] <= entry.max_ttl_seconds
                or type(payload["candidates"]) is not list or len(payload["candidates"]) > _MAX_CANDIDATES
                or type(signature) is not str or len(signature) != 88):
            _deny()
        try:
            encoded = canonical(payload)
            if len(encoded) > 512 * 1024:
                _deny()
            entry.public_key.verify(base64.b64decode(signature, validate=True), encoded)
            candidates = {}
            for value in payload["candidates"]:
                evidence = _candidate(value, now)
                if (evidence.generation != proof.generation or evidence.grant_id not in entry.grant_ids
                        or evidence.grant_id in candidates
                        or evidence.observed_at < payload["observed_at"]
                        or evidence.expires_at > payload["expires_at"]):
                    _deny()
                candidates[evidence.grant_id] = evidence
        except PlatformError:
            raise
        except Exception:
            _deny()
        return scope, candidates

    def _recipe(self, session, proof, grant_id, input_class):
        if isinstance(proof, OwnerOccurrenceProof):
            return self.platform.authorize(session, grant_id, proof.principal_id, input_class,
                                           proof.generation, is_operator=proof.is_operator)
        job = session.get(Job, proof.job_id)
        if (job is None or job.caller != proof.principal_id or job.grant_id != grant_id
                or job.generation != proof.generation or job.resolved.get("input_class") != input_class):
            _deny()
        check_live_job_fence(session, job, proof)
        if job.resolved.get("dispatch_occurrence") is None:
            _deny()
        from .dispatch_admission import check_run_binding
        check_run_binding(session, job, proof)
        return self.platform.authorize_existing_job(session, job)

    def publish(self, *, proof, input_class, envelope):
        """Replace the exact scope snapshot under the authority lock; no effects."""
        # The installed publisher may retain its Python mapping; validate and
        # store a detached canonical JSON value, independent of that caller.
        try:
            envelope = json.loads(canonical(envelope))
        except Exception:
            _deny()
        now = self.clock()
        scope, candidates = self._validated(envelope, proof, input_class, now)
        self._current_proof(proof)
        key = "route_evidence_" + scope.removeprefix("sha256:")
        payload = envelope["payload"]
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            _, generation = self.platform.active(session)
            if generation != proof.generation or self.clock() >= payload["expires_at"]:
                _deny()
            row = session.get(MetadataRow, key)
            if row is not None:
                revision = row.value["payload"]["revision"]
                if payload["revision"] == revision and row.value == envelope:
                    return revision
                if payload["revision"] <= revision:
                    _deny("Route evidence revision is stale", "route_evidence_revision_conflict")
            # Publication is normally before admission. A running proof can
            # refresh only the exact admitted grant or revoke all evidence.
            for evidence in candidates.values():
                recipe = self._recipe(session, proof, evidence.grant_id, input_class)
                if not exact_evidence(evidence, recipe, generation, self.clock()):
                    _deny()
            if row is None:
                session.add(MetadataRow(key=key, value=envelope))
            else:
                row.value = envelope
            self.platform.db.audit(session, payload["issuer_id"], "route.evidence.published", scope,
                                   {"revision": payload["revision"], "candidates": len(candidates)})
        return payload["revision"]

    def _resolve(self, *, grant_id, generation, input_class, proof):
        try:
            scope = route_evidence_scope(proof, input_class)
            if proof.generation != generation:
                return None
            self._current_proof(proof)
            key = "route_evidence_" + scope.removeprefix("sha256:")
            with self.platform.db.sessions() as session:
                row = session.get(MetadataRow, key)
                if row is None:
                    return None
                _, candidates = self._validated(row.value, proof, input_class, self.clock())
                evidence = candidates.get(grant_id)
                if evidence is None:
                    return None
                recipe = self._recipe(session, proof, grant_id, input_class)
                if exact_evidence(evidence, recipe, generation, self.clock()):
                    return evidence
        except Exception:
            return None
        return None

    def grants(self, *, generation, route):
        bundle, active = self.platform.active()
        if generation != active:
            return []
        return sorted(g["id"] for g in bundle["grants"] if g["id"] in route.get("grant_ids", [g["id"]]))

    def resolve_occurrence(self, *, grant_id, generation, input_class, recipe, proof):
        return self._resolve(grant_id=grant_id, generation=generation, input_class=input_class, proof=proof)

    def resolve(self, *, grant_id, generation, input_class, job, proof):
        if job.id != proof.job_id:
            return None
        return self._resolve(grant_id=grant_id, generation=generation, input_class=input_class, proof=proof)

    def recheck(self, evidence, *, job, proof):
        current = self.resolve(grant_id=evidence.grant_id, generation=evidence.generation,
                               input_class=job.resolved.get("input_class"), job=job, proof=proof)
        return current is not None and evidence_identity(current) == evidence_identity(evidence)
