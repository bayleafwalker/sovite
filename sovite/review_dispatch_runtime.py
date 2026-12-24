"""Explicit private owner composition for typed review admission and execution."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import logging
import os
from pathlib import Path
import re
import stat
from threading import Lock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .db import MetadataRow, digest
from .dispatch_admission import _candidate, _effect_keys
from .dispatch_coordinator import (DispatchCoordinator, DispatchUncertain, OwnerOccurrenceProof,
                                   OwnerRunProof, evidence_identity, proof_digest)
from .lease_service import LeaseService
from .worker import worker_scope
from .owner_route_evidence import OwnerRouteEvidence, RouteEvidenceEnrollment
from .review_dispatch import ReviewDispatchEnrollment, ReviewDispatchOwner
from .scoped_review_worker import ScopedReviewWorker
from .vuoro_budget_dispatch import BudgetDispatchScope, CloudCommitmentBudgetContext, _json
from .vuoro_commitment_budget import VuoroCommitmentBudget
from .vuoro_work_proof import ScopedWorkAuthorityReader, VuoroWorkProofResolver, WorkProofEnrollment

log = logging.getLogger(__name__)


def require(condition):
    if not condition:
        raise ValueError("Invalid private review owner configuration")


def closed(value, keys):
    require(type(value) is dict and set(value) == set(keys.split()))
    return value


def private_file(path, limit):
    require(type(path) is str and Path(path).is_absolute())
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(fd)
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid()
                and metadata.st_mode & 0o077 == 0 and 0 < metadata.st_size <= limit)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        require(0 < len(raw) <= limit)
        return raw
    finally:
        os.close(fd)


def public_key(pem):
    require(type(pem) is str and 0 < len(pem) <= 4096)
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    require(isinstance(key, Ed25519PublicKey))
    return key


@dataclass(frozen=True)
class ReviewOccurrenceContext:
    work: WorkProofEnrollment
    budget: CloudCommitmentBudgetContext
    record_key: str
    policy_route_id: str
    evidence_path: str
    source_identity: str


class EnrolledReviewContexts:
    def __init__(self, platform, entries, config_path, policy_id):
        self.platform = platform
        self.config_path, self.policy_id = config_path, policy_id
        self.entries = {entry.work.occurrence.occurrence_id: entry for entry in entries}
        require(len(self.entries) == len(entries)
                and len({entry.record_key for entry in entries}) == len(entries))
        self.owner_proof = None

    def work_context(self, enrollment):
        entry = self.entries.get(enrollment.occurrence.occurrence_id)
        require(entry is not None and entry.work == enrollment)
        # An owner may atomically replace the file to add other occurrences.
        # A withdrawn or changed enrollment loses local authority immediately.
        check_current_source(self.config_path, enrollment.occurrence.occurrence_id, entry.source_identity)
        return entry.budget

    def resolve(self, proof, *, operation_key, evidence=None, reservation_id=None):
        """Use only the exact persisted selected candidate and its operation key."""
        try:
            entry = self.entries[proof.occurrence_id]
            current = (self.owner_proof.resolve_occurrence(proof) if isinstance(proof, OwnerOccurrenceProof)
                       else self.owner_proof.resolve(proof))
            require(current == proof)
            with self.platform.db.sessions() as session:
                row = session.get(MetadataRow, entry.record_key)
                require(row is not None)
                record = row.value
                require(record["schema"] == "sovite.dispatch-occurrence/v1" and record["key"] == entry.record_key
                        and record["policy_id"] == self.policy_id
                        and record["lineage"]["proof_digest"] == proof_digest(entry.work.occurrence)
                        and record.get("review_occurrence_digest") and record["state"] in {
                            "reserve_pending", "reserve_uncertain", "held", "admitted"})
                candidate = _candidate(record)
                reserve_key, dispatch_key = _effect_keys(record)
                require(candidate["grant_id"] == entry.budget.grant_id
                        and candidate["route"]["id"] == entry.policy_route_id)
                if evidence is not None:
                    require(operation_key == reserve_key and evidence_identity(evidence) == candidate["evidence_digest"]
                            and evidence.provider == entry.budget.provider)
                if operation_key == dispatch_key:
                    require(isinstance(proof, OwnerRunProof) and record["state"] == "admitted"
                            and record["job_id"] == proof.job_id and reservation_id == record["reservation_id"])
                else:
                    require(operation_key == reserve_key and (record["reservation_id"] is None
                            or reservation_id in (None, record["reservation_id"])))
            return entry.budget.validate(proof)
        except Exception:
            raise DispatchUncertain("Exact review commitment budget enrollment is unavailable") from None


class FileRouteEvidence(OwnerRouteEvidence):
    """Refresh independently signed evidence before each live provider boundary."""

    def __init__(self, platform, *, contexts, **kwargs):
        super().__init__(platform, **kwargs)
        self.contexts = contexts
        self._files = {}

    def refresh(self, proof, input_class):
        entry = self.contexts.entries.get(proof.occurrence_id)
        require(entry is not None and input_class == entry.work.occurrence.input_class)
        if isinstance(proof, OwnerOccurrenceProof):
            require(entry.work.occurrence == proof)
        check_current_source(self.contexts.config_path, proof.occurrence_id, entry.source_identity)
        raw = private_file(entry.evidence_path, 512 * 1024)
        fingerprint = hashlib.sha256(raw).digest()
        if self._files.get(proof.occurrence_id) != fingerprint:
            revision = self.publish(proof=proof, input_class=input_class, envelope=_json(raw))
            self._files[proof.occurrence_id] = fingerprint
            return revision
        return None

    def recheck(self, evidence, *, job, proof):
        try:
            self.refresh(proof, job.resolved.get("input_class"))
            return super().recheck(evidence, job=job, proof=proof)
        except Exception:
            return False


class PrivateReviewRuntime:
    def __init__(self, owner, worker, contexts, evidence):
        self.owner, self.worker, self.contexts, self.evidence = owner, worker, contexts, evidence

    def publish(self, proof):
        return self.evidence.refresh(proof, proof.input_class)

def source_identity(document, item):
    return digest({"schema":document["schema"], "policy_id":document["policy_id"],
                   "enrollment":document["enrollment"], "route_evidence":document["route_evidence"], "item":item})


def check_current_source(path, occurrence_id, identity):
    current = closed(_json(private_file(path, 512 * 1024)),
                     "schema policy_id enrollment route_evidence occurrences")
    require(type(current["occurrences"]) is list and len(current["occurrences"]) <= 256)
    matches = [item for item in current["occurrences"] if item["occurrence"]["occurrence_id"] == occurrence_id]
    require(len(matches) == 1 and source_identity(current, matches[0]) == identity)


def access_credential(config_path, occurrence_id, identity, token_path):
    check_current_source(config_path, occurrence_id, identity)
    return private_file(token_path, 16384).decode("ascii").strip()


class ReviewRuntimeFile:
    """Reload owner-introduced occurrences without changing existing attempt authority."""

    def __init__(self, settings, platform):
        self.settings, self.platform = settings, platform
        self._lock = Lock()
        self._digest = None
        self._runtime = None
        self.current()  # Fail startup on an invalid installed owner configuration.

    def current(self):
        with self._lock:
            raw = private_file(self.settings.review_dispatch_runtime_config, 512 * 1024)
            fingerprint = hashlib.sha256(raw).digest()
            if fingerprint != self._digest:
                self._runtime = compose_review_runtime(self.settings, self.platform, raw=raw)
                self._digest = fingerprint
            return self._runtime

    def request_stop(self):
        runtime = self._runtime
        if runtime is not None:
            runtime.worker.request_stop()

    async def run(self, stop):
        failures = set()
        heartbeat = LeaseService(self.platform, f"{worker_scope(self.platform)}{os.getpid()}:review-owner", {})
        config_failed = False
        while not stop.is_set():
            try:
                runtime = self.current()
                await asyncio.to_thread(runtime.worker.recover_expired, runtime.owner)
                heartbeat.heartbeat()
                config_failed = False
            except Exception:
                runtime = None
                if not config_failed:
                    log.warning("Private review configuration requires owner reconciliation")
                config_failed = True
            if runtime is not None:
                failures.intersection_update(runtime.contexts.entries)
                for entry in runtime.contexts.entries.values():
                    if stop.is_set():
                        break
                    occurrence = entry.work.occurrence
                    try:
                        await asyncio.to_thread(runtime.worker.run_occurrence, runtime.owner, occurrence)
                        failures.discard(occurrence.occurrence_id)
                    except Exception:
                        if occurrence.occurrence_id not in failures:
                            log.warning("Enrolled review occurrence is held for owner reconciliation")
                            failures.add(occurrence.occurrence_id)
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.settings.poll_seconds)
            except TimeoutError:
                pass


def compose_review_runtime(settings, platform, *, raw=None):
    """Load only an explicit owner-held configuration; default installations are inert."""
    path = settings.review_dispatch_runtime_config
    if path is None:
        return None
    try:
        require(not settings.hosting_envelope_path and not settings.embedded_worker
                and not settings.repository_worker_only and platform.settings is settings)
        document = closed(_json(private_file(path, 512 * 1024) if raw is None else raw),
                          "schema policy_id enrollment route_evidence occurrences")
        require(document["schema"] == "sovite.private-review-runtime/v1"
                and type(document["policy_id"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", document["policy_id"]))
        enrollment = ReviewDispatchEnrollment(**closed(document["enrollment"], "recipe_id caller workspace_id repository_id"))
        route = closed(document["route_evidence"], "issuer_id public_key_pem grant_ids max_ttl_seconds")
        require(type(route["grant_ids"]) is list)
        route_enrollment = RouteEvidenceEnrollment(route["issuer_id"], public_key(route["public_key_pem"]),
            enrollment.caller, enrollment.workspace_id, enrollment.repository_id, tuple(route["grant_ids"]),
            route["max_ttl_seconds"])
        items = document["occurrences"]
        require(type(items) is list and 0 < len(items) <= 256)
        entries = []
        for item in items:
            closed(item, "occurrence work budget_scope budget record_key policy_route_id evidence_path")
            occurrence = OwnerOccurrenceProof(**item["occurrence"])
            work = WorkProofEnrollment(enrollment.recipe_id, occurrence, **closed(item["work"],
                "remote_principal_id remote_client_id remote_grant_id principal_epoch lease_generation run_receipt_digest"))
            require((occurrence.principal_id, occurrence.workspace_id, occurrence.repository_id) ==
                    (enrollment.caller, enrollment.workspace_id, enrollment.repository_id) and not occurrence.is_operator)
            scope = BudgetDispatchScope(**item["budget_scope"])
            value = closed(item["budget"], "grant_id provider route resource environment oauth_issuer access_token_key_pem access_token_key_id access_token_path ca_pem catalog_revision")
            token_path = value["access_token_path"]
            require(type(token_path) is str and Path(token_path).is_absolute()
                    and type(item["evidence_path"]) is str and Path(item["evidence_path"]).is_absolute()
                    and type(item["record_key"]) is str and re.fullmatch(r"dispatch_occ_[a-f0-9]{64}", item["record_key"])
                    and type(item["policy_route_id"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", item["policy_route_id"])
                    and value["grant_id"] in route_enrollment.grant_ids
                    and type(value["catalog_revision"]) is str and bool(value["catalog_revision"]))
            identity = source_identity(document, item)
            context = CloudCommitmentBudgetContext(scope, occurrence.principal_id, value["grant_id"], occurrence.fence,
                value["provider"], value["route"], value["resource"], value["environment"], value["oauth_issuer"],
                public_key(value["access_token_key_pem"]), value["access_token_key_id"], "review:" + occurrence.occurrence_id,
                lambda _, token_path=token_path, occurrence_id=occurrence.occurrence_id, identity=identity:
                    access_credential(path, occurrence_id, identity, token_path),
                value["ca_pem"], value["catalog_revision"])
            context.validate(occurrence)
            require((scope.principal_id, scope.client_id, scope.grant_id, scope.lease_generation) ==
                    (work.remote_principal_id, work.remote_client_id, work.remote_grant_id, work.lease_generation))
            entries.append(ReviewOccurrenceContext(work, context, item["record_key"], item["policy_route_id"],
                                                   item["evidence_path"], identity))
        contexts = EnrolledReviewContexts(platform, entries, path, document["policy_id"])
        resolver = VuoroWorkProofResolver(platform, ScopedWorkAuthorityReader(contexts.work_context),
                                         tuple(entry.work for entry in entries))
        contexts.owner_proof = resolver
        evidence = FileRouteEvidence(platform, contexts=contexts, installation_id=settings.installation_id,
                                     enrollments=(route_enrollment,), owner_proof=resolver)
        worker = ScopedReviewWorker()
        coordinator = DispatchCoordinator(platform, policy_id=document["policy_id"], evidence=evidence,
            budget=VuoroCommitmentBudget(contexts), worker=worker, owner_proof=resolver, review_only=True)
        owner = ReviewDispatchOwner(coordinator, enrollment)
        runtime = PrivateReviewRuntime(owner, worker, contexts, evidence)
        owner.route_evidence_publisher = runtime.publish
        return runtime
    except Exception:
        raise ValueError("Invalid private review owner configuration") from None
