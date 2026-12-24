"""Read-only resolution of explicitly enrolled Work owner occurrence and run proof."""
from __future__ import annotations

import asyncio
import hashlib
import math
import secrets
from dataclasses import dataclass
from datetime import datetime
import re
import ssl
import time
from typing import Protocol
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from .db import Job, digest
from .dispatch_coordinator import OwnerOccurrenceProof, OwnerRunProof
from .dispatch_admission import check_run_binding
from .vuoro_budget_dispatch import CloudCommitmentBudgetContext, _canonical, _json

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_SHA = re.compile(r"[0-9a-f]{64}")
_MAX_DOCUMENT = 2 * 1024 * 1024
_ULID = "[0-9A-HJKMNP-TV-Z]{26}"


def require(condition):
    if not condition:
        raise ValueError("Exact Work owner proof is unavailable")


def timestamp(value):
    require(isinstance(value, str) and len(value) <= 64)
    observed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(observed.tzinfo is not None)
    return observed.timestamp()


def work_fence(*, principal_id, workspace_id, repository_id, item_id, run_id, lease_id, generation):
    return "sha256:" + digest({"schema": "sovite.work-lease-fence/v1", "principal_id": principal_id,
        "workspace_id": workspace_id, "repository_id": repository_id, "item_id": item_id,
        "run_id": run_id, "lease_id": lease_id, "generation": generation})


@dataclass(frozen=True)
class WorkProofEnrollment:
    """An independently reviewed occurrence-to-owner binding, containing no credentials."""
    recipe_id: str
    occurrence: OwnerOccurrenceProof
    remote_principal_id: str
    remote_client_id: str | None
    remote_grant_id: str | None
    principal_epoch: int
    lease_generation: int
    run_receipt_digest: str

    def __post_init__(self):
        proof = self.occurrence
        require(isinstance(proof, OwnerOccurrenceProof) and proof.valid())
        require(all(re.fullmatch(prefix + _ULID, value) for prefix, value in (("run_", proof.run_id),
            ("att_", proof.attempt_id), ("inv_", proof.invocation_id), ("lease_", proof.lease_id))))
        require(isinstance(self.recipe_id, str) and _ID.fullmatch(self.recipe_id))
        require(isinstance(self.remote_principal_id, str) and 1 <= len(self.remote_principal_id) <= 512
                and self.remote_principal_id.isprintable())
        require(all(value is None or (isinstance(value, str) and 1 <= len(value) <= 256 and value.isprintable())
                    for value in (self.remote_client_id, self.remote_grant_id)))
        require(type(self.principal_epoch) is int and 0 <= self.principal_epoch < 2**53
                and type(self.lease_generation) is int and 1 <= self.lease_generation < 2**53)
        require(isinstance(self.run_receipt_digest, str) and _SHA.fullmatch(self.run_receipt_digest))
        require(proof.fence == work_fence(principal_id=self.remote_principal_id, workspace_id=proof.workspace_id,
            repository_id=proof.repository_id, item_id=proof.work_item_id, run_id=proof.run_id,
            lease_id=proof.lease_id, generation=self.lease_generation))

    def review_identity(self):
        p = self.occurrence
        return (self.recipe_id, p.principal_id, p.workspace_id, p.repository_id, p.occurrence_id,
                p.generation, p.task_digest, p.input_class)

    def owner_binding(self):
        p = self.occurrence
        return {"repo_id": p.repository_id, "workspace_id": p.workspace_id,
                "principal_id": self.remote_principal_id, "client_id": self.remote_client_id,
                "grant_id": self.remote_grant_id, "principal_epoch": self.principal_epoch}


class WorkAuthorityReader(Protocol):
    def read(self, enrollment: WorkProofEnrollment) -> tuple[dict, dict, dict]: ...


class VuoroWorkAuthorityReader:
    """Direct read profile, requiring an owner gateway preserving correlated identity."""
    def __init__(self, *, profile, credential_resolver, tls_context, expected_environment):
        origin = urlsplit(profile.endpoint)
        require(origin.scheme == "https" and origin.hostname and origin.port != 0
                and not origin.username and not origin.password and origin.path in {"", "/"}
                and not origin.query and not origin.fragment and "?" not in profile.endpoint and "#" not in profile.endpoint)
        require(profile.expected_environment == expected_environment and isinstance(expected_environment, str)
                and bool(expected_environment) and bool(profile.credential_ref) and callable(credential_resolver))
        require(isinstance(tls_context, ssl.SSLContext) and tls_context.check_hostname
                and tls_context.verify_mode == ssl.CERT_REQUIRED)
        self.profile, self.credential_resolver, self.tls_context = profile, credential_resolver, tls_context

    async def _read(self, enrollment):
        from vuoro_client import AsyncVuoroClient
        proof = enrollment.occurrence
        token = self.credential_resolver(self.profile.credential_ref)
        require(isinstance(token, str) and token.isprintable() and bool(token))
        transport = httpx.AsyncHTTPTransport(verify=self.tls_context, proxy=None, retries=0, trust_env=False)

        async def guard(response):
            length = response.headers.get("content-length", "")
            require(not 300 <= response.status_code < 400)
            require(not length.isdigit() or int(length) <= _MAX_DOCUMENT)

        async with AsyncVuoroClient(self.profile, lambda _: token, transport=transport) as client:
            client._http.follow_redirects = False
            client._http.event_hooks["response"].append(guard)
            await client.handshake()
            receipt = await client.invoke("work.run.invocation-receipt-get-v1", {"run_id": proof.run_id,
                "invocation_id": proof.invocation_id, "attempt_id": proof.attempt_id}, repo_id=proof.repository_id)
            lease = await client.invoke("work.lease.read-v1", {"item_id": proof.work_item_id}, repo_id=proof.repository_id)
            run = await client.invoke("work.run.resolve-v2", {"run_id": proof.run_id}, repo_id=proof.repository_id)
            return run, receipt, lease

    def read(self, enrollment):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self._read(enrollment))
        raise ValueError("Work proof transport requires a synchronous owner boundary")


class ScopedWorkAuthorityReader:
    """Read exact Work proof through the independently enrolled budget proof endpoint."""
    def __init__(self, context_resolver, *, clock=time.time):
        require(callable(context_resolver))
        self.context_resolver, self.clock = context_resolver, clock

    def read(self, enrollment):
        proof = enrollment.occurrence
        context = self.context_resolver(enrollment)
        require(type(context) is CloudCommitmentBudgetContext and context.validate(proof) is context)
        require(context.scope.principal_id == enrollment.remote_principal_id
                and context.scope.client_id == enrollment.remote_client_id
                and context.scope.grant_id == enrollment.remote_grant_id
                and context.scope.lease_generation == enrollment.lease_generation
                and context.scope.principal_id.rsplit(":", 1)[-1] == str(enrollment.principal_epoch)
                and isinstance(context.catalog_revision, str) and bool(context.catalog_revision))
        request_id, nonce = str(uuid4()), secrets.token_hex(32)
        request = {"schema_version": "budget-dispatch-work-proof-request/v1", "scope": context.scope.document(),
                   "request_id": request_id, "catalog_revision": context.catalog_revision, "nonce": nonce}
        raw = _canonical(request)
        require(len(raw) <= 32768)
        headers = {"Authorization": "Bearer " + context.access_token(), "X-Request-ID": request_id,
                   "Content-Type": "application/json", "Accept": "application/json", "Accept-Encoding": "identity"}
        sent = self.clock()
        with httpx.Client(verify=context.tls_context(), trust_env=False, follow_redirects=False, timeout=8.0) as client:
            with client.stream("POST", context.endpoint() + "/work-proof", headers=headers, content=raw) as response:
                require(response.status_code == 200 and response.headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/json"
                        and response.headers.get("content-encoding", "identity").lower() == "identity")
                body = bytearray()
                for chunk in response.iter_raw(chunk_size=4096):
                    body.extend(chunk)
                    require(len(body) <= 32768)
                value = _json(bytes(body))
        now = self.clock()
        expected = {"schema_version": "budget-dispatch-work-proof/v1", "scope_digest": context.scope.digest(),
                    "request_id": request_id, "body_sha256": hashlib.sha256(raw).hexdigest(), "nonce": nonce}
        require(type(value) is dict and set(value) == set(expected) | {"checked_at", "expires_at", "run", "receipt", "lease"}
                and all(value[key] == expected[key] for key in expected))
        checked, expires = value["checked_at"], value["expires_at"]
        require(all(type(item) in (float, int) and math.isfinite(item) for item in (checked, expires))
                and sent - 5 <= checked <= now + 5 and now < expires <= checked + 5 and checked < expires)
        require(type(value["lease"]) is dict and type(value["lease"].get("current_lease")) is dict
                and expires <= timestamp(value["lease"]["current_lease"].get("expires_at")))
        return value["run"], value["receipt"], value["lease"]


def exact_owner_facts(enrollment, run, receipt, lease, now):
    proof, binding = enrollment.occurrence, enrollment.owner_binding()
    require(type(run) is dict and type(receipt) is dict and type(lease) is dict)
    require(all(run.get(key) == binding[key] for key in ("repo_id", "workspace_id", "principal_id", "client_id", "grant_id")))
    require(run.get("run_id") == proof.run_id and run.get("state") == "active"
            and "superseded_by_run_id" in run and run["superseded_by_run_id"] is None)
    require(type(receipt.get("owner_binding")) is dict and type(receipt["owner_binding"].get("principal_epoch")) is int)
    require(receipt == {"schema": "sprintctl-run-invocation-receipt/v1", "repo_id": proof.repository_id,
        "invocation_id": proof.invocation_id, "attempt_id": proof.attempt_id, "owner_record_kind": "run",
        "owner_record_id": proof.run_id, "owner_record_digest": enrollment.run_receipt_digest,
        "owner_binding": binding})
    require(lease.get("repo_id") == proof.repository_id and type(lease.get("item_id")) is int
            and lease["item_id"] == proof.work_item_id)
    current = lease.get("current_lease")
    require(type(current) is dict and current.get("lease_id") == proof.lease_id
            and type(current.get("generation")) is int and current["generation"] == enrollment.lease_generation
            and type(current.get("item_id")) is int and current["item_id"] == proof.work_item_id and current.get("run_id") == proof.run_id
            and current.get("principal_id") == enrollment.remote_principal_id
            and current.get("workspace_id") == proof.workspace_id and current.get("state") == "active"
            and current.get("stale") is False and "ended_at" in current and current["ended_at"] is None
            and "superseded_by" in current and current["superseded_by"] is None)
    evaluated, expiry = timestamp(lease.get("evaluated_at")), timestamp(current.get("expires_at"))
    require(now - 30 <= evaluated <= now + 5 and expiry > max(now, evaluated))


class VuoroWorkProofResolver:
    """Verify exact owner-enrolled proof at admission and every run boundary."""
    def __init__(self, platform, reader: WorkAuthorityReader, enrollments, *, clock=time.time):
        require(not platform.settings.hosting_envelope_path and callable(getattr(reader, "read", None)))
        require(type(enrollments) is tuple and 0 < len(enrollments) <= 256
                and all(isinstance(item, WorkProofEnrollment) for item in enrollments))
        self.platform, self.reader, self.clock = platform, reader, clock
        self.enrollments = {item.review_identity(): item for item in enrollments}
        self.by_occurrence = {(item.occurrence.principal_id, item.occurrence.workspace_id, item.occurrence.repository_id,
                              item.occurrence.occurrence_id): item for item in enrollments}
        remote_attempts = {(item.remote_principal_id, item.occurrence.workspace_id, item.occurrence.repository_id,
                            item.occurrence.run_id, item.occurrence.attempt_id, item.occurrence.invocation_id,
                            item.occurrence.lease_id, item.lease_generation) for item in enrollments}
        require(len(self.enrollments) == len(self.by_occurrence) == len(remote_attempts) == len(enrollments))

    def _find(self, proof):
        return self.by_occurrence.get((proof.principal_id, proof.workspace_id, proof.repository_id, proof.occurrence_id))

    def _verify(self, enrollment):
        run, receipt, lease = self.reader.read(enrollment)
        exact_owner_facts(enrollment, run, receipt, lease, self.clock())

    def resolve_review_occurrence(self, request):
        """Only called by the authenticated, typed review owner composition."""
        try:
            enrollment = self.enrollments.get((request.recipe_id, request.caller, request.workspace_id,
                request.repository_id, request.occurrence_id, request.generation, request.task_digest, request.input_class))
            return self.resolve_occurrence(enrollment.occurrence) if enrollment else None
        except (AttributeError, TypeError):
            return None

    def resolve_occurrence(self, proof):
        try:
            require(isinstance(proof, OwnerOccurrenceProof) and proof.valid())
            enrollment = self._find(proof)
            require(enrollment is not None and enrollment.occurrence == proof)
            require(self.platform.active()[1] == proof.generation)
            self._verify(enrollment)
            require(self.platform.active()[1] == proof.generation)
            return proof
        except Exception:
            return None

    def _local_job(self, proof):
        with self.platform.db.sessions() as session:
            job = session.get(Job, proof.job_id)
            require(job is not None and job.generation == proof.generation and job.caller == proof.principal_id)
            check_run_binding(session, job, proof)
            self.platform.authorize_existing_job(session, job)

    def resolve(self, proof):
        try:
            require(isinstance(proof, OwnerRunProof) and proof.valid())
            enrollment = self._find(proof)
            require(enrollment is not None)
            occurrence = enrollment.occurrence
            require(all(getattr(proof, field) == getattr(occurrence, field) for field in (
                "run_id", "attempt_id", "invocation_id", "work_item_id", "lease_id", "fence", "generation",
                "principal_id", "workspace_id", "repository_id", "task_digest", "budget_dispatch_scope_digest")))
            self._local_job(proof)
            self._verify(enrollment)
            self._local_job(proof)
            return proof
        except Exception:
            return None
