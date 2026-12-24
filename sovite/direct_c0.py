"""Private synthetic C0 occurrence admission and exact local lease owner."""
from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass
import hashlib
import logging
import re
import threading
import time

from sqlalchemy import literal, select

from .db import Job, MetadataRow, WorkerExecutionLease, digest
from .hosting import bounded_json
from .provider_effects import route_for
from .service import PlatformError, TERMINAL

SCHEMA = "sovite-direct-c0/v1"
TASK = "Fixed synthetic Keep Castle C0 owner session. No source, prompt or model input."
JOB_PREFIX = "direct_c0_job:"
RETIRED_PREFIX = "direct_c0_retired:"
CLOSE_PREFIX = "direct_c0_close:"
TTL = 180
RESULT = {"fixture": "keep-c0-direct-session", "state": "closed"}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}")
CHECKSUM = re.compile(r"sha256:[a-f0-9]{64}")


def deny(code="direct_c0_unavailable", status=403):
    raise PlatformError(code, "Private synthetic C0 session owner is unavailable.", status)


def job_index(job_id):
    return JOB_PREFIX + job_id


def enrollment_key(grant_id):
    return "direct_c0_enr:" + digest(grant_id)


def enrollment(profile):
    return {"schema": SCHEMA, **asdict(profile), "profile_revision": profile.revision}


def require_enrollment(session, profile):
    row = session.get(MetadataRow, enrollment_key(profile.grant_id))
    if row is None or row.value != enrollment(profile):
        deny("direct_c0_binding_denied")


def indexed():
    return select(MetadataRow.key).where(MetadataRow.key == literal(JOB_PREFIX) + Job.id).exists()


def unretired():
    retirement = select(MetadataRow.key).where(MetadataRow.key == literal(RETIRED_PREFIX) + Job.id).exists()
    return indexed() & (~retirement | Job.status.notin_(TERMINAL))


def is_direct(session, job):
    return "direct_c0" in job.resolved or session.get(MetadataRow, job_index(job.id)) is not None


@dataclass(frozen=True)
class DirectC0Profile:
    installation_id: str
    owner_id: str
    target_id: str
    grant_id: str
    generation: str
    material_store_revision: str | None

    def __post_init__(self):
        if (not all(type(v) is str and IDENTIFIER.fullmatch(v) for v in (self.installation_id, self.owner_id, self.target_id, self.grant_id))
                or type(self.generation) is not str or not CHECKSUM.fullmatch(self.generation)
                or (self.material_store_revision is not None and (type(self.material_store_revision) is not str
                    or not CHECKSUM.fullmatch(self.material_store_revision)))):
            raise ValueError("Invalid direct C0 enrollment")

    @classmethod
    def from_file(cls, path):
        with open(path, "rb") as stream:
            value = bounded_json(stream.read(4097), 4096)
        if type(value) is not dict or set(value) != {"schema", "installation_id", "owner_id", "target_id", "grant_id", "generation", "material_store_revision"} or value.pop("schema") != SCHEMA:
            raise ValueError("Invalid direct C0 enrollment")
        return cls(**value)

    @property
    def revision(self):
        return "sha256:" + digest({"schema": SCHEMA, **asdict(self), "ttl_seconds": TTL})

    def marker(self, key):
        return self.marker_for_digest(digest({"profile": self.revision, "key": key}))

    def marker_for_digest(self, key):
        return {"schema": SCHEMA, "profile_revision": self.revision, **asdict(self), "key": key, "principal_id": "operator"}

    def check_installation(self, platform):
        settings = platform.settings
        if (settings.hosting_envelope_path or not settings.operator_token or settings.installation_id != self.installation_id
                or settings.embedded_worker or settings.operator_recipes_scheduler_enabled or settings.repository_worker_only
                or settings.execution_tokens or settings.caller_tokens or not 1 <= settings.lease_seconds <= TTL
                or not 1 <= settings.job_timeout_seconds <= TTL):
            deny()


def profile_for(platform):
    profile = getattr(platform, "direct_c0_profile", None)
    if not isinstance(profile, DirectC0Profile):
        deny()
    profile.check_installation(platform)
    return profile


def check_recipe(profile, recipe):
    grant = recipe["grant"]
    if (recipe["generation"] != profile.generation or grant["id"] != profile.grant_id
            or recipe["input_class"] != "C0" or grant["input_class"] != "C0" or grant["output_class"] != "C0"
            or grant.get("callers") != [] or grant.get("max_attempts") != 1
            or any(grant.get(name) != "C0" for name in ("caller_clearance", "receipt_class", "telemetry_class"))
            or route_for(recipe) != "synthetic" or recipe.get("tools") != []
            or recipe["model"].get("connection") or type(grant.get("timeout_seconds")) is not int or not 1 <= grant["timeout_seconds"] <= TTL
            or any(recipe.get(name) is not None for name in ("repository_run", "workflow_binding", "dispatch_occurrence", "operator_occurrence"))):
        deny("direct_c0_binding_denied")


def check_submission(platform, marker, *, task, caller, key, grant_id, input_class, generation, is_operator):
    profile = profile_for(platform)
    if (marker != profile.marker(key) or not is_operator or caller != "operator" or task != TASK
            or grant_id != profile.grant_id or input_class != "C0" or generation != profile.generation):
        deny("direct_c0_binding_denied")
    return profile


def check_job(platform, session, job):
    profile = profile_for(platform)
    require_enrollment(session, profile)
    marker = job.resolved.get("direct_c0")
    if (type(marker) is not dict or type(marker.get("key")) is not str or not re.fullmatch(r"[a-f0-9]{64}", marker["key"])
            or marker != profile.marker_for_digest(marker["key"]) or job.caller != "operator" or job.task != TASK
            or job.grant_id != profile.grant_id or job.generation != profile.generation or job.resolved.get("submission_role") != "operator"):
        deny("direct_c0_binding_denied")
    index = session.get(MetadataRow, job_index(job.id))
    if index is None or index.value != marker:
        deny("direct_c0_binding_denied")
    check_recipe(profile, job.resolved)
    return marker


def owner_id(job_id):
    return "direct-c0:" + job_id


def scoped_lease(platform, job_id):
    from .lease_service import ExecutionPrincipal, LeaseService
    profile_for(platform)
    worker = owner_id(job_id)
    principal = ExecutionPrincipal(platform.settings.execution_workload_identity, platform.settings.compute_id)
    instance = hashlib.sha256(worker.encode()).hexdigest()
    leases = LeaseService(platform, worker, {}, direct_job_id=job_id)
    leases.bind_trusted_worker(principal=principal, instance_id=instance)
    return leases, principal, instance


def operation_id(job_id, purpose):
    return digest({"schema": SCHEMA, "job_id": job_id, "purpose": purpose})[:32]


def direct_session_id(job_id):
    return "is_" + digest({"principal_id": "operator", "key": "direct-" + job_id})[:40]


def close_evidence(job, lease, record):
    return {"schema": SCHEMA, "job_id": job.id, "generation": job.generation, "fence_digest": "sha256:" + digest(lease.fence),
            "session_id": record["id"], "binding_digest": record["binding_digest"], "session_revision": record["revision"], "result_sha256": digest(RESULT)}


def check_close(platform, session, job, lease, artifact):
    owner = getattr(platform, "direct_c0_owner", None)
    if not isinstance(owner, DirectC0Owner):
        deny()
    _, record = owner.sessions._load(session, "operator", direct_session_id(job.id))
    row = session.get(MetadataRow, CLOSE_PREFIX + job.id)
    evidence = close_evidence(job, lease, record)
    sha = evidence["result_sha256"]
    if (row is None or row.value != evidence or record["state"] != "closed"
            or artifact != (f"results/{job.id}/{sha}.json", sha)
            or not owner.sessions._current(platform, session, record, effect=False)):
        deny("direct_c0_binding_denied")


class DirectC0Owner:
    """One fixed enrolled synthetic session, including restart-safe exact lease handling."""

    def __init__(self, platform, sessions, keep, profile):
        from .keep_owner import KeepScopeOwner
        if (not isinstance(profile, DirectC0Profile) or not isinstance(keep, KeepScopeOwner)
                or keep.platform is not platform or sessions.scope_resolver is not keep or not sessions._synthetic_recipient()
                or (profile.owner_id, profile.target_id, profile.material_store_revision) != (keep.owner_id, keep.target_id, keep.store_revision)
                or getattr(platform, "direct_c0_profile", None) is not None):
            raise ValueError("Direct C0 requires its actual private Keep and Castle owner")
        profile.check_installation(platform)
        self.platform, self.sessions, self.keep, self.profile = platform, sessions, keep, profile
        self.lock = threading.RLock()
        platform.direct_c0_profile = profile
        platform.direct_c0_owner = self

    def install(self):
        """Enroll only the exact empty dedicated grant under owner authority."""
        profile = self.profile
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            row = session.get(MetadataRow, enrollment_key(profile.grant_id))
            if row is not None:
                require_enrollment(session, profile)
                return
            if session.scalar(select(Job.id).where(Job.grant_id == profile.grant_id).limit(1)) is not None:
                deny("direct_c0_grant_already_used", 409)
            bundle, _ = self.platform.active(session)
            recipe = self.platform.authorize(session, profile.grant_id, "operator", "C0", generation=profile.generation, is_operator=True)
            check_recipe(profile, recipe)
            if recipe["compute"]["id"] != self.platform.settings.compute_id or not any(c["id"] == "C0" and c["rank"] == 0 for c in bundle["data_classes"]):
                deny("direct_c0_binding_denied")
            session.add(MetadataRow(key=enrollment_key(profile.grant_id), value=enrollment(profile)))
            self.platform.db.audit(session, "operator", "direct_c0.enrolled", profile.grant_id, {"profile_revision": profile.revision, "target_id": profile.target_id})

    def capability(self):
        profile = self.profile
        available = False
        occurrence = None
        try:
            with self.platform.db.sessions.begin() as session:
                self.platform.db.authority_lock(session)
                profile.check_installation(self.platform)
                require_enrollment(session, profile)
                pending = session.scalars(select(Job).where(unretired()).limit(2)).all()
                if len(pending) > 1:
                    deny("direct_c0_binding_denied")
                if pending:
                    check_job(self.platform, session, pending[0])
                    occurrence = {"job_id": pending[0].id, "status": pending[0].status}
                recipe = self.platform.authorize(session, profile.grant_id, "operator", "C0", generation=profile.generation, is_operator=True)
                check_recipe(profile, recipe)
                self.keep.material_store.check_keep_root()
            available = self.sessions.capability(self.platform)["available"] is True
        except Exception:
            pass
        return {"available": available, "generation": profile.generation, "profile_revision": profile.revision,
                "grant_id": profile.grant_id, "target_id": profile.target_id, "input_class": "C0", "occurrence": occurrence}

    def _snapshot(self, job_id):
        from .interactive_sessions import _session_key, _binding_key
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            job = session.get(Job, job_id)
            if job is None:
                deny()
            check_job(self.platform, session, job)
            lease = session.get(WorkerExecutionLease, job_id)
            if (job.attempts not in {0, 1} or (job.attempts == 1 and (lease is None or lease.phase not in {"started", "finished"}))
                    or (lease is not None and (lease.workload_id != self.platform.settings.execution_workload_identity
                        or lease.instance_id != hashlib.sha256(owner_id(job.id).encode()).hexdigest() or lease.generation != job.generation))):
                deny("direct_c0_binding_denied")
            record = None
            sid = direct_session_id(job_id)
            if session.get(MetadataRow, _session_key("operator", sid)) is not None:
                _, record = self.sessions._load(session, "operator", sid)
                if (lease is None or job.attempts != 1 or record["binding"]["job_id"] != job_id or record["binding"]["job_attempt"] != 1
                        or record["binding"]["fence_digest"] != "sha256:" + digest(lease.fence) or record["binding"]["generation"] != job.generation
                        or record["binding"]["scope"]["owner_id"] != self.profile.owner_id
                        or record["binding"]["scope"]["target_id"] != self.profile.target_id):
                    deny("direct_c0_binding_denied")
            if lease is not None and job.attempts == 1:
                binding = session.get(MetadataRow, _binding_key({"job_id": job.id, "job_attempt": 1,
                    "fence_digest": "sha256:" + digest(lease.fence)}))
                if (record is None and binding is not None) or (record is not None and (binding is None or binding.value != {
                        "session_id": record["id"], "binding_digest": record["binding_digest"]})):
                    deny("direct_c0_binding_denied")
            retired = session.get(MetadataRow, RETIRED_PREFIX + job_id)
            if retired is not None and (job.status not in TERMINAL or retired.value != {"schema": SCHEMA, "job_id": job.id, "status": job.status}):
                deny("direct_c0_binding_denied")
            return job, lease, record, retired is not None

    def _lease(self, job, lease):
        if (lease is None or job.lease_owner != owner_id(job.id) or lease.instance_id != hashlib.sha256(owner_id(job.id).encode()).hexdigest()
                or lease.workload_id != self.platform.settings.execution_workload_identity or lease.generation != job.generation):
            deny("direct_c0_binding_denied")
        return scoped_lease(self.platform, job.id)

    def start(self, *, principal_id, expected_generation, profile_revision, idempotency_key):
        if principal_id != "operator" or (expected_generation, profile_revision) != (self.profile.generation, self.profile.revision):
            deny("direct_c0_binding_denied")
        with self.lock:
            # A replay goes through normal immutable Job idempotency even if a
            # prior closed scope is unavailable. New starts recheck capability.
            key = digest({"caller": "operator", "key": idempotency_key, "domain": "direct-c0/v1"})
            with self.platform.db.sessions() as session:
                prior = session.scalar(select(Job.id).where(Job.idempotency_key == key))
            if prior is None and not self.capability()["available"]:
                deny(status=503)
            profile = self.profile
            job = self.platform.submit(profile.grant_id, TASK, principal_id, idempotency_key, "C0", is_operator=True,
                expected_generation=profile.generation, direct_c0=profile.marker(idempotency_key))
            return self._start_existing(job.id)

    def resume(self, *, principal_id, expected_generation, profile_revision, job_id):
        if principal_id != "operator" or (expected_generation, profile_revision) != (self.profile.generation, self.profile.revision):
            deny("direct_c0_binding_denied")
        with self.lock:
            return self._start_existing(job_id)

    def _start_existing(self, job_id):
        from .lease_service import ExecutionContext
        principal_id = "operator"
        job, lease, record, retired = self._snapshot(job_id)
        if retired or job.status in TERMINAL:
            return {"state": "retired" if retired else "held", "job_id": job.id, "session_id": direct_session_id(job.id) if record else None, "session": None}
        if job.status == "queued" and lease is None:
            if not self.capability()["available"]:
                deny(status=503)
            leases, principal, instance = scoped_lease(self.platform, job.id)
            try:
                response = leases.reserve(principal=principal, instance_id=instance, operation_id=operation_id(job.id, "reserve"))
                if response.get("state") != "reserved" or response["job"]["job_id"] != job.id:
                    deny("direct_c0_reservation_unavailable", 409)
            except PlatformError as exc:
                if exc.code != "execution_fenced":
                    raise
                # Another control process may already have advanced the
                # same persisted reservation. Read its exact owner tuple.
                job, lease, record, _ = self._snapshot(job.id)
                if lease is None or lease.phase not in {"reserved", "started"}:
                    raise
            job, lease, record, _ = self._snapshot(job.id)
        leases, principal, instance = self._lease(job, lease)
        if lease.phase not in {"reserved", "started"}:
            deny("direct_c0_binding_denied")
        leases.start(principal=principal, context=ExecutionContext(instance, operation_id(job.id, "start"), job.id, job.generation, lease.fence))
        job, lease, record, _ = self._snapshot(job.id)
        if job.attempts != 1 or lease.phase != "started":
            deny("direct_c0_binding_denied")
        scope = self.keep.enroll(principal_id=principal_id, job_id=job.id, expected_generation=job.generation, expected_attempt=1, ttl_seconds=TTL)
        row = self.sessions.open(self.platform, principal_id=principal_id, job_id=job.id, target_id=scope["target_id"],
            expected_generation=job.generation, expected_attempt=1, enrollment_revision=scope["enrollment_revision"], idempotency_key="direct-" + job.id)
        return {"state": "opened", "job_id": job.id, "session_id": row["id"], "session": row}

    def input(self, *, principal_id, session_id, expected_revision, idempotency_key):
        from .interactive_sessions import SESSION_ID
        if principal_id != "operator" or not SESSION_ID.fullmatch(session_id):
            deny()
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            _, record = self.sessions._load(session, principal_id, session_id)
            job = session.get(Job, record["binding"]["job_id"])
            if job is None or session_id != direct_session_id(job.id):
                deny()
            check_job(self.platform, session, job)
        return self.keep.issue_fixture_input(session_id=session_id, expected_revision=expected_revision, idempotency_key=idempotency_key)

    def _observed_absent(self, record):
        if record is None:
            return True  # No session binding was ever accepted; no Castle intent exists.
        if record["state"] == "open" and record["operation_count"] == 0:
            return True  # Durable proof of no admitted recipient operation.
        subject = {"principal_id": "operator", "session_id": record["id"], "binding_digest": record["binding_digest"], "attempt_id": record["attempt_id"]}
        return self.sessions.supervisor.observe_runtime(subject) == "absent"

    def _prepare_close(self, job, lease, record):
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            current_job = session.get(Job, job.id)
            current_lease = session.get(WorkerExecutionLease, job.id)
            check_job(self.platform, session, current_job)
            _, current = self.sessions._load(session, "operator", record["id"])
            if (current != record or current_lease is None or current_lease.fence != lease.fence or current["state"] != "closed"
                    or not self.sessions._current(self.platform, session, current, effect=False)):
                deny("direct_c0_binding_denied")
            evidence = close_evidence(current_job, current_lease, current)
            key = CLOSE_PREFIX + job.id
            row = session.get(MetadataRow, key)
            if row is None:
                session.add(MetadataRow(key=key, value=evidence))
                self.platform.db.audit(session, "operator", "direct_c0.close_observed", job.id, {"session_id": current["id"], "result_sha256": evidence["result_sha256"]})
            elif row.value != evidence:
                deny("direct_c0_binding_denied")

    def _retire(self, job, lease, record):
        if record is not None:
            self.keep.withdraw_scope(record["binding"]["scope"]["scope_id"], revoke=True)
        elif lease is not None and job.attempts == 1:
            # Enrollment may have committed just before an initiating control
            # process died. Revoke that exact persisted scope if it exists.
            from .keep_owner import _scope_identity, _scope_key
            scope_id = _scope_identity(self.profile.owner_id, self.profile.target_id, "operator", {
                "job_id": job.id, "job_attempt": 1, "fence_digest": "sha256:" + digest(lease.fence)})
            with self.platform.db.sessions() as session:
                scope_exists = session.get(MetadataRow, _scope_key(scope_id)) is not None
            if scope_exists:
                self.keep.withdraw_scope(scope_id, revoke=True)
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            current = session.get(Job, job.id)
            check_job(self.platform, session, current)
            if current.status not in TERMINAL:
                deny("direct_c0_binding_denied")
            if session.get(MetadataRow, RETIRED_PREFIX + job.id) is None:
                session.add(MetadataRow(key=RETIRED_PREFIX + job.id, value={"schema": SCHEMA, "job_id": job.id, "status": current.status}))
                self.platform.db.audit(session, "operator", "direct_c0.retired", job.id, {"status": current.status})

    def tick(self):
        # Bounded by the admission lock: at most one unresolved occurrence per
        # installation. Multiple candidates indicate owner corruption, hold.
        with self.lock:
            with self.platform.db.sessions() as session:
                ids = session.scalars(select(Job.id).where(unretired()).limit(2)).all()
            if len(ids) != 1:
                return
            job, lease, record, retired = self._snapshot(ids[0])
            if retired:
                return
            if job.status in TERMINAL:
                if self._observed_absent(record):
                    self._retire(job, lease, record)
                return
            if job.status == "queued" or lease is None:
                return  # Only an exact start replay may advance admission.
            leases, _, _ = self._lease(job, lease)
            if lease.lease_until <= time.time():
                leases.recover_direct_expired()
                return
            if lease.phase != "started" or record is None:
                return  # Incomplete start expires, never borrow a fresh fence.
            if record["state"] == "active" and self._observed_absent(record):
                self.platform.cancel(job.id)
                self.keep.withdraw_scope(record["binding"]["scope"]["scope_id"], revoke=True)
                leases.finish(job.id, cancelled=True, fence=lease.fence)
                return
            if job.cancel_requested and self._observed_absent(record):
                leases.finish(job.id, cancelled=True, fence=lease.fence)
                return
            try:
                with self.platform.db.sessions.begin() as session:
                    self.platform.db.authority_lock(session)
                    _, current = self.sessions._load(session, "operator", record["id"])
                    authority = self.sessions._current(self.platform, session, current, effect=False)
            except PlatformError:
                authority = False
            if authority and record["state"] == "closed" and self._observed_absent(record):
                self._prepare_close(job, lease, record)
                artifact = self.platform.store.put(job.id, RESULT)
                leases.finish(job.id, artifact=artifact, fence=lease.fence)
            elif authority:
                leases.renew(job.id, lease.fence)

    async def run(self, stop):
        step = min(2.0, self.platform.settings.lease_seconds / 3)
        while not stop.is_set():
            try:
                await asyncio.to_thread(self.tick)
            except Exception:
                logging.getLogger(__name__).warning("Direct C0 owner could not reconcile; current lease remains bounded")
            try:
                await asyncio.wait_for(stop.wait(), timeout=step)
            except asyncio.TimeoutError:
                pass
