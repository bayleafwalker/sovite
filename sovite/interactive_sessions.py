"""Private interactive session authority over the existing Job and lease owner.

The owner commits intent before calling an explicitly installed supervisor. An
unresolved operation may only be observed using its durable operation identity.
"""
from __future__ import annotations

import copy
import hashlib
import re
import secrets
import time
from typing import Protocol

from sqlalchemy import select

from .db import Job, MetadataRow, WorkerExecutionLease, digest
from .lease_service import execution_owner_key
from .provider_effects import request_allowed
from .remote_execution import RemoteExecution
from .service import PlatformError

SCHEMA = "sovite.interactive-session/v1"
OP_SCHEMA = "sovite.interactive-operation/v1"
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
SESSION_ID = re.compile(r"is_[a-f0-9]{40}")
MAX_OPERATIONS = 256
MAX_CHECKPOINTS = 64
STATES = {"open", "active", "suspended", "closed", "pending", "unknown"}
TRANSITIONS = {
    "attach": ({"open", "active"}, "active"),
    "turn": ({"active"}, "active"),
    "suspend": ({"active"}, "suspended"),
    "resume": ({"suspended"}, "active"),
    "close": ({"open", "active", "suspended"}, "closed"),
}
SCOPE_FIELDS = {"principal_id", "job_id", "target_id", "enrollment_revision", "scope_id", "owner_id"}
RECEIPT_FIELDS = {"id", "sha256", "data_class", "owner_id", "scope_id", "session_id", "job_id",
                  "job_attempt", "kind", "runtime_attempt_id", "operation_id", "binding_digest"}


class SessionOwnerError(PlatformError):
    def __init__(self, code: str, status: int = 409):
        messages = {
            "session_unavailable_hosted": "Interactive sessions require a private installation.",
            "supervisor_unavailable": "The private supervisor or scope owner is unavailable.",
            "session_capability_blocked": "This recipient profile cannot establish the requested session operation.",
            "session_authority_stale": "The bound Job attempt is no longer authorized.",
            "session_binding_changed": "The task attempt or enrollment changed. Refresh and check its current binding.",
            "session_attempt_already_bound": "The worker attempt already has a session. Inspect its current status.",
            "session_revision_conflict": "The session revision changed. Refresh its status.",
            "session_transition_conflict": "The session state does not permit this operation.",
            "session_operation_changed": "The pending operation changed. Refresh its status.",
            "session_receipt_unavailable": "The protected owner receipt could not be verified.",
            "session_input_already_used": "This protected input receipt is already bound to a turn.",
            "session_operation_limit": "The session reached its operation limit. Close the session when authorized.",
        }
        super().__init__(code, messages.get(code, "Interactive session request refused"), status)


class ScopeResolver(Protocol):
    """Current protected owner scope and receipt reads in the owner transaction.

    Resolve the authorized operator, enrolled target and exact Job/lease; never
    infer scope from a browser claim. Receipt reads return current owner metadata.
    This interface may not perform external effects.
    """
    def resolve(self, *, session, principal_id: str, job: Job,
                lease: WorkerExecutionLease | None, target_id: str) -> dict | None: ...

    def receipt(self, *, session, scope: dict, receipt_id: str) -> dict | None: ...


class CastleSupervisor(Protocol):
    """Qualified private adapter for the exact operation and Job attempt.

    Before any operation effect enforce authorization_check. While a runtime
    remains resident, continuously enforce runtime_authorization_check for its
    exact attempt. Persist operation_id idempotently at the recipient before an effect. Return
    the exact completed acknowledgement or leave its outcome uncertain. The
    reconciliation call is observation only and must never start/retry an effect.
    """
    def available(self) -> bool: ...

    def transition(self, *, operation: dict, authorization_check, runtime_authorization_check) -> dict: ...

    def reconcile(self, *, operation: dict) -> dict | None: ...


def _deny(code="session_conflict", status=409):
    raise SessionOwnerError(code, status)


def _hash(value):
    return "sha256:" + digest(value)


def _id(value):
    return type(value) is str and IDENTIFIER.fullmatch(value) is not None


def _checksum(value):
    return type(value) is str and DIGEST.fullmatch(value) is not None


def _now():
    return time.time_ns() // 1_000_000


def _prefix(principal_id):
    return "is_s_" + digest(principal_id)[:24] + "_"


def _session_key(principal_id, session_id):
    return _prefix(principal_id) + session_id


def _operation_key(operation_id):
    return "is_o_" + operation_id.removeprefix("sha256:")


def _binding_key(binding):
    # One session per exact Job worker attempt, even under a different open key
    # or target. An uncertain session cannot be bypassed by opening another.
    return "is_b_" + digest({key: binding[key] for key in ("job_id", "job_attempt", "fence_digest")})


def _audit(platform, session, record, action, **detail):
    platform.db.audit(session, record["principal_id"], "interactive_session." + action,
                      record["id"], {"revision": record["revision"], "binding_digest": record["binding_digest"], **detail})


class InteractiveSessionOwner:
    def __init__(self, supervisor: CastleSupervisor | None = None, scope_resolver: ScopeResolver | None = None):
        self.supervisor = supervisor
        self.scope_resolver = scope_resolver

    @staticmethod
    def _private(platform):
        if platform.settings.hosting_envelope_path:
            _deny("session_unavailable_hosted", 403)

    def capability(self, platform):
        self._private(platform)
        configured = self.supervisor is not None and self.scope_resolver is not None
        try:
            available = configured and self.supervisor.available() is True
        except Exception:
            available = False
        result = {"available": available, "configured": configured,
                  "reason": None if available else "Qualified private supervisor and owner scope are unavailable."}
        if self._synthetic_recipient():
            from .castle_protocol import CAPABILITY
            result["recipient"] = copy.deepcopy(CAPABILITY)
        return result

    def _synthetic_recipient(self):
        from .castle_protocol import PROFILE
        return getattr(self.supervisor, "profile", None) == PROFILE

    def _recipient_binding(self, job, binding):
        if self._synthetic_recipient():
            from .provider_effects import route_for
            if (binding["input_class"] != "C0" or binding["checkpoint_class"] != "C0"
                    or route_for(job.resolved) != "synthetic" or job.resolved.get("tools") != []):
                _deny("session_capability_blocked", 403)

    def _require(self, platform, *, effect=False):
        capability = self.capability(platform)
        if not capability["configured"] or (effect and not capability["available"]):
            _deny("supervisor_unavailable", 503)

    def _scope(self, session, *, job, lease, principal_id, target_id):
        try:
            scope = self.scope_resolver.resolve(session=session, principal_id=principal_id,
                                                job=job, lease=lease, target_id=target_id)
        except Exception:
            _deny("session_scope_unavailable", 503)
        if (type(scope) is not dict or set(scope) != SCOPE_FIELDS
                or scope["principal_id"] != principal_id or scope["job_id"] != job.id
                or scope["target_id"] != target_id or not _checksum(scope["enrollment_revision"])
                or not all(_id(scope[key]) for key in SCOPE_FIELDS - {"enrollment_revision"})):
            _deny("session_forbidden", 403)
        return copy.deepcopy(scope)

    def _job(self, session, job_id):
        job = session.get(Job, job_id, with_for_update=True)
        if job is None:
            _deny("session_forbidden", 403)
        return job, session.get(WorkerExecutionLease, job_id, with_for_update=True)

    @staticmethod
    def _binding(platform, session, job, lease, scope):
        service = RemoteExecution(platform)
        if lease is None:
            _deny("session_authority_stale", 403)
        try:
            service.leases._check_lease_finite(job, lease)
            service._require_started(job, lease, time.time())
            if job.lease_owner.startswith("execution:"):
                if (lease.workload_id not in platform.settings.execution_tokens
                        or job.lease_owner != execution_owner_key(workload_id=lease.workload_id, instance_id=lease.instance_id)):
                    _deny("session_authority_stale", 403)
            elif (lease.workload_id != platform.settings.execution_workload_identity
                  or lease.instance_id != hashlib.sha256(job.lease_owner.encode()).hexdigest()):
                _deny("session_authority_stale", 403)
            from .direct_c0 import is_direct, scoped_lease, owner_id
            if is_direct(session, job):
                if job.lease_owner != owner_id(job.id):
                    _deny("session_authority_stale", 403)
                service.leases, _, _ = scoped_lease(platform, job.id)
            recipe = service.leases._authorize_current(session, job, time.time())
            # Lease continuity lets a mediated Job finish. Session effects
            # require the stricter per-request gate.
            if (not request_allowed(session, job.resolved)
                    or any(job.resolved.get(key) != value for key, value in recipe.items())
                    or recipe["compute"]["id"] != platform.settings.compute_id
                    or type(job.attempts) is not int or job.attempts < 1):
                _deny("session_authority_stale", 403)
            # Authorization may have waited on a currentness oracle.
            service._require_started(job, lease, time.time())
        except (PlatformError, KeyError, TypeError, AttributeError):
            _deny("session_authority_stale", 403)
        return {"job_id": job.id, "job_attempt": job.attempts, "grant_id": job.grant_id,
                "generation": job.generation, "input_class": recipe["input_class"],
                "checkpoint_class": recipe["grant"]["output_class"], "scope": scope,
                "fence_digest": _hash(lease.fence), "workload_id": lease.workload_id,
                "instance_id": lease.instance_id}

    def _load(self, session, principal_id, session_id):
        if not _id(principal_id) or type(session_id) is not str or not SESSION_ID.fullmatch(session_id):
            _deny("session_forbidden", 403)
        row = session.get(MetadataRow, _session_key(principal_id, session_id))
        if row is None:
            _deny("session_forbidden", 403)
        record = row.value
        if (type(record) is not dict or record.get("schema_version") != SCHEMA
                or record.get("id") != session_id or record.get("principal_id") != principal_id
                or record.get("binding_digest") != _hash(record.get("binding"))
                or type(record.get("state")) is not str or record["state"] not in STATES or type(record.get("revision")) is not int
                or not 0 <= record["revision"] <= MAX_OPERATIONS * 3
                or type(record.get("operation_count")) is not int or not 0 <= record["operation_count"] <= MAX_OPERATIONS
                or type(record.get("checkpoints")) is not list or len(record["checkpoints"]) > MAX_CHECKPOINTS
                or type(record.get("used_inputs")) is not list or len(record["used_inputs"]) > MAX_OPERATIONS
                or any(not _id(value) for value in record["used_inputs"])
                or len(set(record["used_inputs"])) != len(record["used_inputs"])
                or not _id(record.get("attempt_id")) or (record.get("turn_id") is not None and not _id(record["turn_id"]))
                or (record.get("runtime_handle") is not None and not _id(record["runtime_handle"]))
                or not _checksum(record.get("open_digest"))
                or ((record["state"] in {"pending", "unknown"}) != (record.get("pending") is not None))):
            _deny("session_state_invalid", 503)
        binding = record["binding"]
        identity_fields = {"job_id", "grant_id", "input_class", "checkpoint_class", "workload_id", "instance_id"}
        if (type(binding) is not dict or set(binding) != identity_fields | {"job_attempt", "generation", "scope", "fence_digest"}
                or any(not _id(binding[key]) for key in identity_fields)
                or type(binding["job_attempt"]) is not int or binding["job_attempt"] < 1
                or not _checksum(binding["generation"]) or not _checksum(binding["fence_digest"])
                or type(binding["scope"]) is not dict or set(binding["scope"]) != SCOPE_FIELDS
                or binding["scope"]["principal_id"] != principal_id or binding["scope"]["job_id"] != binding["job_id"]
                or not _checksum(binding["scope"]["enrollment_revision"])
                or any(not _id(binding["scope"][key]) for key in SCOPE_FIELDS - {"enrollment_revision"})):
            _deny("session_state_invalid", 503)
        for receipt in record["checkpoints"]:
            if (type(receipt) is not dict or set(receipt) != RECEIPT_FIELDS or not _id(receipt["id"])
                    or not _checksum(receipt["sha256"]) or receipt["kind"] != "checkpoint"
                    or receipt["binding_digest"] != record["binding_digest"] or receipt["session_id"] != session_id
                    or receipt["job_id"] != binding["job_id"] or receipt["job_attempt"] != binding["job_attempt"]
                    or receipt["data_class"] != binding["checkpoint_class"] or receipt["owner_id"] != binding["scope"]["owner_id"]
                    or receipt["scope_id"] != binding["scope"]["scope_id"] or not _id(receipt["runtime_attempt_id"])
                    or not _checksum(receipt["operation_id"])):
                _deny("session_state_invalid", 503)
        pending = record["pending"]
        if pending is not None and (type(pending) is not dict
                or set(pending) != {"schema_version", "operation_id", "operation", "session_id", "binding_digest", "attempt_id", "turn_id", "input_receipt", "request_digest"}
                or pending["schema_version"] != OP_SCHEMA or pending["binding_digest"] != record["binding_digest"]
                or pending["session_id"] != session_id or type(pending["operation"]) is not str or pending["operation"] not in TRANSITIONS
                or not _checksum(pending["operation_id"]) or not _checksum(pending["request_digest"])):
            _deny("session_state_invalid", 503)
        return row, copy.deepcopy(record)

    def _current(self, platform, session, record, *, effect):
        binding = record["binding"]
        job, lease = self._job(session, binding["job_id"])
        scope = self._scope(session, job=job, lease=lease, principal_id=record["principal_id"],
                            target_id=binding["scope"]["target_id"])
        if scope != binding["scope"]:
            _deny("session_forbidden", 403)
        try:
            current = self._binding(platform, session, job, lease, scope) == binding
            self._recipient_binding(job, binding)
        except SessionOwnerError:
            current = False
        if effect and not current:
            _deny("session_authority_stale", 403)
        return current

    @staticmethod
    def _projection(record, current):
        binding = record["binding"]
        pending = record["pending"]
        # Runtime handles, lease fences, task content and arbitrary recipient data
        # are never part of a browser projection or audit event.
        return {"id": record["id"], "state": record["state"], "revision": record["revision"],
                "job_id": binding["job_id"], "job_attempt": binding["job_attempt"],
                "grant_id": binding["grant_id"], "generation": binding["generation"],
                "input_class": binding["input_class"], "checkpoint_class": binding["checkpoint_class"],
                "target_id": binding["scope"]["target_id"], "enrollment_revision": binding["scope"]["enrollment_revision"],
                "scope_id": binding["scope"]["scope_id"], "authority_current": current,
                "attempt_id": record["attempt_id"], "turn_id": record["turn_id"],
                "checkpoint_refs": [{key: receipt[key] for key in ("id", "sha256", "data_class", "owner_id", "runtime_attempt_id")}
                                    for receipt in record["checkpoints"]],
                "pending_operation": None if pending is None else {key: pending[key] for key in ("operation_id", "operation", "attempt_id", "turn_id")},
                "updated_at_ms": record["updated_at_ms"]}

    def _owner_projection(self, session, record, current):
        from .direct_c0 import is_direct
        projection = self._projection(record, current)
        job = session.get(Job, record["binding"]["job_id"])
        if job is not None and is_direct(session, job):
            projection["direct_c0"] = True
        return projection

    def read(self, platform, *, principal_id, session_id):
        self._require(platform)
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            _, record = self._load(session, principal_id, session_id)
            projection = self._owner_projection(session, record, self._current(platform, session, record, effect=False))
        if self._synthetic_recipient():
            subject = {"principal_id": principal_id, "session_id": session_id,
                       "binding_digest": record["binding_digest"], "attempt_id": record["attempt_id"]}
            projection["runtime_observation"] = self.supervisor.observe_runtime(subject)
        return projection

    def list(self, platform, *, principal_id, limit=100):
        self._require(platform)
        if not _id(principal_id) or type(limit) is not int or not 1 <= limit <= 100:
            _deny("session_invalid_request", 422)
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            prefix = _prefix(principal_id)
            rows = session.scalars(select(MetadataRow).where(MetadataRow.key.startswith(prefix, autoescape=True))
                                   .order_by(MetadataRow.value["updated_at_ms"].as_string().desc(), MetadataRow.key).limit(limit)).all()
            results = []
            for row in rows:
                _, record = self._load(session, principal_id, row.key.removeprefix(prefix))
                try:
                    current = self._current(platform, session, record, effect=False)
                except SessionOwnerError as exc:
                    if exc.status == 403:
                        continue
                    raise
                projection = self._owner_projection(session, record, current)
                if self._synthetic_recipient():
                    projection["runtime_observation"] = "unobserved"
                results.append(projection)
            return {"items": results}

    def open(self, platform, *, principal_id, idempotency_key, job_id, target_id,
             expected_generation, expected_attempt, enrollment_revision):
        self._require(platform, effect=True)
        if (not all(_id(value) for value in (principal_id, idempotency_key, job_id, target_id))
                or not _checksum(expected_generation) or not _checksum(enrollment_revision)
                or type(expected_attempt) is not int or not 1 <= expected_attempt <= 2_147_483_647):
            _deny("session_invalid_request", 422)
        sid = "is_" + digest({"principal_id": principal_id, "key": idempotency_key})[:40]
        request_digest = _hash({"job_id": job_id, "target_id": target_id, "generation": expected_generation,
                                "job_attempt": expected_attempt, "enrollment_revision": enrollment_revision})
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            if session.get(MetadataRow, _session_key(principal_id, sid)) is not None:
                _, prior = self._load(session, principal_id, sid)
                if prior["open_digest"] != request_digest:
                    _deny("session_idempotency_conflict")
                return self._owner_projection(session, prior, self._current(platform, session, prior, effect=False))
            job, lease = self._job(session, job_id)
            from .direct_c0 import is_direct
            if is_direct(session, job) and idempotency_key != "direct-" + job.id:
                _deny("session_forbidden", 403)
            scope = self._scope(session, job=job, lease=lease, principal_id=principal_id, target_id=target_id)
            binding = self._binding(platform, session, job, lease, scope)
            self._recipient_binding(job, binding)
            if (binding["generation"] != expected_generation or binding["job_attempt"] != expected_attempt
                    or scope["enrollment_revision"] != enrollment_revision):
                _deny("session_binding_changed")
            if session.get(MetadataRow, _binding_key(binding)) is not None:
                _deny("session_attempt_already_bound")
            record = {"schema_version": SCHEMA, "id": sid, "principal_id": principal_id,
                      "open_digest": request_digest, "binding": binding, "binding_digest": _hash(binding),
                      "state": "open", "revision": 0, "operation_count": 0, "pending": None,
                      "attempt_id": "attempt_" + secrets.token_hex(16), "turn_id": None,
                      "runtime_handle": None, "checkpoints": [], "used_inputs": [], "updated_at_ms": _now()}
            session.add(MetadataRow(key=_session_key(principal_id, sid), value=record))
            session.add(MetadataRow(key=_binding_key(binding), value={"session_id": sid, "binding_digest": record["binding_digest"]}))
            _audit(platform, session, record, "opened")
            return self._owner_projection(session, record, True)

    def _receipt(self, session, record, ref, *, kind, attempt_id, operation_id, data_class):
        binding = record["binding"]
        scope = binding["scope"]
        if (type(ref) is not dict or not _id(ref.get("id")) or not _checksum(ref.get("sha256"))):
            _deny("session_receipt_invalid", 422)
        try:
            receipt = self.scope_resolver.receipt(session=session, scope=copy.deepcopy(scope), receipt_id=ref["id"])
        except Exception:
            _deny("session_receipt_unavailable", 503)
        expected = {"id": ref["id"], "sha256": ref["sha256"], "data_class": data_class,
                    "owner_id": scope["owner_id"], "scope_id": scope["scope_id"],
                    "session_id": record["id"], "job_id": binding["job_id"], "job_attempt": binding["job_attempt"],
                    "kind": kind, "runtime_attempt_id": attempt_id, "operation_id": operation_id,
                    "binding_digest": record["binding_digest"]}
        if type(receipt) is not dict or receipt != expected or type(receipt.get("job_attempt")) is not int:
            _deny("session_receipt_unavailable", 403)
        return expected

    def _check_references(self, session, record, pending):
        binding = record["binding"]
        if pending["operation"] == "resume":
            if not record["checkpoints"]:
                _deny("session_checkpoint_required", 409)
            receipt = record["checkpoints"][-1]
            self._receipt(session, record, receipt, kind="checkpoint", attempt_id=receipt["runtime_attempt_id"],
                          operation_id=receipt["operation_id"], data_class=binding["checkpoint_class"])
        if pending["input_receipt"] is not None:
            self._receipt(session, record, pending["input_receipt"], kind="turn-input", attempt_id=record["attempt_id"],
                          operation_id=None, data_class=binding["input_class"])

    def _intent(self, platform, principal_id, session_id, expected_revision, operation, idempotency_key, input_receipt):
        if self._synthetic_recipient():
            from .castle_protocol import OPERATIONS
            if operation not in OPERATIONS:
                _deny("session_capability_blocked", 409)
        if (operation not in TRANSITIONS or not _id(idempotency_key) or type(expected_revision) is not int
                or not 0 <= expected_revision <= MAX_OPERATIONS * 3
                or ((operation == "turn") != (input_receipt is not None))):
            _deny("session_invalid_request", 422)
        if input_receipt is not None and (type(input_receipt) is not dict or set(input_receipt) != {"id", "sha256"}):
            _deny("session_invalid_request", 422)
        operation_id = _hash({"session_id": session_id, "key": idempotency_key})
        request_digest = _hash({"operation": operation, "revision": expected_revision, "input_receipt": input_receipt})
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            row, record = self._load(session, principal_id, session_id)
            self._current(platform, session, record, effect=True)
            old = session.get(MetadataRow, _operation_key(operation_id))
            if old is not None:
                prior = old.value
                if (type(prior) is not dict or prior.get("schema_version") != OP_SCHEMA
                        or prior.get("session_id") != session_id or prior.get("operation_id") != operation_id
                        or prior.get("binding_digest") != record["binding_digest"]
                        or prior.get("status") not in ("pending", "unknown", "confirmed")):
                    _deny("session_state_invalid", 503)
                if prior.get("request_digest") != request_digest:
                    _deny("session_idempotency_conflict")
                if prior["status"] != "confirmed" and (record["pending"] is None or
                        prior != {**record["pending"], "status": record["state"]}):
                    _deny("session_state_invalid", 503)
                return self._owner_projection(session, record, True), None
            if record["revision"] != expected_revision:
                _deny("session_revision_conflict")
            if record["state"] not in TRANSITIONS[operation][0]:
                _deny("session_transition_conflict")
            maximum = MAX_OPERATIONS if operation == "close" else MAX_OPERATIONS - 1
            if record["operation_count"] >= maximum:
                _deny("session_operation_limit")
            if operation == "suspend" and len(record["checkpoints"]) == MAX_CHECKPOINTS:
                _deny("session_checkpoint_limit")
            attempt = "attempt_" + secrets.token_hex(16) if operation == "resume" else record["attempt_id"]
            turn = "turn_" + secrets.token_hex(16) if operation == "turn" else record["turn_id"]
            pending = {"schema_version": OP_SCHEMA, "operation_id": operation_id, "operation": operation,
                       "session_id": session_id, "binding_digest": record["binding_digest"], "attempt_id": attempt,
                       "turn_id": turn, "input_receipt": input_receipt, "request_digest": request_digest}
            self._check_references(session, record, pending)
            if input_receipt is not None:
                if input_receipt["id"] in record["used_inputs"]:
                    _deny("session_input_already_used")
                record["used_inputs"].append(input_receipt["id"])
            record.update(state="pending", pending=pending, revision=record["revision"] + 1,
                          operation_count=record["operation_count"] + 1, updated_at_ms=_now())
            row.value = record
            session.add(MetadataRow(key=_operation_key(operation_id), value=pending | {"status": "pending"}))
            _audit(platform, session, record, "intent", operation=operation, operation_id=operation_id)
            return None, self._supervisor_request(record)

    @staticmethod
    def _supervisor_request(record):
        return copy.deepcopy({**record["pending"], "binding": record["binding"],
                              "runtime_handle": record["runtime_handle"],
                              "checkpoint_refs": record["checkpoints"][-1:] if record["pending"]["operation"] == "resume" else []})

    def _check_operation(self, platform, session, principal_id, operation):
        row, record = self._load(session, principal_id, operation["session_id"])
        if record["pending"] is None or self._supervisor_request(record) != operation:
            _deny("session_operation_changed")
        self._current(platform, session, record, effect=True)
        self._check_references(session, record, record["pending"])
        return row, record

    def _authorization(self, platform, principal_id, operation):
        self._require(platform, effect=True)
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            self._check_operation(platform, session, principal_id, operation)
        return True

    def _runtime_authorization(self, platform, principal_id, session_id, attempt_id):
        """The resident attempt remains constrained after an operation is acknowledged."""
        try:
            self._require(platform, effect=True)
            with platform.db.sessions.begin() as session:
                platform.db.authority_lock(session)
                _, record = self._load(session, principal_id, session_id)
                pending = record["pending"]
                active = record["state"] == "active" and record["attempt_id"] == attempt_id
                executing = (record["state"] == "pending" and pending["attempt_id"] == attempt_id
                             and pending["operation"] in {"attach", "turn", "suspend", "resume"})
                if not (active or executing):
                    return False
                return self._current(platform, session, record, effect=False)
        except Exception:
            return False

    def recipient_permit(self, platform, request):
        """Current read-only permit for the concrete private C0 receiver.

        Does not call the remote recipient (which is the caller), renew a Job,
        or establish new authority. Nonces and TTL bound its transport use.
        """
        from .castle_protocol import MAX_TTL_MS, valid_permit_body
        self._private(platform)
        if not self._synthetic_recipient() or self.scope_resolver is None or not valid_permit_body(request):
            return 0
        subject = request["identity"]
        with platform.db.sessions() as session:
            platform.db.authority_lock(session)
            _, record = self._load(session, subject["principal_id"], subject["session_id"])
            if record["binding_digest"] != subject["binding_digest"]:
                return 0
            pending = record["pending"]
            if request["operation_id"] is not None:
                # An uncertain owner operation can only be observed, even if
                # the recipient has not yet seen its intent.
                if (record["state"] != "pending" or pending["operation_id"] != request["operation_id"]
                        or pending["attempt_id"] != subject["attempt_id"]):
                    return 0
                operation = self._supervisor_request(record)
                from .castle_protocol import valid_operation
                if not valid_operation(operation) or _hash(operation) != request["operation_digest"]:
                    return 0
                self._check_operation(platform, session, subject["principal_id"], operation)
            else:
                active = record["state"] == "active" and record["attempt_id"] == subject["attempt_id"]
                executing = (record["state"] == "pending" and pending["attempt_id"] == subject["attempt_id"]
                             and pending["operation"] in {"attach", "turn"})
                if not (active or executing):
                    return 0
                self._current(platform, session, record, effect=True)
                if executing:
                    self._check_references(session, record, pending)
            _, lease = self._job(session, record["binding"]["job_id"])
            expires = min(lease.lease_until, lease.execution_deadline)
        return max(0, min(MAX_TTL_MS, int((expires - time.time()) * 1000)))

    def _complete(self, platform, principal_id, operation, observed):
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            row, record = self._check_operation(platform, session, principal_id, operation)
            fields = {"schema_version", "operation_id", "session_id", "binding_digest", "attempt_id", "turn_id",
                      "state", "runtime_handle", "checkpoint"}
            expected_state = TRANSITIONS[operation["operation"]][1]
            if (type(observed) is not dict or set(observed) != fields
                    or any(observed[key] != operation[key] for key in fields - {"state", "runtime_handle", "checkpoint"})
                    or observed["state"] != expected_state):
                _deny("session_effect_uncertain", 503)
            handle = observed["runtime_handle"]
            if ((handle is not None and not _id(handle)) or (expected_state == "active" and handle is None)
                    or (expected_state == "closed" and handle is not None)):
                _deny("session_effect_uncertain", 503)
            checkpoint = observed["checkpoint"]
            if operation["operation"] == "suspend":
                if type(checkpoint) is not dict or set(checkpoint) != {"id", "sha256"}:
                    _deny("session_effect_uncertain", 503)
                receipt = self._receipt(session, record, checkpoint, kind="checkpoint", attempt_id=operation["attempt_id"],
                                        operation_id=operation["operation_id"], data_class=record["binding"]["checkpoint_class"])
                if any(old["id"] == receipt["id"] for old in record["checkpoints"]):
                    _deny("session_effect_uncertain", 503)
                record["checkpoints"].append(receipt)
            elif checkpoint is not None:
                _deny("session_effect_uncertain", 503)
            op_row = session.get(MetadataRow, _operation_key(operation["operation_id"]))
            if op_row is None or op_row.value != {**record["pending"], "status": record["state"]}:
                _deny("session_state_invalid", 503)
            op_row.value = {**record["pending"], "status": "confirmed"}
            record.update(state=expected_state, pending=None, attempt_id=operation["attempt_id"], turn_id=operation["turn_id"],
                          runtime_handle=handle, revision=record["revision"] + 1, updated_at_ms=_now())
            row.value = record
            _audit(platform, session, record, "confirmed", operation_id=operation["operation_id"], state=expected_state)

    def _unknown(self, platform, principal_id, operation):
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            row, record = self._load(session, principal_id, operation["session_id"])
            if record["pending"] is not None and self._supervisor_request(record) == operation and record["state"] != "unknown":
                op_row = session.get(MetadataRow, _operation_key(operation["operation_id"]))
                if op_row is None or op_row.value != {**record["pending"], "status": record["state"]}:
                    _deny("session_state_invalid", 503)
                op_row.value = {**record["pending"], "status": "unknown"}
                record.update(state="unknown", revision=record["revision"] + 1, updated_at_ms=_now())
                row.value = record
                _audit(platform, session, record, "unknown", operation_id=operation["operation_id"])

    def transition(self, platform, *, principal_id, session_id, expected_revision, operation, idempotency_key, input_receipt=None):
        self._require(platform, effect=True)
        result, intent = self._intent(platform, principal_id, session_id, expected_revision, operation, idempotency_key, input_receipt)
        if intent is None:
            return result
        try:
            authorize = lambda: self._authorization(platform, principal_id, intent)
            authorize()
            runtime_check = lambda: self._runtime_authorization(platform, principal_id, session_id, intent["attempt_id"])
            observed = self.supervisor.transition(operation=copy.deepcopy(intent), authorization_check=authorize,
                                                  runtime_authorization_check=runtime_check)
            self._complete(platform, principal_id, intent, observed)
        except Exception:
            # Never repeat a possibly applied external transition. The committed
            # intent survives process death, response loss and failed finalization.
            self._unknown(platform, principal_id, intent)
        return self.read(platform, principal_id=principal_id, session_id=session_id)

    def reconcile(self, platform, *, principal_id, session_id, expected_revision, operation_id):
        self._require(platform, effect=True)
        if not _checksum(operation_id) or type(expected_revision) is not int:
            _deny("session_invalid_request", 422)
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            _, record = self._load(session, principal_id, session_id)
            if (record["revision"] != expected_revision or record["pending"] is None
                    or record["pending"]["operation_id"] != operation_id):
                _deny("session_operation_changed")
            intent = self._supervisor_request(record)
            self._check_operation(platform, session, principal_id, intent)
        try:
            observed = self.supervisor.reconcile(operation=copy.deepcopy(intent))
            self._complete(platform, principal_id, intent, observed)
        except Exception:
            self._unknown(platform, principal_id, intent)
        return self.read(platform, principal_id=principal_id, session_id=session_id)
