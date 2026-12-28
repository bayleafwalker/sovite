"""Private Keep-side scope and protected receipt ownership for C0 fixtures.

Only an explicitly composed local owner can create enrollment and material.
The interactive API and Castle get current receipt metadata, never raw bytes.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re

from .db import Job, MetadataRow, WorkerExecutionLease, digest
from .hosting import bounded_json
from .interactive_sessions import (RECEIPT_FIELDS, SCOPE_FIELDS, InteractiveSessionOwner,
                                   SessionOwnerError, _checksum, _hash, _id, _now)
from .provider_effects import route_for
from .service import Platform, PlatformError
from .settings import Settings

SCOPE_SCHEMA = "sovite.keep-enrollment/v1"
S3_SCOPE_SCHEMA = "sovite.keep-enrollment/v2"
RECEIPT_SCHEMA = "sovite.keep-receipt/v1"
INTENT_RECEIPT_SCHEMA = "sovite.keep-receipt/v2"
MATERIAL_SCHEMA = "sovite.keep-material/v1"
SCOPE_ID = re.compile(r"ks_[a-f0-9]{64}")
RECEIPT_ID = re.compile(r"kr_[a-f0-9]{64}")
BASE_FIELDS = {"job_id", "job_attempt", "grant_id", "generation", "input_class", "checkpoint_class",
               "fence_digest", "workload_id", "instance_id"}
MAX_MATERIAL = 4096
MAX_ENROLLMENT_SECONDS = 3600
FIXTURE_INPUT = {"fixture": "keep-c0-input-v1", "text": "Synthetic protected input for C0 lifecycle qualification."}


class KeepOwnerError(PlatformError):
    def __init__(self, code="keep_scope_unavailable", status=409):
        super().__init__(code, "Protected owner enrollment or receipt is unavailable.", status)


def _deny(code="keep_scope_unavailable", status=409):
    raise KeepOwnerError(code, status)


def _scope_key(scope_id):
    if type(scope_id) is not str or SCOPE_ID.fullmatch(scope_id) is None:
        _deny("keep_scope_invalid", 422)
    return "keep_s_" + scope_id.removeprefix("ks_")


def _receipt_key(receipt_id):
    if type(receipt_id) is not str or RECEIPT_ID.fullmatch(receipt_id) is None:
        _deny("keep_receipt_invalid", 422)
    return "keep_r_" + receipt_id.removeprefix("kr_")


def _scope_identity(owner_id, target_id, principal_id, basis):
    return "ks_" + digest({"owner_id": owner_id, "target_id": target_id, "principal_id": principal_id,
                          **{k: basis[k] for k in ("job_id", "job_attempt", "fence_digest")}})


def _binding_key(basis):
    return "keep_b_" + digest({k: basis[k] for k in ("job_id", "job_attempt", "fence_digest")})


def _scope_projection(immutable):
    basis = immutable["basis"]
    return {"principal_id": immutable["principal_id"], "job_id": basis["job_id"],
            "target_id": immutable["target_id"], "owner_id": immutable["owner_id"],
            "scope_id": _scope_identity(immutable["owner_id"], immutable["target_id"], immutable["principal_id"], basis),
            "enrollment_revision": _hash(immutable)}


def _valid_fixture(kind, body):
    if kind == "turn-input":
        return type(body) is dict and body == FIXTURE_INPUT
    return (kind == "checkpoint" and type(body) is dict and set(body) == {"fixture", "counter"}
            and body["fixture"] == "keep-c0-checkpoint-v1" and type(body["counter"]) is int
            and 0 <= body["counter"] <= 2_147_483_647)


class KeepScopeOwner:
    """Explicit private owner attached to one installed Platform and target.

    The local site owner invokes mutation methods. The resolver methods are
    metadata-only reads in the existing session owner's authority transaction.
    Enrollments cannot be renewed in place or reactivated after withdrawal.
    """
    def __init__(self, platform, *, owner_id: str, target_id: str, material_store=None):
        if (platform.settings.hosting_envelope_path or not _id(owner_id) or not _id(target_id)
                or not platform.settings.operator_token):
            raise ValueError("Keep C0 requires an explicit private owner and target")
        self.platform, self.owner_id, self.target_id = platform, owner_id, target_id
        self.store_revision = None
        if material_store is None:
            if platform.settings.artifact_backend != "filesystem":
                raise ValueError("Keep requires a separate explicit material store")
            self.material_store = platform.store
        else:
            from .keep_s3 import KeepS3ArtifactStore
            if (not isinstance(material_store, KeepS3ArtifactStore) or material_store.owner_id != owner_id
                    or material_store.target_id != target_id or material_store.bucket == platform.settings.s3_bucket
                    or (platform.settings.artifact_backend == "s3" and platform.store.s3_access_key_fingerprint()
                        == material_store.access_key_fingerprint)):
                raise ValueError("Keep requires its own enrolled owner, target, bucket and credential")
            self.material_store = material_store
            self.store_revision = material_store.revision
        # A remote outage must not prevent the trusted owner from withdrawing
        # already persisted enrollment or receipt authority. Every currentness
        # check and every write still verifies the enrolled bucket online.
        if self.store_revision is None:
            self.material_store.check_keep_root()

    @classmethod
    def from_env(cls, platform):
        owner_id, target_id = os.environ["SOVITE_KEEP_OWNER_ID"], os.environ["SOVITE_KEEP_TARGET_ID"]
        backend = os.getenv("SOVITE_KEEP_MATERIAL_BACKEND", "filesystem")
        if backend == "s3":
            from .keep_s3 import KeepS3ArtifactStore
            store = KeepS3ArtifactStore.from_env(owner_id=owner_id, target_id=target_id)
        elif backend == "filesystem" and not any(k.startswith("SOVITE_KEEP_S3_") for k in os.environ):
            store = None
        else:
            raise ValueError("Keep material backend must be explicitly configured")
        return cls(platform, owner_id=owner_id, target_id=target_id, material_store=store)

    def _job(self, session, job_id):
        job = session.get(Job, job_id, with_for_update=True)
        lease = session.get(WorkerExecutionLease, job_id, with_for_update=True)
        if job is None or lease is None:
            _deny("keep_scope_unavailable", 403)
        return job, lease

    def _binding(self, session, job, lease, principal_id, scope):
        if (session.get_bind() is not self.platform.db.engine or principal_id != "operator"
                or job.caller != principal_id or job.resolved.get("submission_role") != "operator"
                or route_for(job.resolved) != "synthetic" or job.resolved.get("tools") != []):
            _deny("keep_scope_unavailable", 403)
        from .direct_c0 import is_direct, check_job
        if is_direct(session, job):
            marker = check_job(self.platform, session, job)
            if (marker["owner_id"], marker["target_id"], marker["material_store_revision"]) != (self.owner_id, self.target_id, self.store_revision):
                _deny("keep_scope_unavailable", 403)
        binding = InteractiveSessionOwner._binding(self.platform, session, job, lease, scope)
        bundle, _ = self.platform.active(session)
        if (binding["input_class"] != "C0" or binding["checkpoint_class"] != "C0"
                or not any(c["id"] == "C0" and c["rank"] == 0 for c in bundle["data_classes"])):
            _deny("keep_scope_unavailable", 403)
        try:
            self.material_store.check_keep_root()
        except (OSError, ValueError):
            _deny("keep_scope_unavailable", 403)
        if _now() >= int(min(lease.lease_until, lease.execution_deadline) * 1000):
            _deny("keep_scope_unavailable", 403)
        return binding

    def _load_scope(self, session, scope_id):
        row = session.get(MetadataRow, _scope_key(scope_id))
        if row is None:
            _deny("keep_scope_unavailable", 403)
        record = row.value
        if (type(record) is not dict or set(record) != {"immutable", "state", "changed_at_ms"}
                or record["state"] not in ("active", "inhibited", "revoked")
                or type(record["changed_at_ms"]) is not int):
            _deny("keep_scope_invalid", 503)
        data = record["immutable"]
        fields = {"schema_version", "owner_id", "target_id", "principal_id", "basis", "created_at_ms", "expires_at_ms", "ttl_seconds"}
        schema = SCOPE_SCHEMA
        if self.store_revision is not None:
            fields.add("material_store_revision")
            schema = S3_SCOPE_SCHEMA
        if (type(data) is not dict or set(data) != fields
                or data["schema_version"] != schema or data.get("material_store_revision") != self.store_revision
                or data["owner_id"] != self.owner_id
                or data["target_id"] != self.target_id or data["principal_id"] != "operator"
                or any(type(data[k]) is not int for k in ("created_at_ms", "expires_at_ms", "ttl_seconds"))
                or not 1 <= data["ttl_seconds"] <= MAX_ENROLLMENT_SECONDS
                or not 0 < data["expires_at_ms"] - data["created_at_ms"] <= data["ttl_seconds"] * 1000
                or record["changed_at_ms"] < data["created_at_ms"]):
            _deny("keep_scope_invalid", 403)
        basis = data["basis"]
        if (type(basis) is not dict or set(basis) != BASE_FIELDS
                or basis["input_class"] != "C0" or basis["checkpoint_class"] != "C0"
                or type(basis["job_attempt"]) is not int or basis["job_attempt"] < 1
                or not all(_checksum(basis[k]) for k in ("generation", "fence_digest"))
                or not all(_id(basis[k]) for k in ("job_id", "grant_id", "workload_id", "instance_id"))):
            _deny("keep_scope_invalid", 503)
        scope = _scope_projection(data)
        index = session.get(MetadataRow, _binding_key(basis))
        if scope["scope_id"] != scope_id or index is None or index.value != scope:
            _deny("keep_scope_invalid", 503)
        return row, data, scope

    @staticmethod
    def _projection(record, data, scope):
        return {**scope, "job_attempt": data["basis"]["job_attempt"], "generation": data["basis"]["generation"],
                "input_class": "C0", "checkpoint_class": "C0",
                "state": "expired" if record["state"] == "active" and data["expires_at_ms"] <= _now() else record["state"],
                "expires_at_ms": data["expires_at_ms"],
                **({"material_store_revision": data["material_store_revision"]} if "material_store_revision" in data else {})}

    def enroll(self, *, principal_id: str, job_id: str, expected_generation: str,
               expected_attempt: int, ttl_seconds: int = 300):
        if (principal_id != "operator" or not _id(job_id) or not _checksum(expected_generation)
                or type(expected_attempt) is not int or expected_attempt < 1 or type(ttl_seconds) is not int
                or not 1 <= ttl_seconds <= MAX_ENROLLMENT_SECONDS):
            _deny("keep_enrollment_invalid", 422)
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            job, lease = self._job(session, job_id)
            basis = self._binding(session, job, lease, principal_id, {})
            del basis["scope"]
            if basis["generation"] != expected_generation or basis["job_attempt"] != expected_attempt:
                _deny("keep_binding_changed")
            scope_id = _scope_identity(self.owner_id, self.target_id, principal_id, basis)
            if session.get(MetadataRow, _scope_key(scope_id)) is not None:
                row, prior, scope = self._load_scope(session, scope_id)
                if prior["basis"] != basis or prior["ttl_seconds"] != ttl_seconds:
                    _deny("keep_enrollment_conflict")
                return self._projection(row.value, prior, scope)
            if session.get(MetadataRow, _binding_key(basis)) is not None:
                _deny("keep_attempt_already_enrolled")
            created = _now()
            expires = min(created + ttl_seconds * 1000, int(lease.execution_deadline * 1000))
            if expires <= created:
                _deny("keep_scope_unavailable", 403)
            data = {"schema_version": SCOPE_SCHEMA, "owner_id": self.owner_id, "target_id": self.target_id,
                    "principal_id": principal_id, "basis": basis, "created_at_ms": created,
                    "expires_at_ms": expires, "ttl_seconds": ttl_seconds}
            if self.store_revision is not None:
                data.update(schema_version=S3_SCOPE_SCHEMA, material_store_revision=self.store_revision)
            scope = _scope_projection(data)
            record = {"immutable": data, "state": "active", "changed_at_ms": created}
            session.add(MetadataRow(key=_scope_key(scope_id), value=record))
            session.add(MetadataRow(key=_binding_key(basis), value=scope))
            self.platform.db.audit(session, principal_id, "keep.enrolled", scope_id,
                                   {"owner_id": self.owner_id, "target_id": self.target_id,
                                    "enrollment_revision": scope["enrollment_revision"], "job_id": job_id,
                                    "job_attempt": expected_attempt, "expires_at_ms": expires})
            return self._projection(record, data, scope)

    def withdraw_scope(self, scope_id: str, *, revoke: bool):
        if type(revoke) is not bool:
            _deny("keep_scope_invalid", 422)
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            row, data, scope = self._load_scope(session, scope_id)
            state = "revoked" if revoke else "inhibited"
            if row.value["state"] == "active" or (row.value["state"] == "inhibited" and revoke):
                row.value = {**row.value, "state": state, "changed_at_ms": _now()}
                self.platform.db.audit(session, "operator", "keep." + state, scope_id,
                                       {"owner_id": self.owner_id, "enrollment_revision": scope["enrollment_revision"]})
            return self._projection(row.value, data, scope)

    def _current_scope(self, session, job, lease, principal_id, target_id):
        if target_id != self.target_id or lease is None:
            _deny("keep_scope_unavailable", 403)
        basis = self._binding(session, job, lease, principal_id, {})
        del basis["scope"]
        scope_id = _scope_identity(self.owner_id, target_id, principal_id, basis)
        row, immutable, scope = self._load_scope(session, scope_id)
        valid_until = min(immutable["expires_at_ms"], int(lease.lease_until * 1000), int(lease.execution_deadline * 1000))
        if (row.value["state"] != "active" or valid_until <= _now() or immutable["basis"] != basis):
            _deny("keep_scope_unavailable", 403)
        return scope, basis, valid_until

    def resolve(self, *, session, principal_id, job, lease, target_id):
        try:
            scope, _, _ = self._current_scope(session, job, lease, principal_id, target_id)
            return scope
        except (KeepOwnerError, SessionOwnerError):
            return None

    def _session(self, session, session_id):
        _, record = InteractiveSessionOwner()._load(session, "operator", session_id)
        binding = record["binding"]
        job, lease = self._job(session, binding["job_id"])
        scope, basis, valid_until = self._current_scope(session, job, lease, "operator", binding["scope"]["target_id"])
        if binding != {**basis, "scope": scope}:
            _deny("keep_binding_changed", 403)
        return record, valid_until

    def _load_receipt(self, session, receipt_id):
        row = session.get(MetadataRow, _receipt_key(receipt_id))
        if row is None:
            _deny("keep_receipt_unavailable", 403)
        record = row.value
        if type(record) is not dict:
            _deny("keep_receipt_invalid", 503)
        if record.get("schema_version") == RECEIPT_SCHEMA:
            valid = (set(record) == {"schema_version", "receipt", "state", "issued_at_ms"}
                     and record["state"] in ("active", "revoked") and type(record["issued_at_ms"]) is int)
        else:
            valid = (set(record) == {"schema_version", "receipt", "state", "intent_at_ms", "issued_at_ms"}
                     and record["schema_version"] == INTENT_RECEIPT_SCHEMA and record["state"] in ("intent", "active", "revoked")
                     and type(record["intent_at_ms"]) is int
                     and ((record["issued_at_ms"] is None and record["state"] in {"intent", "revoked"})
                          or (record["state"] in {"active", "revoked"} and type(record["issued_at_ms"]) is int
                              and record["issued_at_ms"] >= record["intent_at_ms"])))
        if not valid:
            _deny("keep_receipt_invalid", 503)
        receipt = record["receipt"]
        if (type(receipt) is not dict or set(receipt) != RECEIPT_FIELDS or receipt["id"] != receipt_id
                or receipt["owner_id"] != self.owner_id or receipt["data_class"] != "C0"
                or not _checksum(receipt["sha256"]) or not _checksum(receipt["binding_digest"])
                or receipt["kind"] not in ("turn-input", "checkpoint")
                or type(receipt["scope_id"]) is not str or SCOPE_ID.fullmatch(receipt["scope_id"]) is None
                or not all(_id(receipt[k]) for k in ("session_id", "job_id", "runtime_attempt_id"))
                or type(receipt["job_attempt"]) is not int or receipt["job_attempt"] < 1
                or (receipt["kind"] == "checkpoint" and not _checksum(receipt["operation_id"]))
                or (receipt["kind"] == "turn-input" and receipt["operation_id"] is not None)):
            _deny("keep_receipt_invalid", 503)
        return row, receipt

    def _verify_material(self, receipt):
        try:
            body = self.material_store.get_keep(receipt["id"], receipt["sha256"].removeprefix("sha256:"), max_bytes=MAX_MATERIAL)
            material = bounded_json(body, MAX_MATERIAL)
            if (type(material) is not dict or set(material) != {"schema_version", "receipt", "body"}
                    or material["schema_version"] != MATERIAL_SCHEMA
                    or material["receipt"] != {k: v for k, v in receipt.items() if k != "sha256"}
                    or not _valid_fixture(receipt["kind"], material["body"])):
                _deny("keep_receipt_invalid", 503)
        except (OSError, ValueError):
            _deny("keep_receipt_unavailable", 503)

    @staticmethod
    def _belongs(receipt, record):
        binding = record["binding"]
        scope = binding["scope"]
        if any(receipt[k] != expected for k, expected in {
            "session_id": record["id"], "job_id": binding["job_id"], "job_attempt": binding["job_attempt"],
            "owner_id": scope["owner_id"], "scope_id": scope["scope_id"], "binding_digest": record["binding_digest"]}.items()):
            return False
        pending = record["pending"]
        if receipt["kind"] == "turn-input":
            return receipt["runtime_attempt_id"] == record["attempt_id"] and record["state"] in {"active", "pending", "unknown"}
        return (receipt in record["checkpoints"] or (pending is not None and pending["operation"] == "suspend"
                and pending["operation_id"] == receipt["operation_id"] and pending["attempt_id"] == receipt["runtime_attempt_id"]))

    def receipt(self, *, session, scope, receipt_id):
        try:
            if type(scope) is not dict or set(scope) != SCOPE_FIELDS:
                return None
            row, receipt = self._load_receipt(session, receipt_id)
            record, valid_until = self._session(session, receipt["session_id"])
            if (row.value["state"] != "active" or record["binding"]["scope"] != scope
                    or not self._belongs(receipt, record)):
                return None
            self._verify_material(receipt)
            if _now() >= valid_until:
                return None
            return copy.deepcopy(receipt)
        except (KeepOwnerError, SessionOwnerError):
            return None

    def _issuable(self, session, session_id, *, kind, revision, operation_id):
        record, valid_until = self._session(session, session_id)
        pending = record["pending"]
        if kind == "turn-input":
            if record["state"] != "active" or record["revision"] != revision:
                _deny("keep_session_changed")
        elif (record["state"] != "pending" or pending["operation"] != "suspend"
                or pending["operation_id"] != operation_id or pending["attempt_id"] != record["attempt_id"]):
            _deny("keep_session_changed")
        return record, valid_until

    @staticmethod
    def _candidate(record, *, kind, key, payload, operation_id):
        if not _valid_fixture(kind, payload):
            _deny("keep_material_invalid", 422)
        binding, runtime_attempt = record["binding"], record["attempt_id"]
        scope = binding["scope"]
        rid = "kr_" + digest({"scope_id": scope["scope_id"], "session_id": record["id"],
                              "runtime_attempt_id": runtime_attempt, "kind": kind, "key": key})
        metadata = {"id": rid, "data_class": "C0", "owner_id": scope["owner_id"], "scope_id": scope["scope_id"],
                    "session_id": record["id"], "job_id": binding["job_id"], "job_attempt": binding["job_attempt"],
                    "kind": kind, "runtime_attempt_id": runtime_attempt, "operation_id": operation_id,
                    "binding_digest": record["binding_digest"]}
        material = {"schema_version": MATERIAL_SCHEMA, "receipt": metadata, "body": payload}
        return {**metadata, "sha256": _hash(material)}, material

    def _receipt_ref(self, receipt, valid_until):
        self._verify_material(receipt)
        if _now() >= valid_until:
            _deny("keep_scope_unavailable", 403)
        return {"id": receipt["id"], "sha256": receipt["sha256"]}

    def _issue(self, session_id, *, kind, key, payload, revision=None, operation_id=None):
        # Reserve the exact immutable material before any remote write. No
        # receipt can be read from an intent, and a conflicting retry cannot
        # choose a different digest even after an uncertain storage response.
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            record, valid_until = self._issuable(session, session_id, kind=kind, revision=revision, operation_id=operation_id)
            receipt, material = self._candidate(record, kind=kind, key=key, payload=payload, operation_id=operation_id)
            rid = receipt["id"]
            detail = {k: receipt[k] for k in ("owner_id", "scope_id", "session_id", "kind", "sha256", "operation_id")}
            if session.get(MetadataRow, _receipt_key(rid)) is not None:
                row, prior = self._load_receipt(session, rid)
                if prior != receipt or row.value["state"] == "revoked":
                    _deny("keep_receipt_conflict")
                if row.value["state"] == "active":
                    return self._receipt_ref(prior, valid_until)
            else:
                session.add(MetadataRow(key=_receipt_key(rid), value={"schema_version": INTENT_RECEIPT_SCHEMA,
                    "receipt": receipt, "state": "intent", "intent_at_ms": _now(), "issued_at_ms": None}))
                self.platform.db.audit(session, "operator", "keep.receipt_intent", rid, detail)
            if _now() >= valid_until:
                _deny("keep_scope_unavailable", 403)

        with self.platform.db.sessions.begin() as session:
            # Keep's exclusive write credential and this canonical authority
            # lock serialize all material creation on the enrolled store.
            self.platform.db.authority_lock(session)
            record, valid_until = self._issuable(session, session_id, kind=kind, revision=revision, operation_id=operation_id)
            current, _ = self._candidate(record, kind=kind, key=key, payload=payload, operation_id=operation_id)
            row, prior = self._load_receipt(session, rid)
            if current != receipt or prior != receipt or row.value["state"] == "revoked":
                _deny("keep_receipt_conflict")
            if row.value["state"] == "active":
                return self._receipt_ref(prior, valid_until)
            try:
                stored = self.material_store.put_keep(rid, material, max_bytes=MAX_MATERIAL)
            except (OSError, ValueError):
                _deny("keep_receipt_unavailable", 503)
            if stored != receipt["sha256"].removeprefix("sha256:"):
                _deny("keep_receipt_invalid", 503)
            reference = self._receipt_ref(receipt, valid_until)
            issued = _now()
            if not row.value["intent_at_ms"] <= issued < valid_until:
                _deny("keep_scope_unavailable", 403)
            row.value = {**row.value, "state": "active", "issued_at_ms": issued}
            self.platform.db.audit(session, "operator", "keep.receipt_issued", rid, detail)
            return reference

    def issue_fixture_input(self, *, session_id: str, expected_revision: int, idempotency_key: str):
        """Create the fixed C0 owner-material fixture, with no raw user input."""
        if type(expected_revision) is not int or not _id(idempotency_key):
            _deny("keep_receipt_invalid", 422)
        return self._issue(session_id, kind="turn-input", key=idempotency_key, payload=FIXTURE_INPUT, revision=expected_revision)

    def issue_fixture_checkpoint(self, *, session_id: str, operation_id: str, counter: int):
        """Trusted synthetic backend state writer, never an operator/browser API.

        The concrete Castle recipient does not admit suspend. A future real
        backend requires a separately qualified protected checkpoint source.
        """
        if not _checksum(operation_id) or type(counter) is not int:
            _deny("keep_receipt_invalid", 422)
        return self._issue(session_id, kind="checkpoint", key=operation_id, operation_id=operation_id,
                           payload={"fixture": "keep-c0-checkpoint-v1", "counter": counter})

    def revoke_receipt(self, receipt_id: str):
        with self.platform.db.sessions.begin() as session:
            self.platform.db.authority_lock(session)
            row, receipt = self._load_receipt(session, receipt_id)
            self._load_scope(session, receipt["scope_id"])
            if row.value["state"] != "revoked":
                row.value = {**row.value, "state": "revoked"}
                self.platform.db.audit(session, "operator", "keep.receipt_revoked", receipt_id,
                                       {"owner_id": self.owner_id, "scope_id": receipt["scope_id"]})
            return {"id": receipt_id, "state": "revoked"}


def create_c0_app():
    """Explicit private control factory using the configured Keep and Castle.

    Default API composition stays unavailable; this is a separate opt-in
    source entrypoint with fixed site-owned identities and trust roots.
    """
    from .api import create_app
    from .castle_client import CastleSupervisorClient, pinned_ca

    settings = Settings.from_env()
    platform = Platform(settings)
    keep = KeepScopeOwner.from_env(platform)
    castle = CastleSupervisorClient(os.environ["SOVITE_CASTLE_RECIPIENT_ORIGIN"], os.environ["SOVITE_CASTLE_RECIPIENT_TOKEN"],
                                    verify=pinned_ca(os.environ["SOVITE_CASTLE_RECIPIENT_CA"]),
                                    transition_timeout=int(os.getenv("SOVITE_CASTLE_TRANSITION_TIMEOUT_SECONDS", "3")))
    sessions = InteractiveSessionOwner(castle, keep)
    direct = None
    if os.getenv("SOVITE_DIRECT_C0_PROFILE"):
        from .direct_c0 import DirectC0Owner, DirectC0Profile
        direct = DirectC0Owner(platform, sessions, keep, DirectC0Profile.from_file(os.environ["SOVITE_DIRECT_C0_PROFILE"]))
    return create_app(settings, platform, interactive_session_owner=sessions, direct_c0_owner=direct)


def main():
    parser = argparse.ArgumentParser(description="Explicit local C0 Keep fixture owner")
    commands = parser.add_subparsers(dest="command", required=True)
    enroll = commands.add_parser("enroll")
    enroll.add_argument("--job", required=True)
    enroll.add_argument("--generation", required=True)
    enroll.add_argument("--attempt", required=True, type=int)
    enroll.add_argument("--ttl-seconds", type=int, default=300)
    issue = commands.add_parser("issue-fixture-input")
    issue.add_argument("--session", required=True)
    issue.add_argument("--revision", required=True, type=int)
    issue.add_argument("--key", required=True)
    for name in ("inhibit-scope", "revoke-scope"):
        command = commands.add_parser(name)
        command.add_argument("--scope", required=True)
    revoke = commands.add_parser("revoke-receipt")
    revoke.add_argument("--receipt", required=True)
    args = parser.parse_args()
    platform = None
    try:
        platform = Platform(Settings.from_env())
        platform.db.check()
        owner = KeepScopeOwner.from_env(platform)
        if args.command == "enroll":
            value = owner.enroll(principal_id="operator", job_id=args.job, expected_generation=args.generation,
                                 expected_attempt=args.attempt, ttl_seconds=args.ttl_seconds)
        elif args.command == "issue-fixture-input":
            value = owner.issue_fixture_input(session_id=args.session, expected_revision=args.revision, idempotency_key=args.key)
        elif args.command == "revoke-receipt":
            value = owner.revoke_receipt(args.receipt)
        else:
            value = owner.withdraw_scope(args.scope, revoke=args.command == "revoke-scope")
    except Exception as exc:
        code = exc.code if isinstance(exc, PlatformError) else "owner_unavailable"
        parser.exit(1, f"Keep owner refused: {code}\n")
    finally:
        if platform is not None:
            platform.db.engine.dispose()
    print(json.dumps(value, sort_keys=True))


if __name__ == "__main__":
    main()
