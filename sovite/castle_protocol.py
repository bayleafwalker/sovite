"""Closed private C0 Castle recipient protocol. No task or checkpoint content."""
from __future__ import annotations

import re
import secrets

from .interactive_sessions import OP_SCHEMA, SESSION_ID, _checksum, _hash, _id
from .native_permit import valid_token

PROFILE = "synthetic-c0-v1"
OPERATIONS = frozenset({"attach", "turn", "close"})
PREFIX = "/internal/castle/v1"
PERMIT_PATH = PREFIX + "/permit"
MAX_MESSAGE = 8192
MAX_TTL_MS = 2000
CAPABILITY = {"profile": PROFILE, "operations": sorted(OPERATIONS), "terminal": False,
              "inference": False, "checkpoint": False, "cold_resume": False}
IDENTITY = {"principal_id", "session_id", "binding_digest", "attempt_id"}
REQUEST_FIELDS = {"schema_version", "operation_id", "operation", "session_id", "binding_digest",
                  "attempt_id", "turn_id", "input_receipt", "request_digest", "binding",
                  "runtime_handle", "checkpoint_refs"}
ACK_FIELDS = {"schema_version", "operation_id", "session_id", "binding_digest", "attempt_id", "turn_id"}


def valid_identity(value):
    return (type(value) is dict and set(value) == IDENTITY and _id(value["principal_id"])
            and type(value["session_id"]) is str and SESSION_ID.fullmatch(value["session_id"]) is not None
            and _checksum(value["binding_digest"]) and _id(value["attempt_id"]))


def identity(operation):
    return {"principal_id": operation["binding"]["scope"]["principal_id"],
            **{k: operation[k] for k in IDENTITY - {"principal_id"}}}


def valid_operation(value):
    try:
        if (type(value) is not dict or set(value) != REQUEST_FIELDS or value["schema_version"] != OP_SCHEMA
                or type(value["operation"]) is not str or value["operation"] not in OPERATIONS
                or not all(_checksum(value[k]) for k in ("operation_id", "request_digest"))
                or (value["turn_id"] is not None and not _id(value["turn_id"]))
                or (value["runtime_handle"] is not None and not _id(value["runtime_handle"]))
                or value["checkpoint_refs"] != [] or not valid_identity(identity(value))
                or _hash(value["binding"]) != value["binding_digest"]):
            return False
        binding = value["binding"]
        if (type(binding) is not dict or set(binding) != {"job_id", "job_attempt", "grant_id", "generation",
                "input_class", "checkpoint_class", "scope", "fence_digest", "workload_id", "instance_id"}
                or binding["input_class"] != "C0" or binding["checkpoint_class"] != "C0"
                or type(binding["job_attempt"]) is not int or binding["job_attempt"] < 1
                or not all(_checksum(binding[k]) for k in ("generation", "fence_digest"))
                or not all(_id(binding[k]) for k in ("job_id", "grant_id", "workload_id", "instance_id"))):
            return False
        scope = binding["scope"]
        if (type(scope) is not dict or set(scope) != {"principal_id", "job_id", "target_id", "scope_id", "owner_id", "enrollment_revision"}
                or scope["job_id"] != binding["job_id"] or not _checksum(scope["enrollment_revision"])
                or not all(_id(scope[k]) for k in scope.keys() - {"enrollment_revision"})):
            return False
        ref = value["input_receipt"]
        return ((value["operation"] == "turn" and value["turn_id"] is not None
                 and type(ref) is dict and set(ref) == {"id", "sha256"} and _id(ref["id"]) and _checksum(ref["sha256"]))
                or (value["operation"] != "turn" and ref is None))
    except (KeyError, TypeError, ValueError, RecursionError):
        return False


def permit_body(subject, operation=None):
    return {"identity": subject, "operation_id": None if operation is None else operation["operation_id"],
            "operation_digest": None if operation is None else _hash(operation), "nonce": secrets.token_hex(16)}


def valid_permit_body(value):
    return (type(value) is dict and set(value) == {"identity", "operation_id", "operation_digest", "nonce"}
            and valid_identity(value["identity"]) and type(value["nonce"]) is str
            and re.fullmatch(r"[a-f0-9]{32}", value["nonce"]) is not None
            and ((value["operation_id"] is None and value["operation_digest"] is None)
                 or (_checksum(value["operation_id"]) and _checksum(value["operation_digest"]))))


def token_pair(recipient_token, owner_token):
    if not valid_token(recipient_token) or not valid_token(owner_token) or recipient_token == owner_token:
        raise ValueError("Castle requires two distinct dedicated credentials")
