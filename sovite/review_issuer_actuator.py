"""Independent, stepwise Work issuer for the private review enrollment handoff.

Only the installed owner scope can approve a fixed call. This process neither
issues OAuth credentials nor creates budget or dispatch proof authority.
"""
from __future__ import annotations

import argparse
import asyncio
from base64 import urlsafe_b64decode
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
import time
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from .operator_recipes import _utc
from .review_enrollment_intents import validate_intent
from .vuoro_budget_dispatch import _canonical, _json

CLIENT_ID = "sovite-budget-commissioning"
SCOPES = frozenset({"vuoro:task.create", "vuoro:evidence.record", "vuoro:work.claim"})
STEPS = ("create_task", "register_run", "claim_work")
TOOLS = frozenset((*STEPS, "heartbeat"))
PENDING_REASONS = frozenset({"owner_response_unproven", "gateway_resolution_required", "issuer_access_token_unavailable",
    "owner_observation_unavailable", "owner_observation_stale", "owner_intent_not_pending", "owner_intent_scope_mismatch",
    "issuer_scope_unavailable", "exact_call_approval_required", "owner_task_mismatch", "owner_run_receipt_unbound",
    "owner_run_receipt_mismatch", "owner_claim_mismatch", "owner_heartbeat_mismatch", "owner_lease_not_current", "owner_lease_mismatch",
    "owner_lease_basis_mismatch"})
ULID = r"[0-9A-HJKMNP-TV-Z]{26}"
HEX = r"[0-9a-f]{64}"
ITEM_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
REF = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
MAX_DOCUMENT = 65536
MAX_RESPONSE = 262144
CONFIG_SCHEMA = "sovite.review-issuer-config/v1"
JOURNAL_SCHEMA = "sovite.review-issuer-journal/v1"
SCOPE_FIELDS = {"schema_version", "environment_id", "resource", "client_id", "owner_id",
                "workspace_id", "repo_id", "expires_at", "approved_calls"}
CONFIG_FIELDS = {"schema", "environment_id", "resource", "oauth_issuer", "client_id", "owner_id",
                 "workspace_id", "repo_id", "grant_id", "principal_epoch", "scope_binding_sha256",
                 "access_token_key_id", "access_token_key_sha256", "ca_sha256", "local_review",
                 "sprint_id", "track_name", "priority", "require_review", "run_manifest",
                 "observation_max_age_seconds", "max_lease_ttl_seconds", "scope_owner_uid",
                 "observation_owner_uid"}
LOCAL_FIELDS = {"recipe_id", "caller", "grant_id", "policy_id", "target_id", "input_class"}
RUN_FIELDS = {"harness_id", "harness_build", "model_id", "recipe_id", "observed_profile"}
LEASE_FIELDS = {"lease_id", "generation", "item_id", "run_id", "principal_id", "workspace_id",
                "state", "ttl_seconds", "heartbeat_interval_seconds", "acquired_at", "heartbeat_at",
                "expires_at", "ended_at", "end_reason", "takeover_of", "superseded_by",
                "basis_item_revision", "basis_release_digest", "verification"}


class Refused(ValueError):
    """A bounded refusal without credential, response or owner payload content."""


def need(condition, reason="issuer_contract_unavailable"):
    if not condition:
        raise Refused(reason)


def matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def text(value, maximum=256):
    return type(value) is str and 0 < len(value) <= maximum and value.isprintable()


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def stamp(value):
    return _utc(value).timestamp()


def https(value):
    need(type(value) is str and re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*", value))
    parts = urlsplit(value)
    need(parts.hostname is not None and parts.port != 0 and all(part not in {".", ".."} for part in parts.path.split("/")))


def validate_config(cfg):
    need(type(cfg) is dict and set(cfg) == CONFIG_FIELDS and cfg["schema"] == CONFIG_SCHEMA)
    https(cfg["resource"])
    https(cfg["oauth_issuer"])
    need(cfg["resource"].endswith("/mcp") and cfg["client_id"] == CLIENT_ID
         and matches(cfg["environment_id"], REF) and matches(cfg["owner_id"], ULID)
         and matches(cfg["workspace_id"], ULID) and matches(cfg["grant_id"], ULID)
         and matches(cfg["repo_id"], r"[a-z0-9][a-z0-9._:/-]{0,255}")
         and integer(cfg["principal_epoch"], 0, 2**53 - 1))
    need(all(matches(cfg[name], HEX) for name in ("scope_binding_sha256", "access_token_key_sha256", "ca_sha256"))
         and matches(cfg["access_token_key_id"], REF))
    local = cfg["local_review"]
    need(type(local) is dict and set(local) == LOCAL_FIELDS and all(matches(v, REF) for v in local.values()))
    need(integer(cfg["sprint_id"], 1, 2**53 - 1) and text(cfg["track_name"], 128)
         and integer(cfg["priority"], 1, 9) and type(cfg["require_review"]) is bool
         and integer(cfg["observation_max_age_seconds"], 1, 60)
         and integer(cfg["max_lease_ttl_seconds"], 30, 3600)
         and all(integer(cfg[name], 0, 2**32 - 2) for name in ("scope_owner_uid", "observation_owner_uid")))
    run = cfg["run_manifest"]
    need(type(run) is dict and set(run) == RUN_FIELDS and all(text(run[key]) for key in RUN_FIELDS - {"observed_profile"}))
    profile = run["observed_profile"]
    need(type(profile) is dict and set(profile) == {"instruction_digest", "skill_digests"}
         and matches(profile["instruction_digest"], r"(?:sha256:)?" + HEX)
         and type(profile["skill_digests"]) is list and len(profile["skill_digests"]) <= 64)
    seen = set()
    for skill in profile["skill_digests"]:
        need(type(skill) is dict and set(skill) == {"skill_id", "digest"}
             and text(skill["skill_id"], 128) and matches(skill["digest"], r"(?:sha256:)?" + HEX)
             and skill["skill_id"] not in seen)
        seen.add(skill["skill_id"])
    need(run["recipe_id"] == local["recipe_id"])
    return cfg


def principal(cfg):
    return f"{cfg['environment_id']}:{cfg['owner_id']}:{cfg['principal_epoch']}"


def owner_binding(cfg):
    return {"repo_id": cfg["repo_id"], "workspace_id": cfg["workspace_id"], "principal_id": principal(cfg),
            "client_id": cfg["client_id"], "grant_id": cfg["grant_id"], "principal_epoch": cfg["principal_epoch"]}


def observe(cfg, value, occurrence, now):
    need(type(value) is dict and set(value) == {"schema", "observed_at", "items", "next"}
         and value["schema"] == "sovite.review-enrollment-observation/v1" and value["next"] is None
         and type(value["items"]) is list and len(value["items"]) == 1, "owner_observation_unavailable")
    observed = stamp(value["observed_at"])
    need(now - cfg["observation_max_age_seconds"] <= observed <= now, "owner_observation_stale")
    item = value["items"][0]
    need(type(item) is dict and set(item) == {"intent", "intent_digest", "state"}
         and item["state"] == "pending", "owner_intent_not_pending")
    intent = validate_intent({key: item[key] for key in ("intent", "intent_digest")})
    request = intent["request"]
    local = cfg["local_review"]
    need(request["occurrence_id"] == occurrence and request["workspace_id"] == cfg["workspace_id"]
         and request["repository_id"] == cfg["repo_id"]
         and all(request[name] == local[name] for name in ("recipe_id", "caller", "input_class"))
         and all(intent[name] == local[name] for name in ("grant_id", "policy_id", "target_id"))
         and now < stamp(intent["expires_at"]), "owner_intent_scope_mismatch")
    return item


def current_scope(cfg, document, now):
    need(type(document) is dict and set(document) == SCOPE_FIELDS and document["schema_version"] == "review-issuer-scope/v1"
         and all(document[name] == cfg[name] for name in ("environment_id", "resource", "client_id", "owner_id", "workspace_id", "repo_id"))
         and integer(document["expires_at"], 1, 253402300799) and now < document["expires_at"]
         and digest({key: document[key] for key in SCOPE_FIELDS - {"approved_calls"}}) == cfg["scope_binding_sha256"]
         and type(document["approved_calls"]) is list and len(document["approved_calls"]) <= 256,
         "issuer_scope_unavailable")
    approvals = {}
    for call in document["approved_calls"]:
        need(type(call) is dict and set(call) == {"tool", "params_sha256", "expires_at"}
             and call["tool"] in TOOLS and matches(call["params_sha256"], HEX)
             and integer(call["expires_at"], 1, document["expires_at"]), "issuer_scope_unavailable")
        key = (call["tool"], call["params_sha256"])
        need(key not in approvals, "issuer_scope_unavailable")
        approvals[key] = call["expires_at"]
    return approvals, document["expires_at"]


def approval(params, approvals, now):
    expiry = approvals.get((params["name"], digest(params)), 0)
    need(now < expiry, "exact_call_approval_required")
    return expiry


def verify_token(cfg, token, key, now):
    try:
        need(isinstance(key, Ed25519PublicKey) and type(token) is str and len(token) <= 16384
             and matches(token, r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"))
        h, c, s = token.split(".")
        decode = lambda value: urlsafe_b64decode(value + "=" * (-len(value) % 4))
        need(_json(decode(h)) == {"alg": "EdDSA", "typ": "at+jwt", "kid": cfg["access_token_key_id"]})
        key.verify(decode(s), (h + "." + c).encode("ascii"))
        claims = _json(decode(c))
        need(type(claims) is dict and set(claims) == {"iss", "aud", "sub", "client_id", "workspace_id",
             "grant_id", "scope", "principal_epoch", "iat", "nbf", "exp", "jti"})
        need(claims["iss"] == cfg["oauth_issuer"] and claims["aud"] == cfg["resource"]
             and claims["sub"] == cfg["owner_id"] and claims["client_id"] == CLIENT_ID
             and claims["workspace_id"] == cfg["workspace_id"] and claims["grant_id"] == cfg["grant_id"]
             and type(claims["principal_epoch"]) is int and claims["principal_epoch"] == cfg["principal_epoch"]
             and type(claims["scope"]) is str and claims["scope"].split() == sorted(SCOPES)
             and matches(claims["jti"], ULID)
             and all(integer(claims[name], 1, 253402300799) for name in ("iat", "nbf", "exp"))
             and claims["iat"] <= now and claims["nbf"] <= now < claims["exp"])
        return token
    except Exception:
        raise Refused("issuer_access_token_unavailable") from None


def task_description(intent_digest):
    return "Review intent sha256:" + intent_digest


def parameters(cfg, observation, steps, tool, lease=None):
    key = "review-issuer:" + digest({"intent_digest": observation["intent_digest"],
                                    "scope_binding_sha256": cfg["scope_binding_sha256"],
                                    "grant_id": cfg["grant_id"], "tool": tool})
    intent = observation["intent"]
    if tool == "create_task":
        args = {"sprint_id": cfg["sprint_id"], "track_name": cfg["track_name"], "priority": cfg["priority"],
                "require_review": cfg["require_review"], "title": "Review occurrence " + intent["request"]["occurrence_id"],
                "description": task_description(observation["intent_digest"]), "idempotency_key": key}
    elif tool == "register_run":
        args = {**cfg["run_manifest"], "idempotency_key": key}
    elif tool == "claim_work":
        args = {"item_id": steps["create_task"]["result"]["item_id"], "run_id": steps["register_run"]["result"]["run_id"],
                "idempotency_key": key}
    elif tool == "heartbeat":
        need(lease is not None)
        args = {"lease_id": lease["lease_id"], "run_id": lease["run_id"]}
    else:
        raise Refused("issuer_tool_unavailable")
    return {"name": tool, "repo_id": cfg["repo_id"], "arguments": args}


def exact_lease(cfg, value, steps, now, *, intent_digest):
    need(type(value) is dict and set(value) == LEASE_FIELDS
         and matches(value["lease_id"], "lease_" + ULID) and integer(value["generation"], 1, 2**53 - 1)
         and type(value["item_id"]) is int and value["item_id"] == steps["create_task"]["result"]["item_id"]
         and value["run_id"] == steps["register_run"]["result"]["run_id"]
         and value["principal_id"] == principal(cfg) and value["workspace_id"] == cfg["workspace_id"]
         and value["state"] == "active" and all(value[name] is None for name in ("ended_at", "end_reason", "takeover_of", "superseded_by"))
         and integer(value["ttl_seconds"], 30, cfg["max_lease_ttl_seconds"])
         and integer(value["heartbeat_interval_seconds"], 1, value["ttl_seconds"] - 1), "owner_lease_mismatch")
    # Sprintctl 0.35 pins the locked item's full release revision. A new task
    # has description version and revise count zero. Bind the exact digest-only
    # description to that owner revision.
    description_sha256 = hashlib.sha256(task_description(intent_digest).encode()).hexdigest()
    revision = value["basis_item_revision"]
    aggregate = (re.fullmatch(rf"item:({ITEM_UUID})@description:v0@sha256:{description_sha256}@revise:0", revision)
                 if type(revision) is str else None)
    need(aggregate is not None, "owner_lease_basis_mismatch")
    release = steps["create_task"]["result"].get("review_release_digest")
    if cfg["require_review"]:
        # create_task freezes the browser-outcome acceptance contract with no
        # context refs in the same new-item transaction. The canonical owner
        # release digest also binds the aggregate UUID from the lease revision.
        expected_release = digest({"aggregate_uuid": aggregate.group(1), "item_revision": revision,
            "acceptance_contract": {"verification_profile": "human-authorized", "review_protocol": "browser-outcome-v1"},
            "context_refs": []})
        need(matches(release, HEX) and release == expected_release, "owner_lease_basis_mismatch")
        verification = {"profile": "human-authorized", "requirements": ["human-authorization"], "required_checks": []}
    else:
        need(release is None, "owner_lease_basis_mismatch")
        verification = {"profile": "checked", "requirements": ["checks"], "required_checks": []}
    need(value["basis_release_digest"] == release
         and type(value["verification"]) is dict and value["verification"] == verification,
         "owner_lease_basis_mismatch")
    acquired, observed, expires = (stamp(value[name]) for name in ("acquired_at", "heartbeat_at", "expires_at"))
    need(acquired <= observed <= now + 5 and now < expires and abs(expires - observed - value["ttl_seconds"]) < 1,
         "owner_lease_not_current")
    return value


def validate_result(cfg, tool, result, steps, now, *, intent_digest, prior=None, reconcile=False):
    need(type(result) is dict, "owner_response_unproven")
    if tool == "create_task":
        fields = {"item_id"} | ({"review_release_digest"} if cfg["require_review"] else set())
        need(set(result) == fields and integer(result["item_id"], 1, 2**53 - 1)
             and (not cfg["require_review"] or matches(result["review_release_digest"], HEX)), "owner_task_mismatch")
    elif tool == "register_run":
        need(set(result) == {"run_id", "correlation_status", "receipt"} and matches(result["run_id"], "run_" + ULID)
             and result["correlation_status"] == "bound", "owner_run_receipt_unbound")
        receipt = result["receipt"]
        need(type(receipt) is dict and set(receipt) == {"schema", "repo_id", "invocation_id", "attempt_id",
             "owner_record_kind", "owner_record_id", "owner_record_digest", "owner_binding"}
             and receipt["schema"] == "sprintctl-run-invocation-receipt/v1" and receipt["repo_id"] == cfg["repo_id"]
             and matches(receipt["invocation_id"], "inv_" + ULID) and matches(receipt["attempt_id"], "att_" + ULID)
             and receipt["owner_record_kind"] == "run" and receipt["owner_record_id"] == result["run_id"]
             and matches(receipt["owner_record_digest"], HEX) and type(receipt["owner_binding"]) is dict
             and type(receipt["owner_binding"].get("principal_epoch")) is int
             and receipt["owner_binding"] == owner_binding(cfg), "owner_run_receipt_mismatch")
    elif tool == "claim_work":
        need(set(result) <= {"repo_id", "lease", "resumed", "took_over", "warnings"}
             and {"repo_id", "lease", "resumed", "took_over"} <= set(result)
             and result["repo_id"] == cfg["repo_id"] and type(result["resumed"]) is bool
             and (reconcile or result["resumed"] is False) and result["took_over"] is None
             and result.get("warnings", []) in ([], [{"code": "reclaim-observation-unavailable",
                 "message": "recording reclaim facts requires work:read and work:evidence"}]), "owner_claim_mismatch")
        exact_lease(cfg, result["lease"], steps, now, intent_digest=intent_digest)
    elif tool == "heartbeat":
        need(set(result) == {"repo_id", "lease"} and result["repo_id"] == cfg["repo_id"] and prior is not None,
             "owner_heartbeat_mismatch")
        lease = exact_lease(cfg, result["lease"], steps, now, intent_digest=intent_digest)
        need(all(lease[name] == prior[name] for name in LEASE_FIELDS - {"heartbeat_at", "expires_at"})
             and stamp(lease["heartbeat_at"]) >= stamp(prior["heartbeat_at"])
             and stamp(lease["expires_at"]) >= stamp(prior["expires_at"]), "owner_heartbeat_mismatch")
    else:
        raise Refused("issuer_tool_unavailable")
    need(len(_canonical(result)) <= MAX_DOCUMENT // 2, "owner_response_unproven")
    return result


def rpc_result(raw, request_id):
    need(len(raw) <= MAX_RESPONSE, "owner_response_unproven")
    result = _json(raw)
    need(type(result) is dict and set(result) == {"jsonrpc", "id", "result"}
         and result["jsonrpc"] == "2.0" and result["id"] == request_id, "owner_response_unproven")
    value = result["result"]
    need(type(value) is dict and value.get("resultType") == "complete" and value.get("isError") is False
         and type(value.get("structuredContent")) is dict, "owner_response_unproven")
    return value["structuredContent"]


class Gateway:
    def __init__(self, cfg, key, ca_pem, token_reader):
        need(hashlib.sha256(ca_pem).hexdigest() == cfg["ca_sha256"], "issuer_trust_pin_mismatch")
        self.cfg, self.key, self.token_reader = cfg, key, token_reader
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_verify_locations(cadata=ca_pem.decode("ascii"))

    def __call__(self, params):
        try:
            return asyncio.run(self._invoke(params))
        except Refused:
            raise
        except Exception:
            raise Refused("owner_response_unproven") from None

    async def _invoke(self, params):
        need(type(params) is dict and set(params) == {"name", "repo_id", "arguments"}
             and params["name"] in TOOLS and params["repo_id"] == self.cfg["repo_id"]
             and type(params["arguments"]) is dict)
        token = verify_token(self.cfg, self.token_reader(), self.key, time.time())
        request_id = str(uuid4())
        request = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json",
                   "Accept-Encoding": "identity", "MCP-Protocol-Version": "2026-07-28",
                   "MCP-Method": "tools/call", "MCP-Name": params["name"]}
        async with asyncio.timeout(12):
            async with httpx.AsyncClient(verify=self.tls, trust_env=False, follow_redirects=False, timeout=8.0) as client:
                async with client.stream("POST", self.cfg["resource"], content=_canonical(request), headers=headers) as response:
                    need(response.status_code in {200, 409} and response.headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/json"
                         and response.headers.get("content-encoding", "identity").lower() == "identity", "owner_response_unproven")
                    body = bytearray()
                    async for block in response.aiter_raw(chunk_size=4096):
                        body.extend(block)
                        need(len(body) <= MAX_RESPONSE, "owner_response_unproven")
                    if response.status_code == 409:
                        value = _json(bytes(body))
                        if type(value) is dict and type(value.get("error")) is dict and value["error"].get("code") == "resolution-required":
                            raise Refused("gateway_resolution_required")
                        raise Refused("owner_response_unproven")
        return rpc_result(bytes(body), request_id)


def read_file(path, uid, *, secret=False, limit=MAX_DOCUMENT):
    """Fixed owner-transferred file. Reject symlinks, writable peer files and partial reads."""
    need(isinstance(path, Path))
    need(path.is_absolute(), "issuer_file_unavailable")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and not info.st_mode & (0o077 if secret else 0o022)
             and 0 < info.st_size <= limit, "issuer_file_unavailable")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        need(len(raw) == info.st_size and (after.st_ino, after.st_mtime_ns, after.st_size) ==
             (info.st_ino, info.st_mtime_ns, info.st_size), "issuer_file_unavailable")
    return raw


class Journal:
    """One immutable occurrence key and a fsynced pending slot before every transmission."""
    def __init__(self, root, occurrence):
        need(root.is_absolute() and matches(occurrence, HEX), "issuer_journal_unavailable")
        info = root.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
             "issuer_journal_unavailable")
        self.root, self.path = root, root / (occurrence + ".json")
        self.lock_path = root / (occurrence + ".lock")

    @contextmanager
    def lock(self):
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                 "issuer_journal_unavailable")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def read(self):
        try:
            return _json(read_file(self.path, os.geteuid(), secret=True, limit=MAX_RESPONSE))
        except FileNotFoundError:
            return None

    def write(self, record):
        raw = _canonical(record)
        need(len(raw) <= MAX_RESPONSE, "issuer_journal_unavailable")
        fd, pending = tempfile.mkstemp(dir=self.root, prefix=".pending-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(pending, self.path)
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(pending):
                os.unlink(pending)


def record_time(value):
    need(type(value) in {int, float} and 0 < value < 253402300799, "issuer_journal_unavailable")
    return value


def initial_record(cfg, item):
    return {"schema": JOURNAL_SCHEMA, "config_digest": digest(cfg), "intent_digest": item["intent_digest"],
            "occurrence_id": item["intent"]["request"]["occurrence_id"], "steps": {}, "heartbeat": None, "pending": None}


def read_record(cfg, item, stored):
    expected = initial_record(cfg, item)
    if stored is None:
        return expected
    need(type(stored) is dict and set(stored) == set(expected)
         and all(stored[key] == expected[key] for key in ("schema", "config_digest", "intent_digest", "occurrence_id")),
         "issuer_journal_binding_conflict")
    steps = stored["steps"]
    need(type(steps) is dict and set(steps) == set(STEPS[:len(steps)]), "issuer_journal_unavailable")
    checked = {}
    for tool in STEPS[:len(steps)]:
        entry = steps[tool]
        need(type(entry) is dict and set(entry) == {"params_sha256", "result", "received_at", "reconciled"}
             and type(entry["reconciled"]) is bool and entry["params_sha256"] == digest(parameters(cfg, item, checked, tool)),
             "issuer_journal_unavailable")
        validate_result(cfg, tool, entry["result"], checked, record_time(entry["received_at"]),
                        intent_digest=item["intent_digest"], reconcile=entry["reconciled"])
        checked[tool] = entry
    beat = stored["heartbeat"]
    if beat is not None:
        need(len(steps) == len(STEPS) and type(beat) is dict and set(beat) == {"result", "received_at", "params_sha256", "count"}
             and integer(beat["count"], 1, 2**53 - 1), "issuer_journal_unavailable")
        prior = steps["claim_work"]["result"]["lease"]
        need(beat["params_sha256"] == digest(parameters(cfg, item, steps, "heartbeat", prior)), "issuer_journal_unavailable")
        validate_result(cfg, "heartbeat", beat["result"], steps, record_time(beat["received_at"]),
                        intent_digest=item["intent_digest"], prior=prior)
    pending = stored["pending"]
    if pending is not None:
        tool = STEPS[len(steps)] if len(steps) < len(STEPS) else "heartbeat"
        exact = parameters(cfg, item, steps, tool, latest_lease(stored))
        need(type(pending) is dict and set(pending) == {"params", "params_sha256", "started_at", "last_refusal"}
             and pending["params"] == exact and pending["params_sha256"] == digest(exact)
             and (pending["last_refusal"] is None or pending["last_refusal"] in PENDING_REASONS), "issuer_journal_unavailable")
        record_time(pending["started_at"])
    return stored


def latest_lease(record):
    beat = record["heartbeat"]
    claim = record["steps"].get("claim_work")
    return (beat or claim)["result"]["lease"] if claim is not None else None


def current_receipt(record):
    lease = latest_lease(record)
    if lease is None:
        return None
    observation = record["heartbeat"] or record["steps"]["claim_work"]
    return {"schema": "sovite.review-work-issuer-observation/v1", "intent_digest": record["intent_digest"],
            "config_digest": record["config_digest"], "occurrence_id": record["occurrence_id"],
            "work_item": record["steps"]["create_task"]["result"],
            "run_receipt": record["steps"]["register_run"]["result"]["receipt"],
            "lease": lease, "observed_at": observation["received_at"], "owner_live_recheck_required": True,
            "dispatch_authorized": False}


class Actuator:
    """A deterministic plan; one approved owner call per explicit step or reconciliation."""
    def __init__(self, config, occurrence, journal, observation_reader, scope_reader, gateway, *, clock=time.time):
        self.cfg = validate_config(config)
        need(matches(occurrence, HEX))
        self.occurrence, self.journal, self.observation_reader, self.scope_reader = occurrence, journal, observation_reader, scope_reader
        self.gateway, self.clock = gateway, clock

    def observe(self):
        return observe(self.cfg, self.observation_reader(), self.occurrence, self.clock())

    def call(self, action):
        need(action in {"plan", "step", "reconcile"})
        with self.journal.lock():
            item = self.observe()
            record = read_record(self.cfg, item, self.journal.read())
            steps = record["steps"]
            now = self.clock()
            approvals, scope_expiry = current_scope(self.cfg, self.scope_reader(), now)
            pending = record["pending"]
            need(action != "step" or pending is None, "issuer_reconciliation_required")
            need(action != "reconcile" or pending is not None, "issuer_no_pending_call")
            lease = latest_lease(record)
            tool = STEPS[len(steps)] if len(steps) < len(STEPS) else "heartbeat"
            if lease is not None:
                exact_lease(self.cfg, lease, steps, now, intent_digest=item["intent_digest"])
                if pending is None and now < stamp(lease["heartbeat_at"]) + lease["heartbeat_interval_seconds"]:
                    return {"state": "lease_observed", "receipt": current_receipt(record),
                            "heartbeat_due_at": stamp(lease["heartbeat_at"]) + lease["heartbeat_interval_seconds"]}
            params = parameters(self.cfg, item, steps, tool, lease)
            params_hash = digest(params)
            request = {"tool": tool, "params_sha256": params_hash,
                       "expires_at": min(int(now) + 60, scope_expiry, int(stamp(item["intent"]["expires_at"])))}
            need(request["expires_at"] > now, "owner_intent_expired")
            if action == "plan":
                return {"state": "reconciliation_required" if pending else "approval_required", "intent_digest": item["intent_digest"],
                        "scope_binding_sha256": self.cfg["scope_binding_sha256"], "approval": request, "params": params,
                        "approved": approvals.get((tool, params_hash), 0) > now, "receipt": current_receipt(record),
                        "last_refusal": pending["last_refusal"] if pending else None}
            approval(params, approvals, now)
            if pending is None:
                record["pending"] = {"params": params, "params_sha256": params_hash, "started_at": now, "last_refusal": None}
                self.journal.write(record)
            # Reopen both independent owner channels after pending is fsynced.
            # Any withdrawal or ambiguity leaves the same pending key durable.
            try:
                fresh = self.observe()
                need(fresh["intent_digest"] == item["intent_digest"], "owner_intent_scope_mismatch")
                now = self.clock()
                current, _ = current_scope(self.cfg, self.scope_reader(), now)
                approval(params, current, now)
                if lease is not None:
                    exact_lease(self.cfg, lease, steps, now, intent_digest=item["intent_digest"])
                result = self.gateway(params)
                received = self.clock()
                validate_result(self.cfg, tool, result, steps, received, intent_digest=item["intent_digest"],
                                prior=lease, reconcile=action == "reconcile")
            except Exception as error:
                reason = str(error) if isinstance(error, Refused) else "owner_response_unproven"
                if reason not in PENDING_REASONS:
                    reason = "owner_response_unproven"
                record["pending"]["last_refusal"] = reason
                self.journal.write(record)
                raise Refused("issuer_pending_reconciliation_required") from None
            entry = {"params_sha256": params_hash, "result": result, "received_at": received, "reconciled": action == "reconcile"}
            if tool == "heartbeat":
                entry.pop("reconciled")
                entry["count"] = (record["heartbeat"] or {}).get("count", 0) + 1
                record["heartbeat"] = entry
            else:
                steps[tool] = entry
            record["pending"] = None
            self.journal.write(record)
            return {"state": "owner_response_observed", "tool": tool, "intent_digest": item["intent_digest"],
                    "receipt": current_receipt(record)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "step", "reconcile"))
    for name in ("config", "observation", "scope", "journal-root", "access-token", "access-token-key", "ca"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--occurrence-id", required=True)
    args = parser.parse_args()
    try:
        uid = os.geteuid()
        config = validate_config(_json(read_file(args.config, 0)))
        need(uid != 0 and uid not in {config["scope_owner_uid"], config["observation_owner_uid"]},
             "independent_owner_file_authority_required")
        raw_key = read_file(args.access_token_key, 0)
        ca = read_file(args.ca, 0)
        need(hashlib.sha256(raw_key).hexdigest() == config["access_token_key_sha256"]
             and hashlib.sha256(ca).hexdigest() == config["ca_sha256"], "issuer_trust_pin_mismatch")
        key = serialization.load_pem_public_key(raw_key)
        need(isinstance(key, Ed25519PublicKey), "issuer_trust_pin_mismatch")
        def observation_reader():
            return _json(read_file(args.observation, config["observation_owner_uid"]))
        def scope_reader():
            return _json(read_file(args.scope, config["scope_owner_uid"]))
        gateway = Gateway(config, key, ca, lambda: read_file(args.access_token, uid, secret=True, limit=16384).decode("ascii").strip())
        issuer = Actuator(config, args.occurrence_id, Journal(args.journal_root, args.occurrence_id),
                          observation_reader, scope_reader, gateway)
        print(json.dumps(issuer.call(args.action), sort_keys=True))
    except Refused as error:
        parser.exit(1, str(error) + "\n")
    except Exception:
        parser.exit(1, "issuer_unavailable\n")


if __name__ == "__main__":
    main()
