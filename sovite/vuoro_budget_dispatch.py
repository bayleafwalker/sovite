"""Private opt-in client for Vuoro Cloud's enrolled budget dispatch adjunct.

The installed proof and context resolvers own the local caller mapping and
current enrollment. The Cloud resource and budget owner recheck live authority
for every operation. This module has no enrollment or credential minting path.
"""
from __future__ import annotations

from base64 import urlsafe_b64decode
from dataclasses import asdict, dataclass, field
import hashlib
import json
import re
import ssl
import time
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from .dispatch_coordinator import DispatchUncertain

_SCHEMA = "budget-dispatch-scope/v1"
_OPERATIONS = frozenset({"budget.reservation.reserve-v1", "budget.reservation.mark-dispatched-v1",
                         "budget.reservation.operation-receipt-v1"})
_ULID = "[0-9A-HJKMNP-TV-Z]{26}"
_SCOPE_PATTERNS = {
    "enrollment_id": "[A-Za-z0-9._:-]{1,128}", "principal_id": r".{1,512}:[^:\s]+:(0|[1-9][0-9]*)",
    "workspace_id": _ULID, "repo_id": "[a-z0-9][a-z0-9._-]{0,127}", "work_item_id": "[1-9][0-9]{0,18}",
    "run_id": "run_" + _ULID, "attempt_id": "att_" + _ULID, "invocation_id": "inv_" + _ULID,
    "client_id": r"[\x21-\x7e]{1,256}", "grant_id": r"[\x21-\x7e]{1,256}",
    "lease_id": "lease_" + _ULID, "budget_id": "bud_[a-f0-9]{32}",
}
_MAX_BODY = 32768


def _require(condition):
    if not condition:
        raise DispatchUncertain("Vuoro Cloud budget dispatch context or response is unavailable")


def _matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate member")
        result[key] = value
    return result


def _reject_constant(_):
    raise ValueError("invalid JSON constant")


def _json(raw):
    return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)


@dataclass(frozen=True)
class BudgetDispatchScope:
    """The versioned, exact owner enrollment shared by Cloud and Vuoro."""
    enrollment_id: str
    principal_id: str
    workspace_id: str
    repo_id: str
    work_item_id: str
    run_id: str
    attempt_id: str
    invocation_id: str
    client_id: str
    grant_id: str
    lease_id: str
    lease_generation: int
    budget_id: str
    schema_version: str = _SCHEMA

    def document(self):
        value = asdict(self)
        _require(self.schema_version == _SCHEMA and all(_matches(value[key], pattern)
                 for key, pattern in _SCOPE_PATTERNS.items()))
        _require(int(self.work_item_id) < 2**63 and type(self.lease_generation) is int
                 and 1 <= self.lease_generation < 2**53)
        return value

    def digest(self):
        return hashlib.sha256(_canonical(self.document())).hexdigest()


@dataclass(frozen=True)
class CloudCommitmentBudgetContext:
    """Explicit Cloud resource enrollment for a local authenticated owner proof.

    ``principal_id`` and ``grant_id`` identify the local Sovite caller and
    installed execution grant. The OAuth principal/grant are separately bound
    by ``scope`` and its digest in the independently authenticated proof.
    """
    scope: BudgetDispatchScope
    principal_id: str
    grant_id: str
    fence: str
    provider: str
    route: str
    resource: str
    environment: str
    oauth_issuer: str
    access_token_key: Ed25519PublicKey = field(repr=False)
    access_token_key_id: str
    credential_ref: str
    credential_resolver: object = field(repr=False)
    ca_pem: str = field(repr=False)
    catalog_revision: str | None = None

    @property
    def budget_id(self):
        return self.scope.budget_id

    @property
    def repository_id(self):
        return self.scope.repo_id

    @property
    def work_item_id(self):
        return int(self.scope.work_item_id)

    @property
    def run_id(self):
        return self.scope.run_id

    @property
    def attempt_id(self):
        return self.scope.attempt_id

    def endpoint(self):
        _require(type(self.resource) is str and 0 < len(self.resource) <= 1024
                 and re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(/[A-Za-z0-9._~-]+)+", self.resource) is not None)
        parts = urlsplit(self.resource)
        _require(parts.hostname is not None and parts.port != 0
                 and all(part not in {".", ".."} for part in parts.path.split("/")))
        return self.resource + "/budget-dispatch/v1"

    def tls_context(self):
        _require(type(self.ca_pem) is str and 0 < len(self.ca_pem) <= 65536)
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust.minimum_version = ssl.TLSVersion.TLSv1_2
        trust.load_verify_locations(cadata=self.ca_pem)
        return trust

    def validate(self, proof):
        _require(type(self.scope) is BudgetDispatchScope)
        _require(self.scope.digest() == proof.budget_dispatch_scope_digest
                 and self.principal_id == proof.principal_id and self.fence == proof.fence
                 and self.scope.workspace_id == proof.workspace_id and self.scope.repo_id == proof.repository_id
                 and self.work_item_id == proof.work_item_id and self.scope.run_id == proof.run_id
                 and self.scope.attempt_id == proof.attempt_id and self.scope.invocation_id == proof.invocation_id
                 and self.scope.lease_id == proof.lease_id and proof.authenticated is True and proof.lease_active is True)
        _require(all(_matches(value, r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}") for value in
                     (self.principal_id, self.grant_id, self.fence, self.provider, self.route,
                      self.environment, self.access_token_key_id, self.credential_ref)))
        _require(type(self.oauth_issuer) is str and 0 < len(self.oauth_issuer) <= 1024
                 and isinstance(self.access_token_key, Ed25519PublicKey) and callable(self.credential_resolver)
                 and self.scope.principal_id.startswith(self.environment + ":"))
        _require(self.catalog_revision is None or _matches(self.catalog_revision, r"[\x21-\x7e]{1,256}"))
        self.endpoint()
        self.tls_context()
        return self

    def access_token(self):
        """Verify the installed AS key and exact resource/grant before sending.

        Cloud still authenticates the token and checks current grant/membership;
        local JWT verification is not a substitute for live owner enrollment.
        """
        try:
            token = self.credential_resolver(self.credential_ref)
            _require(type(token) is str and 0 < len(token) <= 16384
                     and _matches(token, r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"))
            header, claims, signature = token.split(".")

            def decode(part):
                return urlsafe_b64decode(part + "=" * (-len(part) % 4))

            header_doc, claims_doc = _json(decode(header)), _json(decode(claims))
            _require(type(header_doc) is dict and header_doc == {"alg": "EdDSA", "typ": "at+jwt", "kid": self.access_token_key_id}
                     and type(claims_doc) is dict)
            self.access_token_key.verify(decode(signature), (header + "." + claims).encode("ascii"))
            subject = claims_doc.get("sub")
            epoch = claims_doc.get("principal_epoch")
            now = time.time()
            _require(_matches(subject, r"[A-Za-z0-9._-]{1,512}")
                     and type(epoch) is int and 0 <= epoch < 2**53
                     and f"{self.environment}:{subject}:{epoch}" == self.scope.principal_id
                     and claims_doc.get("iss") == self.oauth_issuer and claims_doc.get("aud") == self.resource
                     and claims_doc.get("workspace_id") == self.scope.workspace_id
                     and claims_doc.get("client_id") == self.scope.client_id
                     and claims_doc.get("grant_id") == self.scope.grant_id
                     and type(claims_doc.get("scope")) is str and "vuoro:work.claim" in claims_doc["scope"].split()
                     and all(type(claims_doc.get(key)) is int for key in ("iat", "nbf", "exp"))
                     and 0 < claims_doc["iat"] <= now and 0 < claims_doc["nbf"] <= now < claims_doc["exp"] <= 253402300799
                     and type(claims_doc.get("jti")) is str and bool(claims_doc["jti"]))
            return token
        except Exception:
            # Never include credentials or decoder exceptions in diagnostics.
            raise DispatchUncertain("Vuoro Cloud resource access token is unavailable") from None


class CloudBudgetRejection(Exception):
    """Exact matched owner rejection, with only bounded protocol fields."""
    def __init__(self, status_code, code):
        super().__init__("Vuoro Cloud budget owner rejected the operation")
        self.status_code = status_code
        self.code = code


async def invoke_cloud_budget(context, operation, arguments, *, idempotency_key, repo_id):
    _require(operation in _OPERATIONS and repo_id == context.repository_id)
    request_id = str(uuid4())
    envelope = {"schema_version": "invocation/v1", "request_id": request_id, "operation": operation,
                "repo_id": repo_id, "arguments": arguments}
    if operation == "budget.reservation.operation-receipt-v1":
        _require(idempotency_key is None)
    else:
        _require(_matches(idempotency_key, r"[A-Za-z0-9._:-]{8,128}") and not idempotency_key.startswith("vk1:"))
        envelope["idempotency_key"] = idempotency_key
    if context.catalog_revision is not None:
        envelope["catalog_revision"] = context.catalog_revision
    raw = _canonical({"schema_version": "budget-dispatch-request/v1", "scope": context.scope.document(), "invocation": envelope})
    _require(len(raw) <= _MAX_BODY)
    try:
        transport = httpx.AsyncHTTPTransport(verify=context.tls_context(), proxy=None, retries=0, trust_env=False)
        async with httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False, timeout=15.0) as client:
            headers = {"Authorization": "Bearer " + context.access_token(), "X-Request-ID": request_id,
                       "Content-Type": "application/json", "Accept": "application/json", "Accept-Encoding": "identity"}
            async with client.stream("POST", context.endpoint(), content=raw, headers=headers) as response:
                _require(not (300 <= response.status_code < 400)
                         and response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json"
                         and response.headers.get("Content-Encoding", "identity").lower() == "identity")
                body = bytearray()
                async for chunk in response.aiter_raw(chunk_size=4096):
                    body.extend(chunk)
                    _require(len(body) <= _MAX_BODY)
                result = _json(body)
                status = response.status_code
    except DispatchUncertain:
        raise
    except Exception:
        raise DispatchUncertain("Vuoro Cloud budget operation outcome is ambiguous") from None
    _require(type(result) is dict and set(result) == {"schema_version", "request_id", "operation", "catalog_revision", "status", "result", "error"}
             and result["schema_version"] == "invocation-result/v1" and result["operation"] == operation
             and result["request_id"] == request_id and _matches(result["catalog_revision"], r"[\x21-\x7e]{1,256}")
             and (context.catalog_revision is None or result["catalog_revision"] == context.catalog_revision))
    if result["status"] == "accepted":
        _require(status == 200 and result["error"] is None and type(result["result"]) is dict)
        return result["result"]
    error = result["error"]
    if (result["status"] == "rejected" and 400 <= status < 500 and result["result"] is None
            and type(error) is dict and {"code", "message"} <= set(error) <= {"code", "message", "details"}
            and _matches(error["code"], r"[A-Za-z0-9_-]{1,128}") and type(error["message"]) is str):
        raise CloudBudgetRejection(status, error["code"])
    raise DispatchUncertain("Vuoro Cloud budget operation outcome is ambiguous")
