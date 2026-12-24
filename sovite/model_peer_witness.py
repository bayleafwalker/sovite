"""Independent, signed operator-peer witness transport.

No network service or resolver is installed by default. The private owner
service is composed separately from the inference relay and Sovite public API.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import json
import re
import secrets
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Protocol
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .model_peer import (DIGEST, REFERENCE, OWNER_ASSURANCE, PROTOCOL, WITNESS_SCHEMA, WITNESS_SECONDS,
                         PeerIdentityError, witness_binding, witness_identity)

PATH = "/internal/operator-peer/v1/witness"
REQUEST_SCHEMA = "sovite.operator-peer-witness-request/v1"
REPLY_SCHEMA = "sovite.operator-peer-witness-reply/v1"
AUTH_SCHEMA = "sovite.operator-peer-scope/v1"
CLIENT_SCHEMA = "sovite.operator-peer-witness-client/v1"
MAX_DOCUMENT = 16 * 1024
NONCE = re.compile(r"[a-f0-9]{64}")
SIGNATURE = re.compile(r"[a-f0-9]{128}")
BINDING_FIELDS = {"job_id", "generation", "grant_id", "input_class", "grant_input_class", "context_class",
                  "compute_id", "destination_id", "destination_clearance", "model_id", "model", "endpoint",
                  "artifact_sha256", "tls_anchor_sha256", "fence_sha256"}
DYNAMIC_FIELDS = {"job_id", "fence_sha256"}
AUTH_FIELDS = {"schema_version", "client_id", "binding_digest", "observed_at", "expires_at"}
OBSERVATION_FIELDS = {"runtime_id", "runtime_epoch", "runtime_image_digest", "runtime_config_digest",
                      "artifact_sha256", "read_only_model_mount", "observed_at", "evidence_sha256"}


class WitnessUnavailable(ValueError):
    """Fixed local diagnostic. Never includes request, token or process data."""


def require(condition):
    if not condition:
        raise WitnessUnavailable("operator peer witness unavailable")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def checksum(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def _reference(value):
    return type(value) is str and REFERENCE.fullmatch(value) is not None


def _digest(value):
    return type(value) is str and DIGEST.fullmatch(value) is not None


def _time_value(value):
    return type(value) in (int, float) and 0 < value <= 253402300799


def _object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def _invalid_constant(value):
    raise WitnessUnavailable("operator peer witness unavailable")


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT)
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError, UnicodeError):
        raise WitnessUnavailable("operator peer witness unavailable") from None
    require(type(result) is dict)
    return result


def valid_binding(binding):
    require(type(binding) is dict and set(binding) == BINDING_FIELDS)
    ids = {"job_id", "grant_id", "input_class", "grant_input_class", "context_class", "compute_id",
           "destination_id", "destination_clearance", "model_id"}
    require(all(_reference(binding[key]) for key in ids) and len(binding["job_id"]) <= 64)
    require(all(_digest(binding[key]) for key in ("generation", "tls_anchor_sha256", "fence_sha256")))
    require(type(binding["artifact_sha256"]) is str and NONCE.fullmatch(binding["artifact_sha256"]) is not None)
    require(type(binding["model"]) is str and 0 < len(binding["model"]) <= 512 and binding["model"].isprintable()
            and binding["model"] == binding["model"].strip())
    require(type(binding["endpoint"]) is str and binding["endpoint"].endswith("/v1"))
    _origin(binding["endpoint"].removesuffix("/v1"))
    return binding


def static_scope(binding):
    return {key: value for key, value in valid_binding(binding).items() if key not in DYNAMIC_FIELDS}


def _token_hash(token):
    require(type(token) is str and re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", token) is not None)
    return hashlib.sha256(token.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Enrollment:
    client_id: str
    workload_id: str
    token_sha256: str
    scopes: tuple[dict, ...]

    def __post_init__(self):
        require(_reference(self.client_id) and _reference(self.workload_id))
        require(type(self.token_sha256) is str and NONCE.fullmatch(self.token_sha256) is not None)
        require(type(self.scopes) is tuple and 0 < len(self.scopes) <= 100)
        for scope in self.scopes:
            require(type(scope) is dict and set(scope) == BINDING_FIELDS - DYNAMIC_FIELDS)
            valid_binding({**scope, "job_id": "enrollment", "fence_sha256": "sha256:" + "0" * 64})

    def admits(self, binding):
        return static_scope(binding) in self.scopes


class ScopeAuthorizer(Protocol):
    """An authenticated, current Job-owner read. Never a client claim."""
    def resolve(self, enrollment: Enrollment, binding: dict) -> dict | None: ...


class RuntimeObserver(Protocol):
    """Independent host runtime and artifact observation; no engine start."""
    def observe(self, binding: dict) -> dict: ...


def validate_authorization(authorization, client_id, binding, now):
    require(type(authorization) is dict and set(authorization) == AUTH_FIELDS
            and authorization["schema_version"] == AUTH_SCHEMA and authorization["client_id"] == client_id
            and authorization["binding_digest"] == checksum(binding)
            and _time_value(authorization["observed_at"]) and _time_value(authorization["expires_at"])
            and authorization["observed_at"] <= now < authorization["expires_at"]
            and 0 < authorization["expires_at"] - authorization["observed_at"] <= WITNESS_SECONDS)


class SoviteJobScopeAuthorizer:
    """Read exact owner Job/lease state under the existing authority lock.

    This is composed at the trusted Job owner. A remote host must obtain this
    read through an independently authenticated owner interface; it must not
    acquire general control database credentials.
    """
    def __init__(self, platform):
        self.platform = platform

    def resolve(self, enrollment, binding):
        from .db import Job, WorkerExecutionLease
        from .lease_service import execution_owner_key
        from .remote_execution import RemoteExecution

        try:
            require(not self.platform.settings.hosting_envelope_path and enrollment.admits(binding))
            with self.platform.db.sessions.begin() as session:
                self.platform.db.authority_lock(session)
                job = session.get(Job, binding["job_id"], with_for_update=True)
                lease = session.get(WorkerExecutionLease, binding["job_id"], with_for_update=True)
                require(job is not None and lease is not None and lease.workload_id == enrollment.workload_id)
                service = RemoteExecution(self.platform)
                service.leases._check_lease_finite(job, lease)
                service._require_started(job, lease, time.time())
                if job.lease_owner.startswith("execution:"):
                    require(lease.workload_id in self.platform.settings.execution_tokens and job.lease_owner == execution_owner_key(workload_id=lease.workload_id, instance_id=lease.instance_id))
                else:
                    require(lease.workload_id == self.platform.settings.execution_workload_identity
                            and lease.instance_id == hashlib.sha256(job.lease_owner.encode()).hexdigest())
                recipe = service.leases._authorize_current(session, job, time.time())
                require(recipe["model"].get("identity_protocol") == PROTOCOL and recipe["mode"] == "enforced"
                        and all(job.resolved.get(key) == value for key, value in recipe.items())
                        and recipe["compute"]["id"] == self.platform.settings.compute_id)
                destination = next(item for item in recipe["destinations"] if item["id"] == recipe["model"]["destination"])
                expected = witness_binding(recipe, destination, job.id, lease.fence, binding["tls_anchor_sha256"])
                require(expected == binding)
                now = time.time()
                service._require_started(job, lease, now)
                return {"schema_version": AUTH_SCHEMA, "client_id": enrollment.client_id,
                        "binding_digest": checksum(binding), "observed_at": now,
                        "expires_at": min(lease.lease_until, lease.execution_deadline, now + WITNESS_SECONDS)}
        except Exception:
            return None


def _request(client_id, binding, nonce):
    require(_reference(client_id) and type(nonce) is str and NONCE.fullmatch(nonce) is not None)
    return {"schema_version": REQUEST_SCHEMA, "client_id": client_id, "nonce": nonce, "binding": valid_binding(binding)}


def _signed(reply):
    return b"sovite.operator-peer-witness-reply/v1\0" + canonical(reply)


class WitnessOwner:
    """Sign only observations jointly admitted by enrollment, Job owner and host."""
    def __init__(self, *, owner_id: str, signing_key: Ed25519PrivateKey, enrollments: tuple[Enrollment, ...],
                 authorizer: ScopeAuthorizer, observer: RuntimeObserver):
        require(_reference(owner_id) and isinstance(signing_key, Ed25519PrivateKey)
                and type(enrollments) is tuple and 0 < len(enrollments) <= 100)
        self.owner_id, self.key = owner_id, signing_key
        self.enrollments = {entry.client_id: entry for entry in enrollments}
        require(len(self.enrollments) == len(enrollments) and len({entry.token_sha256 for entry in enrollments}) == len(enrollments))
        require(authorizer is not None and observer is not None)
        self.authorizer, self.observer = authorizer, observer
        self.lock = Lock()

    def observe(self, request, token):
        require(type(request) is dict and set(request) == {"schema_version", "client_id", "nonce", "binding"})
        expected = _request(request["client_id"], request["binding"], request["nonce"])
        require(request == expected)
        enrollment = self.enrollments.get(request["client_id"])
        require(enrollment is not None and hmac.compare_digest(enrollment.token_sha256, _token_hash(token)))
        binding = request["binding"]
        require(enrollment.admits(binding))
        # Full artifact hashing is expensive. Refuse concurrent work rather
        # than queueing an unbounded host workload or using stale cache entries.
        require(self.lock.acquire(blocking=False))
        try:
            first = self.authorizer.resolve(enrollment, copy.deepcopy(binding))
            validate_authorization(first, enrollment.client_id, binding, time.time())
            runtime = self.observer.observe(copy.deepcopy(binding))
            require(type(runtime) is dict and set(runtime) == OBSERVATION_FIELDS)
            authorization = self.authorizer.resolve(enrollment, copy.deepcopy(binding))
            now = time.time()
            validate_authorization(authorization, enrollment.client_id, binding, now)
            require(_time_value(runtime["observed_at"]) and first["observed_at"] <= runtime["observed_at"] <= now
                    and now - runtime["observed_at"] < WITNESS_SECONDS)
            witness = {"schema_version": WITNESS_SCHEMA, "binding": binding, "assurance": OWNER_ASSURANCE,
                       "owner_id": self.owner_id, **runtime,
                       "expires_at": min(runtime["observed_at"] + WITNESS_SECONDS, authorization["expires_at"])}
            witness_identity(binding, witness, now)
            reply = {"schema_version": REPLY_SCHEMA, "client_id": request["client_id"], "nonce": request["nonce"],
                     "request_digest": checksum(request), "authorization": authorization, "witness": witness}
            return {**reply, "signature": self.key.sign(_signed(reply)).hex()}
        finally:
            self.lock.release()


def create_witness_app(owner: WitnessOwner):
    """Mount only on an enrolled TLS-only private owner listener."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    headers = {"Cache-Control": "no-store"}

    @app.post(PATH, include_in_schema=False)
    async def witness(request: Request):
        auth = request.headers.getlist("authorization")
        if (request.url.scheme != "https" or request.url.query or request.scope.get("raw_path") != PATH.encode("ascii")
                or len(auth) != 1 or not auth[0].startswith("Bearer ") or len(auth[0]) > 519
                or request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
            return JSONResponse({"code": "witness_unavailable"}, 403, headers=headers)
        try:
            raw = bytearray()
            async for chunk in request.stream():
                require(len(raw) + len(chunk) <= MAX_DOCUMENT)
                raw.extend(chunk)
            result = await run_in_threadpool(owner.observe, decode(bytes(raw)), auth[0][7:])
            return JSONResponse(result, headers=headers)
        except Exception:
            return JSONResponse({"code": "witness_unavailable"}, 403, headers=headers)

    return app


def _read(path, maximum):
    require(type(path) is str and Path(path).is_absolute())
    with Path(path).open("rb") as file:
        value = file.read(maximum + 1)
    require(0 < len(value) <= maximum)
    return value


def _origin(value):
    require(type(value) is str and len(value) <= 512 and not any(ord(ch) < 33 or ord(ch) > 126 for ch in value))
    parsed = urlsplit(value)
    host = parsed.hostname
    require(parsed.scheme == "https" and host and parsed.username is None and parsed.password is None and parsed.port != 0)
    authority = f"[{host}]" if ":" in host else host
    if parsed.port is not None:
        authority += f":{parsed.port}"
    require(value == "https://" + authority)
    return value


class SignedWitnessResolver:
    """Authenticated exact-scope resolver compatible with AdapterRunner."""
    def __init__(self, *, origin: str, client_id: str, owner_id: str, token: str,
                 ca_pem: bytes, public_key: Ed25519PublicKey, timeout_seconds=110):
        self.url = _origin(origin) + PATH
        require(_reference(client_id) and _reference(owner_id) and isinstance(public_key, Ed25519PublicKey)
                and type(timeout_seconds) in (int, float) and 0 < timeout_seconds <= WITNESS_SECONDS)
        _token_hash(token)
        self.client_id, self.owner_id, self.key, self._token = client_id, owner_id, public_key, token
        self.timeout = timeout_seconds
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_verify_locations(cadata=ca_pem.decode("ascii"))

    @classmethod
    def from_file(cls, path):
        try:
            config = decode(_read(path, MAX_DOCUMENT))
            require(set(config) == {"schema_version", "origin", "client_id", "owner_id", "token_file", "ca_file", "signing_public_key_file"}
                    and config["schema_version"] == CLIENT_SCHEMA)
            return cls(origin=config["origin"], client_id=config["client_id"], owner_id=config["owner_id"],
                       token=_read(config["token_file"], 1024).decode("ascii").strip(), ca_pem=_read(config["ca_file"], 256 * 1024),
                       public_key=serialization.load_pem_public_key(_read(config["signing_public_key_file"], 8192)))
        except Exception:
            raise WitnessUnavailable("operator peer witness configuration unavailable") from None

    def require_distinct_peer_token(self, peer_token: str):
        require(type(peer_token) is str and not hmac.compare_digest(self._token.encode("ascii"), peer_token.encode("utf-8")))

    async def resolve(self, binding):
        try:
            request = _request(self.client_id, copy.deepcopy(binding), secrets.token_hex(32))
            started = time.time()
            async with asyncio.timeout(self.timeout):
                timeout = httpx.Timeout(self.timeout, connect=min(5, self.timeout))
                async with httpx.AsyncClient(verify=self.context, timeout=timeout, trust_env=False, follow_redirects=False) as client:
                    async with client.stream("POST", self.url, json=request, headers={"Authorization": "Bearer " + self._token,
                                                                                     "Accept-Encoding": "identity"}) as reply:
                        require(reply.status_code == 200 and reply.headers.get("content-encoding", "identity") == "identity"
                                and reply.headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/json")
                        raw = bytearray()
                        async for part in reply.aiter_bytes():
                            require(len(raw) + len(part) <= MAX_DOCUMENT)
                            raw.extend(part)
            result = decode(bytes(raw))
            require(set(result) == {"schema_version", "client_id", "nonce", "request_digest", "authorization", "witness", "signature"})
            signature = result.pop("signature")
            require(type(signature) is str and SIGNATURE.fullmatch(signature) is not None)
            self.key.verify(bytes.fromhex(signature), _signed(result))
            require(result["schema_version"] == REPLY_SCHEMA and result["client_id"] == self.client_id
                    and result["nonce"] == request["nonce"] and result["request_digest"] == checksum(request))
            now = time.time()
            authorization, witness = result["authorization"], result["witness"]
            validate_authorization(authorization, self.client_id, binding, now)
            witness_identity(binding, witness, now)
            require(witness["owner_id"] == self.owner_id and started - 5 <= witness["observed_at"]
                    <= authorization["observed_at"] and witness["expires_at"] <= authorization["expires_at"])
            return witness
        except Exception:
            # Never include transport headers, body, signature or token in logs.
            raise WitnessUnavailable("operator peer witness unavailable") from None
