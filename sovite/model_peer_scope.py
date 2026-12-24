"""Private cross-host, reference-only reads of the current Job owner.

The inference relay and worker never receive a credential for this endpoint.
Only the independent witness listener can request a scoped owner observation.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import os
import secrets
import ssl
import time
from dataclasses import dataclass

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .model_peer_witness import (Enrollment, MAX_DOCUMENT, NONCE, SoviteJobScopeAuthorizer,
                                 WitnessUnavailable, _origin, _read, _reference, _token_hash,
                                 checksum, decode, require, valid_binding, validate_authorization)

PATH = "/internal/operator-peer/v1/job-scope"
REQUEST_SCHEMA = "sovite.operator-peer-job-scope-request/v1"
REPLY_SCHEMA = "sovite.operator-peer-job-scope-reply/v1"
OWNER_SCHEMA = "sovite.operator-peer-job-scope-owner/v1"
CLIENT_SCHEMA = "sovite.operator-peer-job-scope-client/v1"
READ_TIMEOUT = 8.0


def _hash(value):
    require(type(value) is str and NONCE.fullmatch(value) is not None)
    return value


def _request(client_id, workload_id, binding, nonce):
    require(_reference(client_id) and _reference(workload_id)
            and type(nonce) is str and NONCE.fullmatch(nonce) is not None)
    return {"schema_version": REQUEST_SCHEMA, "client_id": client_id, "workload_id": workload_id,
            "nonce": nonce, "binding": valid_binding(binding)}


@dataclass(frozen=True)
class ScopeEnrollment:
    scope: Enrollment
    relay_token_sha256: str
    witness_token_sha256: str

    def __post_init__(self):
        require(isinstance(self.scope, Enrollment))
        require(len({self.scope.token_sha256, _hash(self.relay_token_sha256),
                     _hash(self.witness_token_sha256)}) == 3)

    @classmethod
    def from_document(cls, entry):
        require(type(entry) is dict and set(entry) == {"client_id", "workload_id", "token_sha256",
                                                       "relay_token_sha256", "witness_token_sha256", "scopes"})
        require(type(entry["scopes"]) is list)
        scope = Enrollment(entry["client_id"], entry["workload_id"], entry["token_sha256"], tuple(entry["scopes"]))
        return cls(scope, entry["relay_token_sha256"], entry["witness_token_sha256"])


def _reserved_hashes(settings):
    tokens = (settings.operator_token, settings.author_token, settings.activator_token,
              settings.authority_token, *settings.caller_tokens.values(), *settings.execution_tokens.values(),
              *(entry["token"] for entry in settings.collection_credentials.values()),
              os.getenv("SOVITE_HARNESS_TOKEN"), os.getenv("SOVITE_NATIVE_PERMIT_TOKEN"),
              os.getenv("SOVITE_EXECUTION_TOKEN"))
    return {hashlib.sha256(token.encode("utf-8")).hexdigest() for token in tokens if token}


class JobScopeOwner:
    def __init__(self, *, platform, owner_id, enrollments):
        require(not platform.settings.hosting_envelope_path and _reference(owner_id))
        require(type(enrollments) is tuple and 0 < len(enrollments) <= 100)
        require(all(isinstance(entry, ScopeEnrollment) for entry in enrollments))
        self.enrollments = {entry.scope.client_id: entry for entry in enrollments}
        tokens = {entry.scope.token_sha256 for entry in enrollments}
        unrelated_tokens = {digest for entry in enrollments
                            for digest in (entry.relay_token_sha256, entry.witness_token_sha256)}
        require(len(self.enrollments) == len(tokens) == len(enrollments))
        require(not tokens & (unrelated_tokens | _reserved_hashes(platform.settings)))
        self.owner_id = owner_id
        self.authorizer = SoviteJobScopeAuthorizer(platform)

    @classmethod
    def from_file(cls, platform, path):
        try:
            config = decode(_read(path, MAX_DOCUMENT))
            require(set(config) == {"schema_version", "owner_id", "enrollments"}
                    and config["schema_version"] == OWNER_SCHEMA and type(config["enrollments"]) is list)
            return cls(platform=platform, owner_id=config["owner_id"],
                       enrollments=tuple(ScopeEnrollment.from_document(entry) for entry in config["enrollments"]))
        except Exception:
            raise WitnessUnavailable("operator peer Job scope configuration unavailable") from None

    def observe(self, request, token):
        require(type(request) is dict and set(request) == {"schema_version", "client_id", "workload_id", "nonce", "binding"})
        require(request == _request(request["client_id"], request["workload_id"], request["binding"], request["nonce"]))
        entry = self.enrollments.get(request["client_id"])
        require(entry is not None and entry.scope.workload_id == request["workload_id"]
                and hmac.compare_digest(entry.scope.token_sha256, _token_hash(token)))
        binding = request["binding"]
        require(entry.scope.admits(binding))
        authorization = self.authorizer.resolve(entry.scope, binding)
        validate_authorization(authorization, entry.scope.client_id, binding, time.time())
        return {"schema_version": REPLY_SCHEMA, "owner_id": self.owner_id, "client_id": entry.scope.client_id,
                "workload_id": entry.scope.workload_id, "nonce": request["nonce"],
                "request_digest": checksum(request), "authorization": authorization}


def install_routes(app, platform, settings):
    if not settings.operator_peer_scope_config_path:
        return
    require(settings is platform.settings and not settings.hosting_envelope_path)
    owner = JobScopeOwner.from_file(platform, settings.operator_peer_scope_config_path)
    headers = {"Cache-Control": "no-store"}

    @app.post(PATH, include_in_schema=False)
    async def read_job_scope(request: Request):
        auth = request.headers.getlist("authorization")
        denied = JSONResponse({"code": "job_scope_unavailable"}, 403, headers=headers)
        if (request.url.scheme != "https" or request.url.query or request.scope.get("raw_path") != PATH.encode("ascii")
                or len(auth) != 1 or not auth[0].startswith("Bearer ") or len(auth[0]) > 519
                or request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
            return denied
        try:
            raw = bytearray()
            async for chunk in request.stream():
                require(len(raw) + len(chunk) <= MAX_DOCUMENT)
                raw.extend(chunk)
            result = await run_in_threadpool(owner.observe, decode(bytes(raw)), auth[0][7:])
            return JSONResponse(result, headers=headers)
        except Exception:
            return denied


class RemoteScopeAuthorizer:
    """Synchronous ScopeAuthorizer for a separately enrolled witness listener."""
    def __init__(self, *, origin, owner_id, client_id, workload_id, token, ca_pem, relay_token_sha256):
        self.url = _origin(origin) + PATH
        require(all(_reference(value) for value in (owner_id, client_id, workload_id)))
        self.owner_id, self.client_id, self.workload_id = owner_id, client_id, workload_id
        self._token, self._token_sha256 = token, _token_hash(token)
        self.relay_token_sha256 = _hash(relay_token_sha256)
        require(self._token_sha256 != self.relay_token_sha256)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_verify_locations(cadata=ca_pem.decode("ascii"))

    @classmethod
    def from_file(cls, path):
        try:
            config = decode(_read(path, MAX_DOCUMENT))
            require(set(config) == {"schema_version", "origin", "owner_id", "client_id", "workload_id",
                                    "token_file", "ca_file", "relay_token_sha256"}
                    and config["schema_version"] == CLIENT_SCHEMA)
            return cls(origin=config["origin"], owner_id=config["owner_id"], client_id=config["client_id"],
                       workload_id=config["workload_id"], relay_token_sha256=config["relay_token_sha256"],
                       token=_read(config["token_file"], 1024).decode("ascii").strip(),
                       ca_pem=_read(config["ca_file"], 256 * 1024))
        except Exception:
            raise WitnessUnavailable("operator peer Job scope client unavailable") from None

    def resolve(self, enrollment, binding):
        try:
            require(isinstance(enrollment, Enrollment) and enrollment.client_id == self.client_id
                    and enrollment.workload_id == self.workload_id and enrollment.admits(binding)
                    and enrollment.token_sha256 != self._token_sha256 and enrollment.token_sha256 != self.relay_token_sha256)
            request = _request(self.client_id, self.workload_id, copy.deepcopy(binding), secrets.token_hex(32))
            started = time.time()
            deadline = time.monotonic() + READ_TIMEOUT
            timeout = httpx.Timeout(READ_TIMEOUT, connect=min(3, READ_TIMEOUT))
            with httpx.Client(verify=self.context, timeout=timeout, trust_env=False, follow_redirects=False) as client:
                with client.stream("POST", self.url, json=request, headers={"Authorization": "Bearer " + self._token,
                                                                            "Accept-Encoding": "identity"}) as reply:
                    require(reply.status_code == 200 and reply.headers.get("content-encoding", "identity") == "identity"
                            and reply.headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/json")
                    raw = bytearray()
                    for part in reply.iter_bytes():
                        require(len(raw) + len(part) <= MAX_DOCUMENT and time.monotonic() < deadline)
                        raw.extend(part)
            require(time.monotonic() < deadline)
            result = decode(bytes(raw))
            require(set(result) == {"schema_version", "owner_id", "client_id", "workload_id", "nonce", "request_digest", "authorization"}
                    and result["schema_version"] == REPLY_SCHEMA and result["owner_id"] == self.owner_id
                    and result["client_id"] == self.client_id and result["workload_id"] == self.workload_id
                    and result["nonce"] == request["nonce"]
                    and result["request_digest"] == checksum(request))
            authorization = result["authorization"]
            validate_authorization(authorization, self.client_id, binding, time.time())
            require(started - 5 <= authorization["observed_at"])
            return authorization
        except Exception:
            return None
