"""Private Castle transport. API callers never receive these credentials."""
from __future__ import annotations

import asyncio
import re
import ssl
from urllib.parse import urlsplit

import httpx

from .castle_protocol import (CAPABILITY, MAX_MESSAGE, MAX_TTL_MS, OPERATIONS, PERMIT_PATH, PREFIX,
                              PROFILE, permit_body, valid_identity, valid_operation)
from .hosting import bounded_json
from .native_permit import valid_token


class CastleUnavailable(Exception):
    pass


def _origin(origin):
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", origin):
        raise ValueError("Castle requires a fixed HTTPS origin")
    parsed = urlsplit(origin)
    if not parsed.hostname or parsed.port == 0:
        raise ValueError("Invalid Castle origin")
    return origin


def pinned_ca(path):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=path)
    return context


def _headers(token):
    if not valid_token(token):
        raise ValueError("Castle requires a dedicated credential")
    return {"Authorization": "Bearer " + token, "Accept-Encoding": "identity"}


def _response(response):
    if (response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity"
            or response.headers.get("content-type", "").split(";")[0] != "application/json"):
        raise CastleUnavailable()


class CastleSupervisorClient:
    """Owner-side adapter for the concrete C0 recipient; no callback dependence."""
    profile = PROFILE
    supported_operations = OPERATIONS

    def __init__(self, origin, token, *, verify, transport=None, transition_timeout=3):
        if type(transition_timeout) is not int or not 3 <= transition_timeout <= 30:
            raise ValueError("Castle transition timeout must be between 3 and 30 seconds")
        self.transition_timeout = transition_timeout
        self.origin = _origin(origin)
        self.headers = _headers(token)
        if (not isinstance(verify, ssl.SSLContext) or verify.verify_mode != ssl.CERT_REQUIRED or not verify.check_hostname):
            raise ValueError("Castle requires a pinned CA context")
        self.verify, self.transport = verify, transport

    def _post(self, path, payload):
        with httpx.Client(verify=self.verify, transport=self.transport,
                          timeout=self.transition_timeout if path == "/transition" else 3.0,
                          trust_env=False, follow_redirects=False) as client:
            with client.stream("POST", self.origin + PREFIX + path, json=payload, headers=self.headers) as response:
                _response(response)
                data = bytearray()
                for part in response.iter_bytes():
                    if len(data) + len(part) > MAX_MESSAGE:
                        raise CastleUnavailable()
                    data.extend(part)
        return bounded_json(bytes(data), MAX_MESSAGE)

    def available(self):
        try:
            return self._post("/capability", {}) == CAPABILITY
        except Exception:
            return False

    def transition(self, *, operation, authorization_check, runtime_authorization_check):
        if not valid_operation(operation) or authorization_check() is not True:
            raise CastleUnavailable()
        return self._post("/transition", operation)

    def reconcile(self, *, operation):
        if not valid_operation(operation):
            raise CastleUnavailable()
        return self._post("/reconcile", operation)

    def observe_runtime(self, subject):
        try:
            if not valid_identity(subject):
                return "unknown"
            reply = self._post("/resident", subject)
            if type(reply) is dict and set(reply) == {"status"} and reply["status"] in {"resident", "absent", "unknown"}:
                return reply["status"]
        except Exception:
            pass
        return "unknown"


class CastleOwnerPermitClient:
    """Recipient checks independently against owner state using fresh nonces."""
    def __init__(self, origin, token, *, verify, transport=None):
        self.url = _origin(origin) + PERMIT_PATH
        self.headers = _headers(token)
        if (not isinstance(verify, ssl.SSLContext) or verify.verify_mode != ssl.CERT_REQUIRED or not verify.check_hostname):
            raise ValueError("Castle requires a pinned CA context")
        self.verify, self.transport = verify, transport

    async def deadline(self, subject, operation=None, *, previous=None):
        clock = asyncio.get_running_loop().time
        started = clock()
        limit = min(started + 1.0, previous) if previous is not None else started + 1.0
        if limit <= started:
            raise CastleUnavailable()
        body = permit_body(subject, operation)
        async with asyncio.timeout_at(limit):
            async with httpx.AsyncClient(verify=self.verify, transport=self.transport, timeout=1.0,
                                         trust_env=False, follow_redirects=False) as client:
                async with client.stream("POST", self.url, json=body, headers=self.headers) as response:
                    _response(response)
                    data = bytearray()
                    async for part in response.aiter_bytes():
                        if len(data) + len(part) > 256:
                            raise CastleUnavailable()
                        data.extend(part)
        reply = bounded_json(bytes(data), 256)
        if (type(reply) is not dict or set(reply) != {"nonce", "ttl_ms"} or reply["nonce"] != body["nonce"]
                or type(reply["ttl_ms"]) is not int or not 0 < reply["ttl_ms"] <= MAX_TTL_MS):
            raise CastleUnavailable()
        until = started + reply["ttl_ms"] / 1000
        if clock() >= min(limit, until):
            raise CastleUnavailable()
        return until
