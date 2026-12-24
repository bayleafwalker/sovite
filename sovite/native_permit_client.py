"""Online native permit checks. The harness cannot renew the underlying lease."""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import secrets
import ssl
import stat
from urllib.parse import urlsplit

import httpx

from .adapters import RuntimeFailure
from .hosting import bounded_json
from .native_permit import (CHECK_PATH, MAX_PERMIT_MS, PERMIT_LOCAL_TOKEN_DIGEST,
                            PERMIT_SOCKET, PERMIT_SOCKET_ENV, PERMIT_TOKEN, RUN_PATH,
                            body_digest, fenced_harness, valid_token)


class PermitDenied(Exception):
    pass


class PermitClient:
    def __init__(self, origin, token, verify, *, transport=None):
        self.url = origin + CHECK_PATH
        self._token = token
        self.verify = verify
        self.transport = transport

    @classmethod
    def configured(cls, harness, harness_token):
        origin = os.environ.get("SOVITE_NATIVE_PERMIT_ORIGIN", "")
        token = os.environ.get(PERMIT_TOKEN, "")
        ca = os.environ.get("SOVITE_NATIVE_PERMIT_CA", "")
        socket_path = os.environ.get(PERMIT_SOCKET_ENV, "")
        if not fenced_harness(harness):
            if (origin or token or ca or socket_path or urlsplit(harness.get("endpoint", "")).path == RUN_PATH):
                raise ValueError("Native permit settings require the fixed fenced harness endpoint")
            return None
        if socket_path:
            if socket_path != PERMIT_SOCKET or origin or token or ca:
                raise ValueError("Fenced harness requires the fixed separate permit socket without owner credentials")
            return LocalPermitClient(socket_path, harness_token)
        if token == harness_token:
            raise ValueError("Fenced harness requires a dedicated native permit token")
        return cls.owner_configured(origin, token, ca)

    @classmethod
    def owner_configured(cls, origin, token, ca):
        if not valid_token(token):
            raise ValueError("Fenced harness requires a dedicated native permit token")
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", origin):
            raise ValueError("Fenced harness requires an HTTPS permit origin")
        parsed = urlsplit(origin)
        if not parsed.hostname or parsed.port == 0:
            raise ValueError("Invalid native permit origin")
        if not ca:
            raise ValueError("Fenced harness requires an exact owner CA pin")
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=ca)
        except (OSError, ssl.SSLError):
            raise ValueError("Fenced harness owner CA pin is unavailable") from None
        return cls(origin, token, context)

    def matches_token_digest(self, digest):
        return secrets.compare_digest(hashlib.sha256(self._token.encode()).hexdigest(), digest)

    def ready(self):
        return True

    async def check(self, task_id, digest, proof):
        payload = _check_payload(task_id, digest, proof)
        return await _request_check(self.url, payload, self.verify, self.transport,
                                    {"Authorization": "Bearer " + self._token})


def _check_payload(task_id, digest, proof):
    return {"task_id": task_id, "body_digest": digest, "proof": proof, "nonce": secrets.token_hex(16)}


async def _request_check(url, payload, verify, transport, headers):
    async with httpx.AsyncClient(verify=verify, transport=transport,
                                 timeout=1.0, trust_env=False, follow_redirects=False) as client:
        async with client.stream("POST", url, json=payload,
                                 headers={**headers, "Accept-Encoding": "identity"}) as response:
            if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                raise PermitDenied()
            data = bytearray()
            async for part in response.aiter_bytes():
                if len(data) + len(part) > 256:
                    raise PermitDenied()
                data.extend(part)
    reply = bounded_json(bytes(data), 256)
    if (type(reply) is not dict or set(reply) != {"nonce", "ttl_ms"} or reply["nonce"] != payload["nonce"]
            or type(reply["ttl_ms"]) is not int or not 0 < reply["ttl_ms"] <= MAX_PERMIT_MS):
        raise PermitDenied()
    return reply["ttl_ms"]


class LocalPermitClient:
    """Fixed pod-local Unix socket. No owner credential or owner endpoint."""

    def __init__(self, path, harness_token):
        self.path = path
        self._recipient_digest = hashlib.sha256(harness_token.encode()).hexdigest()

    def ready(self):
        try:
            return stat.S_ISSOCK(os.stat(self.path, follow_symlinks=False).st_mode)
        except OSError:
            return False

    async def check(self, task_id, digest, proof):
        if not self.ready():
            raise PermitDenied()
        payload = _check_payload(task_id, digest, proof)
        payload[PERMIT_LOCAL_TOKEN_DIGEST] = self._recipient_digest
        return await _request_check("http://native-permit" + CHECK_PATH, payload, True,
                                    httpx.AsyncHTTPTransport(uds=self.path, trust_env=False), {})


class Attempt:
    def __init__(self, client, body, proof):
        if not re.fullmatch(r"[0-9a-f]{64}", proof):
            raise PermitDenied()
        self.client = client
        self.task_id = body["task_id"]
        self.digest = body_digest(body)
        self.proof = proof
        self.until = 0.0
        self.started = False

    def current(self):
        return asyncio.get_running_loop().time() < self.until

    async def refresh(self):
        # Charge the entire trip to the permit. A delayed reply cannot revive
        # an expired running attempt, even if the owner was reachable again.
        clock = asyncio.get_running_loop().time
        start = clock()
        limit = min(start + 1.0, self.until) if self.started else start + 1.0
        if limit <= start:
            raise PermitDenied()
        try:
            async with asyncio.timeout_at(limit):
                ttl = await self.client.check(self.task_id, self.digest, self.proof)
        except Exception:
            raise PermitDenied() from None
        until = start + ttl / 1000
        if clock() >= min(limit, until):
            raise PermitDenied()
        self.until = until

    async def execute(self, runner, recipe, task):
        # Only one invocation owns the runner, under the harness semaphore.
        await self.refresh()
        self.started = True
        runner.authorization_check = self.current
        child = asyncio.create_task(runner.run_native(recipe, task, self.task_id, isolated=True))
        try:
            while not child.done():
                remaining = self.until - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise PermitDenied()
                await asyncio.wait({child}, timeout=remaining / 2)
                if not child.done():
                    await self.refresh()
            result = child.result()
            await self.refresh()  # Final disclosure is a distinct decision.
            return result
        except (PermitDenied, RuntimeFailure) as exc:
            if isinstance(exc, RuntimeFailure) and exc.code != "authorization_revoked":
                raise
            raise RuntimeFailure("external_execution_uncertain") from None
        finally:
            try:
                if not child.done():
                    child.cancel()
                draining = asyncio.gather(child, return_exceptions=True)
                interrupted = False
                while not draining.done():
                    try:
                        await asyncio.shield(draining)
                    except asyncio.CancelledError:
                        # A second shutdown/cancel must not interrupt process
                        # group cleanup or release the slot to another job.
                        interrupted = True
                if interrupted:
                    raise asyncio.CancelledError
            finally:
                runner.authorization_check = None
