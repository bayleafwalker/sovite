"""Online native permit checks. The harness cannot renew the underlying lease."""
from __future__ import annotations

import asyncio
import os
import re
import secrets
import ssl
from urllib.parse import urlsplit

import httpx

from .adapters import RuntimeFailure
from .hosting import bounded_json
from .native_permit import (CHECK_PATH, MAX_PERMIT_MS, PERMIT_TOKEN, RUN_PATH,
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
        if not fenced_harness(harness):
            if (origin or token or ca or urlsplit(harness.get("endpoint", "")).path == RUN_PATH):
                raise ValueError("Native permit settings require the fixed fenced harness endpoint")
            return None
        if not valid_token(token) or token == harness_token:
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

    async def check(self, task_id, digest, proof):
        nonce = secrets.token_hex(16)
        payload = {"task_id": task_id, "body_digest": digest, "proof": proof, "nonce": nonce}
        headers = {"Authorization": "Bearer " + self._token, "Accept-Encoding": "identity"}
        async with httpx.AsyncClient(verify=self.verify, transport=self.transport,
                                     timeout=1.0, trust_env=False, follow_redirects=False) as client:
            async with client.stream("POST", self.url, json=payload, headers=headers) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise PermitDenied()
                data = bytearray()
                async for part in response.aiter_bytes():
                    if len(data) + len(part) > 256:
                        raise PermitDenied()
                    data.extend(part)
        reply = bounded_json(bytes(data), 256)
        if (type(reply) is not dict or set(reply) != {"nonce", "ttl_ms"} or reply["nonce"] != nonce
                or type(reply["ttl_ms"]) is not int or not 0 < reply["ttl_ms"] <= MAX_PERMIT_MS):
            raise PermitDenied()
        return reply["ttl_ms"]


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
