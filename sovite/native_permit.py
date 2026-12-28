"""Private wire contract between worker, fixed native harness and lease owner."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from urllib.parse import urlsplit


MAX_PERMIT_MS = 3000
PROOF_HEADER = "Sovite-Attempt-Proof"
CHECK_PATH = "/internal/native/v1/check"
RUN_PATH = "/run-fenced"
PERMIT_TOKEN = "SOVITE_NATIVE_PERMIT_TOKEN"
PERMIT_SOCKET = "/recipient-permit/permit.sock"
PERMIT_SOCKET_ENV = "SOVITE_NATIVE_PERMIT_SOCKET"
PERMIT_LOCAL_TOKEN_DIGEST = "recipient_token_sha256"
CHECK_FIELDS = {"task_id": r"[A-Za-z0-9._:-]{1,64}", "proof": r"[0-9a-f]{64}",
                "body_digest": r"[0-9a-f]{64}", "nonce": r"[0-9a-f]{32}"}


def valid_check_payload(body, *, local=False):
    fields = {**CHECK_FIELDS, PERMIT_LOCAL_TOKEN_DIGEST: r"[0-9a-f]{64}"} if local else CHECK_FIELDS
    return (type(body) is dict and body.keys() == fields.keys()
            and all(type(body[key]) is str and re.fullmatch(pattern, body[key])
                    for key, pattern in fields.items()))


def valid_token(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", value) is not None


def fenced_harness(harness: dict) -> bool:
    # The remote worker receives the closed agent-http-v1 projection. Reserve
    # a distinct path so an old harness cannot silently ignore the new proof.
    if (type(harness) is not dict or harness.get("kind") != "agent-http"
            or harness.get("api_key_env") != "SOVITE_HARNESS_TOKEN"
            or type(harness.get("endpoint")) is not str):
        return False
    try:
        endpoint = urlsplit(harness["endpoint"])
        return (endpoint.path == RUN_PATH and endpoint.scheme in ("https", "http")
                and bool(endpoint.hostname) and endpoint.username is None
                and not endpoint.query and not endpoint.fragment)
    except ValueError:
        return False


def pinned_harness_urls(harness: dict) -> bool:
    """Check HTTPS and exact cancellation origin before any bearer is sent."""
    def origin(value):
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment or parsed.port == 0):
            raise ValueError("Invalid pinned harness URL")
        return parsed.scheme, parsed.hostname, parsed.port or 443

    try:
        run_origin = origin(harness["endpoint"])
        cancel = harness.get("cancel_endpoint")
        return cancel is None or (origin(cancel) == run_origin
            and (not fenced_harness(harness) or urlsplit(cancel).path == "/cancel"))
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def body_digest(body: dict) -> str:
    # Same canonicalization as db.canonical, usable by a DB-free worker.
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(data).hexdigest()


def attempt_proof(fence: str, body: dict) -> str:
    if type(fence) is not str or re.fullmatch(r"[0-9a-f]{32}", fence) is None:
        raise ValueError("Missing or invalid execution fence")
    message = b"sovite.native.run.v1\0" + bytes.fromhex(body_digest(body))
    return hmac.digest(bytes.fromhex(fence), message, "sha256").hex()
