"""Narrow online Castle permit check over existing owner state; no mutations."""
from __future__ import annotations

import os
import secrets

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .castle_protocol import PERMIT_PATH, PROFILE, token_pair, valid_permit_body
from .hosting import bounded_json
from .native_permit import PERMIT_TOKEN


def install_routes(app, platform, settings, owner):
    owner_token = os.getenv("SOVITE_CASTLE_OWNER_TOKEN")
    recipient_token = os.getenv("SOVITE_CASTLE_RECIPIENT_TOKEN")
    if not owner_token and not recipient_token:
        return
    token_pair(recipient_token, owner_token)
    reserved = (settings.operator_token, settings.author_token, settings.activator_token,
                settings.authority_token, *settings.caller_tokens.values(), *settings.execution_tokens.values(),
                os.getenv("SOVITE_HARNESS_TOKEN"), os.getenv("SOVITE_EXECUTION_TOKEN"), os.getenv(PERMIT_TOKEN),
                *(item["token"] for item in settings.collection_credentials.values()))
    if owner_token in reserved or recipient_token in reserved:
        raise ValueError("Castle credentials require distinct private identities")
    # The control installation must compose its actual trusted scope owner and
    # the explicit recipient before an otherwise valid token can observe state.
    if (settings.hosting_envelope_path or owner.scope_resolver is None
            or getattr(owner.supervisor, "profile", None) != PROFILE
            or owner.supervisor.headers.get("Authorization") != "Bearer " + recipient_token):
        raise ValueError("Castle permits require explicit private owner composition")
    expected = ("Bearer " + owner_token).encode()

    @app.post(PERMIT_PATH, include_in_schema=False)
    async def permit(request: Request):
        headers = {"Cache-Control": "no-store"}
        denied = JSONResponse({"code": "castle_permit_denied"}, status_code=403, headers=headers)
        authorization = request.headers.getlist("authorization")
        if (len(authorization) != 1 or not secrets.compare_digest(authorization[0].encode(), expected)
                or request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json"):
            return denied
        try:
            body = bounded_json(await request.body(), 2048)
            if not valid_permit_body(body):
                return denied
            ttl = await run_in_threadpool(owner.recipient_permit, platform, body)
        except Exception:
            return denied
        if ttl <= 0:
            return denied
        return JSONResponse({"nonce": body["nonce"], "ttl_ms": ttl}, headers=headers)
