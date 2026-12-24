"""Separate recipient-side permit credential holder, listening on one Unix socket."""

from __future__ import annotations

import os
import socket
import stat
from contextlib import contextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .hosting import bounded_json
from .native_permit import (
    CHECK_PATH,
    PERMIT_LOCAL_TOKEN_DIGEST,
    PERMIT_SOCKET,
    PERMIT_SOCKET_ENV,
    PERMIT_TOKEN,
    valid_check_payload,
)
from .native_permit_client import PermitClient
from .runtime_boundary import CONTROL_OR_STORE_ENV

MAX_LOCAL_CHECK = 640
HEADERS = {"Cache-Control": "no-store"}


def create_app(owner: PermitClient) -> FastAPI:
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )

    @app.post(CHECK_PATH)
    async def check(request: Request):
        denied = JSONResponse(
            {"code": "permit_denied"}, status_code=403, headers=HEADERS
        )
        if (
            request.url.query
            or request.headers.getlist("authorization")
            or request.headers.get("content-type", "").split(";")[0].strip().lower()
            != "application/json"
        ):
            return denied
        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > MAX_LOCAL_CHECK:
                    return denied
                raw.extend(chunk)
            body = bounded_json(bytes(raw), MAX_LOCAL_CHECK)
            if not valid_check_payload(body, local=True) or owner.matches_token_digest(
                body[PERMIT_LOCAL_TOKEN_DIGEST]
            ):
                return denied
            # The owner sees its existing exact four-field check and a fresh
            # nonce. The recipient charges the entire Unix socket/HTTPS trip
            # against the permit. No owner reply, token or proof is persisted.
            ttl = await owner.check(body["task_id"], body["body_digest"], body["proof"])
        except Exception:  # noqa: BLE001 - malformed requests and owner failures share one denial.
            return denied
        return JSONResponse({"nonce": body["nonce"], "ttl_ms": ttl}, headers=HEADERS)

    return app


@contextmanager
def listener(path: Path):
    # The relay is the only container with a writable mount on this volume.
    # Remove only a stale socket from this same UID after a container restart.
    try:
        previous = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(previous.st_mode) or previous.st_uid != os.getuid():
            raise ValueError("Native permit relay socket path is occupied")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as existing:
            existing.settimeout(0.1)
            try:
                existing.connect(str(path))
            except ConnectionRefusedError:
                pass
            except OSError:
                raise ValueError(
                    "Native permit relay socket cannot be verified"
                ) from None
            else:
                raise ValueError("Native permit relay socket is already active")
        path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        path.chmod(0o600)
        bound = path.lstat()
        server.listen(64)
        try:
            yield server
        finally:
            try:
                current = path.lstat()
                if (current.st_dev, current.st_ino) == (bound.st_dev, bound.st_ino):
                    path.unlink()
            except FileNotFoundError:
                pass


def main():
    if any(
        os.getenv(name)
        for name in (
            *CONTROL_OR_STORE_ENV,
            "SOVITE_EXECUTION_TOKEN",
            "SOVITE_HARNESS_TOKEN",
        )
    ):
        raise ValueError(
            "Native permit relay requires a dedicated check-only environment"
        )
    if os.getenv(PERMIT_SOCKET_ENV) != PERMIT_SOCKET:
        raise ValueError("Native permit relay requires the fixed local socket")
    owner = PermitClient.owner_configured(
        os.getenv("SOVITE_NATIVE_PERMIT_ORIGIN", ""),
        os.getenv(PERMIT_TOKEN, ""),
        os.getenv("SOVITE_NATIVE_PERMIT_CA", ""),
    )
    app = create_app(owner)
    config = uvicorn.Config(
        app, access_log=False, proxy_headers=False, timeout_keep_alive=1
    )
    with listener(Path(PERMIT_SOCKET)) as server:
        uvicorn.Server(config).run(sockets=[server])


if __name__ == "__main__":
    main()
