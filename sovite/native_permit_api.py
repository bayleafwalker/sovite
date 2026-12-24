"""Short-lived observations of an existing native execution lease."""
import hashlib
import os
import re
import secrets
import time

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .db import Job, WorkerExecutionLease
from .hosting import bounded_json
from .lease_service import execution_owner_key
from .native_permit import (
    CHECK_PATH, MAX_PERMIT_MS, PERMIT_TOKEN, attempt_proof, body_digest, fenced_harness, valid_token,
)
from .policy import native_harness_kind
from .remote_execution import RemoteExecution


_FIELDS = {"task_id": r"[A-Za-z0-9._:-]{1,64}", "proof": r"[0-9a-f]{64}",
           "body_digest": r"[0-9a-f]{64}", "nonce": r"[0-9a-f]{32}"}
_HEADERS = {"Cache-Control": "no-store"}


def _check_owner(service, settings, check):
    # Session close rolls back the serialization lock. The harness must never
    # keep a worker alive, change a job, or issue a new execution capability.
    with service.platform.db.sessions() as session:
        service.platform.db.authority_lock(session)
        job = session.get(Job, check["task_id"], with_for_update=True)
        lease = session.get(WorkerExecutionLease, check["task_id"], with_for_update=True)
        if job is None or lease is None or job.resolved.get("repository_run") is not None:
            return 0
        service.leases._check_lease_finite(job, lease)
        service._require_started(job, lease, time.time())
        if job.lease_owner.startswith("execution:"):
            if (lease.workload_id not in settings.execution_tokens
                    or job.lease_owner != execution_owner_key(
                        workload_id=lease.workload_id, instance_id=lease.instance_id)):
                return 0
        elif (lease.workload_id != settings.execution_workload_identity
              or lease.instance_id != hashlib.sha256(job.lease_owner.encode()).hexdigest()):
            return 0

        body = {"task_id": job.id, "agent_id": job.resolved["agent"]["id"],
                "configuration_revision": job.generation, "input": {"task": job.task}}
        if (not secrets.compare_digest(check["proof"], attempt_proof(lease.fence, body))
                or not secrets.compare_digest(check["body_digest"], body_digest(body))):
            return 0
        recipe = service.leases._authorize_current(session, job, time.time())
        if (any(job.resolved.get(key) != value for key, value in recipe.items())
                or recipe["compute"]["id"] != settings.compute_id or recipe["tools"]
                or not fenced_harness(recipe["harness"])
                or native_harness_kind(recipe["harness"]) is None):
            return 0
        service.leases._agent_http_recipe(job, local_permit=not job.lease_owner.startswith("execution:"))
        expires = min(lease.lease_until, lease.execution_deadline)
    # Lock waits and authorization work must consume the available lifetime.
    return min(MAX_PERMIT_MS, int((expires - time.time()) * 1000))


def install_routes(app, platform, settings):
    token = os.getenv(PERMIT_TOKEN)
    if not token:
        return
    reserved = (settings.operator_token, settings.author_token, settings.activator_token,
                settings.authority_token, *settings.caller_tokens.values(),
                *settings.execution_tokens.values(), os.getenv("SOVITE_HARNESS_TOKEN"),
                os.getenv("SOVITE_EXECUTION_TOKEN"),
                *(item["token"] for item in settings.collection_credentials.values()))
    if not valid_token(token) or token in reserved:
        raise ValueError("SOVITE_NATIVE_PERMIT_TOKEN requires a dedicated, valid credential")
    expected = ("Bearer " + token).encode()
    service = RemoteExecution(platform)

    @app.post(CHECK_PATH, include_in_schema=False)
    async def check(request: Request):
        denied = JSONResponse({"code": "permit_denied"}, status_code=403, headers=_HEADERS)
        authorization = request.headers.getlist("authorization")
        if (len(authorization) != 1 or not secrets.compare_digest(authorization[0].encode(), expected)
                or request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json"):
            return denied
        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 512:
                    return denied
                raw.extend(chunk)
            body = bounded_json(bytes(raw), 512)
            if (type(body) is not dict or body.keys() != _FIELDS.keys()
                    or any(type(body[k]) is not str or not re.fullmatch(pattern, body[k])
                           for k, pattern in _FIELDS.items())):
                return denied
            ttl = await run_in_threadpool(_check_owner, service, settings, body)
        except Exception:
            # Do not project malformed input, job existence, or owner failures.
            return denied
        if ttl <= 0:
            return denied
        return JSONResponse({"nonce": body["nonce"], "ttl_ms": ttl}, headers=_HEADERS)
