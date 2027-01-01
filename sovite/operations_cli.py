"""Remote operations console client using the same authenticated owner API as the UI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from .control_client import ControlError, _client, role_token, target_from_env
from .hosting import bounded_json

MAX_BODY = 256 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}")
OWNER_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
WAIT_TIMEOUT = 4
WAIT_UNCERTAIN = 5


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    description: str
    request: bool = False
    limit: int | None = None
    status: int = 200


OPERATIONS = {
    "overview": Operation("GET", "/api/overview", "Read installation generation, health and counts"),
    "catalog": Operation("GET", "/api/catalog", "Read the installed model, harness and target catalog"),
    "grants": Operation("GET", "/api/grants", "Read installed grants and their current inhibits"),
    "deployments": Operation("GET", "/api/deployments", "Read configuration deployment history"),
    "receipts": Operation("GET", "/api/receipts", "List receipt state and related jobs", limit=500),
    "audit": Operation("GET", "/api/audit", "Read owner audit history and verification", limit=1000),
    "jobs": Operation("GET", "/api/jobs", "List recent jobs", limit=500),
    "job": Operation("GET", "/api/jobs/{id}", "Read one job and its attempt history"),
    "job-cancel": Operation("POST", "/api/jobs/{id}/cancel", "Request cancellation of an exact job"),
    "recipes": Operation("GET", "/api/operator-recipes", "List installed recipes and their occurrences"),
    "recipe-preview": Operation("POST", "/api/operator-recipes/validate", "Preview a recipe definition", request=True),
    "recipe-run": Operation("POST", "/api/operator-recipes/{id}/occurrences", "Admit an exact recipe occurrence", request=True, status=201),
    "recipe-pause": Operation("POST", "/api/operator-recipes/{id}/pause", "Pause the exact recipe revision", request=True),
    "recipe-resume": Operation("POST", "/api/operator-recipes/{id}/resume", "Resume the exact recipe revision", request=True),
    "route-policies": Operation("GET", "/api/route-policies", "List saved route policies", limit=100),
    "route-policy": Operation("GET", "/api/route-policies/{id}", "Read a saved route policy"),
    "route-policy-revision": Operation("GET", "/api/route-policies/{id}/revisions/{revision}", "Read one exact historical route policy revision"),
    "route-policy-history": Operation("GET", "/api/route-policies/{id}/revisions", "List route policy revisions", limit=100),
    "route-policy-save": Operation("PUT", "/api/route-policies/{id}", "Compare and save a route policy revision", request=True),
    "route-preview": Operation("POST", "/api/route-policy/preview", "Preview an unsaved route policy", request=True),
    "route-policy-preview": Operation("POST", "/api/route-policies/{id}/preview", "Preview a saved route policy revision", request=True),
    "sessions": Operation("GET", "/api/interactive-sessions", "List managed sessions", limit=100),
    "session-capability": Operation("GET", "/api/interactive-sessions/capability", "Inspect available session capabilities and direct occurrence"),
    "session": Operation("GET", "/api/interactive-sessions/{id}", "Read exact managed session state"),
    "session-open": Operation("POST", "/api/interactive-sessions", "Open on an existing authorized job", request=True),
    "session-start": Operation("POST", "/api/interactive-sessions/direct-c0", "Start a fixed synthetic direct C0 session", request=True),
    "session-resume-start": Operation("POST", "/api/interactive-sessions/direct-c0/resume", "Resume an existing direct C0 admission", request=True),
    "session-input": Operation("POST", "/api/interactive-sessions/{id}/fixture-input", "Issue an owner-controlled synthetic input receipt", request=True),
    "session-transition": Operation("POST", "/api/interactive-sessions/{id}/transition", "Perform a revision-bound session operation", request=True),
    "session-reconcile": Operation("POST", "/api/interactive-sessions/{id}/reconcile", "Reconcile one previously admitted operation", request=True),
}


def add_parser(commands):
    command = commands.add_parser("ops", help="Operate a remote HTTPS owner console",
                                  description="Read or change the same authorized owner state as the web console.")
    actions = command.add_subparsers(dest="ops_action", required=True, metavar="ACTION")
    submit = actions.add_parser("submit", help="Submit an ad-hoc job", description="Submit an ad-hoc job using the operator grant.")
    submit.add_argument("--grant", required=True, metavar="GRANT", help="Installed grant identifier")
    input_source = submit.add_mutually_exclusive_group(required=True)
    input_source.add_argument("--input", metavar="TEXT", help="Job input (use - to read standard input)")
    input_source.add_argument("--input-file", type=Path, metavar="FILE", help="Read job input from FILE")
    input_source.add_argument("--stdin", action="store_true", help="Read job input from standard input")
    submit.add_argument("--input-class", metavar="CLASS", help="Declared input class")
    submit.add_argument("--idempotency-key", required=True, metavar="KEY", help="Stable key for retry-safe submission")
    submit.add_argument("--json", action="store_true", help="Print the complete job projection")
    wait = actions.add_parser("wait", help="Wait for a job to reach a terminal state", description="Wait for a job to reach a terminal state or until the timeout.")
    wait.add_argument("identity", metavar="ID")
    wait.add_argument("--timeout", type=timeout_value, default=300.0, metavar="SECONDS", help="Maximum wait (default: 300 seconds)")
    result = actions.add_parser("result", help="Read and verify a completed job artifact", description="Read a completed job artifact after checking its recorded SHA-256.")
    result.add_argument("identity", metavar="ID")
    result.add_argument("--output", type=Path, metavar="FILE", help="Write the artifact to FILE instead of stdout")
    result.add_argument("--overwrite", "--force", action="store_true", help="Replace an existing --output file")
    for name, operation in OPERATIONS.items():
        action = actions.add_parser(name, help=operation.description, description=operation.description)
        if "{id}" in operation.path:
            action.add_argument("identity", metavar="ID")
        if "{revision}" in operation.path:
            action.add_argument("revision", metavar="SHA256")
        if operation.request:
            action.add_argument("--request", required=True, type=Path, metavar="JSON",
                                help="Exact owner API request document, including revision and idempotency fields")
        if operation.limit is not None:
            action.add_argument("--limit", type=int, default=min(100, operation.limit), metavar="N")
        if name == "route-policies":
            action.add_argument("--after", metavar="ID")
        if name == "route-policy-history":
            action.add_argument("--from-revision", metavar="SHA256")


def timeout_value(value):
    try:
        result = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("timeout must be a finite non-negative number") from None
    if not (result >= 0 and result != float("inf")):
        raise argparse.ArgumentTypeError("timeout must be a finite non-negative number")
    return result


def _owner_code(response, token):
    try:
        detail = read_response(response).get("detail")
        value = detail.get("code") if isinstance(detail, dict) else None
        # An owner that echoes the bearer value must not get it printed.
        if isinstance(value, str) and OWNER_CODE.fullmatch(value) and value != token:
            return value
    except ControlError:
        pass
    return None


def _send(*, method, path, token, target, transport, body=None, status=200, reader=None, params=None):
    reader = read_response if reader is None else reader
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json", "Accept-Encoding": "identity"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        with _client(verify=target.verify, transport=transport) as client:
            with client.stream(method, target.origin + path, params=params, headers=headers, content=body) as response:
                if response.status_code != status:
                    code = _owner_code(response, token)
                    suffix = f" ({code})" if code else ""
                    refusal = ControlError(f"Owner returned HTTP {response.status_code}{suffix}")
                    refusal.status = response.status_code
                    raise refusal
                try:
                    return reader(response)
                except ControlError:
                    if method != "GET":
                        raise ControlError("Operation response could not be verified. Inspect owner state before repeating the same request.") from None
                    raise
    except (httpx.HTTPError, OSError):
        if method != "GET":
            raise ControlError("Operation outcome is unconfirmed. Inspect owner state before repeating the same request.") from None
        raise ControlError("Owner read did not complete") from None


def _submit(args, env, transport):
    if not 1 <= len(args.grant) <= 96 or CONTROL.search(args.grant):
        raise ControlError("Submit grant must contain between 1 and 96 characters")
    if not 1 <= len(args.idempotency_key) <= 160 or CONTROL.search(args.idempotency_key):
        raise ControlError("Submit idempotency key must contain between 1 and 160 characters")
    if args.input == "-" or args.stdin:
        try:
            value = sys.stdin.read(65537)
        except (OSError, UnicodeError):
            raise ControlError("Submit input could not be read from standard input") from None
    elif args.input is not None:
        value = args.input
    else:
        try:
            # Regular files only, and no more than the limit plus one character:
            # a device or a pipe must not block or fill memory.
            if not args.input_file.is_file():
                raise OSError("not a regular file")
            with args.input_file.open(encoding="utf-8") as source:
                value = source.read(65537)
        except (OSError, UnicodeError):
            raise ControlError("Submit input file could not be read") from None
    if not 1 <= len(value) <= 65536:
        raise ControlError("Submit input must contain between 1 and 65536 characters")
    if args.input_class is not None and (not 1 <= len(args.input_class) <= 96 or CONTROL.search(args.input_class)):
        raise ControlError("Submit input class must contain between 1 and 96 characters")
    body = {"grant_id": args.grant, "task": value, "idempotency_key": args.idempotency_key}
    if args.input_class is not None:
        body["input_class"] = args.input_class
    encoded = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if len(encoded) > MAX_BODY:
        raise ControlError("Submit request exceeds the 256 KiB limit")
    target = target_from_env(env)
    token = role_token(env, "SOVITE_OPERATOR_TOKEN")
    return _send(method="POST", path="/api/jobs", token=token, target=target,
                         transport=transport, body=encoded, status=201)


def _job_reader(args, env, transport):
    """Check local configuration once and return a GET bound to one exact job."""
    path = "/api/jobs/" + identifier(args.identity)
    target = target_from_env(env)
    token = role_token(env, "SOVITE_OPERATOR_TOKEN")

    def read(suffix="", reader=None):
        return _send(method="GET", path=path + suffix, token=token, target=target,
                     transport=transport, reader=reader)

    return read


def wait_exit_code(job):
    status = job.get("status")
    if status == "completed":
        return 0
    if status == "blocked" or (status == "failed" and "uncertain" in (job.get("error_code") or "").lower()):
        return 3
    if status in {"failed", "cancelled"}:
        return 1
    if status == "indeterminate":
        return WAIT_UNCERTAIN
    return WAIT_TIMEOUT


PERMANENT_REFUSALS = frozenset({401, 403, 404})


def _wait(args, env, transport):
    # Invalid local configuration cannot recover, so it is refused before polling.
    read = _job_reader(args, env, transport)
    deadline = time.monotonic() + args.timeout
    last_error = None
    while True:
        try:
            job = read()
            last_error = None
        except ControlError as error:
            job = None
            last_error = error
            # Waiting cannot cure a refused token or an unknown job.
            if getattr(error, "status", None) in PERMANENT_REFUSALS:
                return {"status": "indeterminate", "error": str(error)}
        now = time.monotonic()
        if job is not None and job.get("status") in {"completed", "failed", "cancelled", "blocked"}:
            return job
        if now >= deadline:
            if last_error is not None:
                return {"status": "indeterminate", "error": str(last_error)}
            return {**job, "status": "timeout"}
        time.sleep(min(1.0, max(0.0, deadline - now)))


def _result(args, env, transport):
    read = _job_reader(args, env, transport)
    job = read()
    if job.get("status") != "completed" or not job.get("artifact_available"):
        raise ControlError("The job has no completed artifact")
    expected = job.get("artifact_sha256")
    if not isinstance(expected, str) or re.fullmatch(r"[a-f0-9]{64}", expected) is None:
        raise ControlError("The job has no valid recorded artifact SHA-256")
    body = read("/artifact", reader=read_bytes)
    if hashlib.sha256(body).hexdigest() != expected:
        raise ControlError("Artifact SHA-256 does not match the recorded digest")
    return body


def identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ControlError("Operation requires a valid owner identifier")
    return value


def request_body(path):
    try:
        with path.open("rb") as stream:
            value = bounded_json(stream.read(MAX_BODY + 1), MAX_BODY)
        if not isinstance(value, dict):
            raise ValueError("request shape")
        body = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        if len(body) > MAX_BODY:
            raise ValueError("request size")
        return body
    except (OSError, ValueError, RecursionError, UnicodeError):
        raise ControlError("Request must be a readable, bounded JSON object with unique keys") from None


def read_bytes(response):
    encoding = (response.headers.get("content-encoding") or "").strip().lower()
    if encoding not in {"", "identity"}:
        raise ControlError("Owner response uses an unsupported content encoding")
    declared = response.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_RESPONSE:
        raise ControlError("Owner response exceeds the 2 MiB limit")
    data = bytearray()
    for chunk in response.iter_bytes():
        data.extend(chunk)
        if len(data) > MAX_RESPONSE:
            raise ControlError("Owner response exceeds the 2 MiB limit")
    return bytes(data)


def read_response(response):
    data = read_bytes(response)
    try:
        value = bounded_json(data, MAX_RESPONSE)
        if (not isinstance(value, dict)
                or (response.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json")):
            raise ValueError("response shape")
        # Reject numeric overflow as well as named JSON constants.
        json.dumps(value, allow_nan=False)
        return value
    except (ValueError, RecursionError, UnicodeError):
        raise ControlError("Owner returned an invalid JSON object") from None


def execute(args, env=None, transport=None):
    env = os.environ if env is None else env
    if args.ops_action == "submit":
        return _submit(args, env, transport)
    if args.ops_action == "wait":
        return _wait(args, env, transport)
    if args.ops_action == "result":
        return _result(args, env, transport)
    operation = OPERATIONS[args.ops_action]
    path = operation.path
    if "{id}" in path:
        path = path.replace("{id}", identifier(args.identity))
    if "{revision}" in path:
        from .control_client import validated_generation
        path = path.replace("{revision}", validated_generation(args.revision))
    params = {}
    if operation.limit is not None:
        if not 1 <= args.limit <= operation.limit:
            raise ControlError(f"Limit must be between 1 and {operation.limit}")
        params["limit"] = args.limit
    if getattr(args, "after", None):
        params["after"] = identifier(args.after)
    if getattr(args, "from_revision", None):
        from .control_client import validated_generation
        params["from_revision"] = validated_generation(args.from_revision)
    body = request_body(args.request) if operation.request else None
    target = target_from_env(env)
    token = role_token(env, "SOVITE_OPERATOR_TOKEN")
    return _send(method=operation.method, path=path, token=token, target=target,
                 transport=transport, body=body, status=operation.status, params=params)


def write_output(path, body, *, overwrite=False):
    parent = path.parent
    if not parent.is_dir():
        raise ControlError(f"Output directory does not exist: {parent}")
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
            temporary = None
        else:
            os.link(temporary, path)
            os.unlink(temporary)
            temporary = None
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except FileExistsError:
        raise ControlError(f"Output file already exists: {path} (use --overwrite to replace it)") from None
    except OSError:
        raise ControlError(f"Could not write output file: {path}") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
