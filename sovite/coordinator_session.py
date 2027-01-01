"""Development-only coordinator. The native process never sees the owner mirror."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import policy
from .adapters import (AdapterRunner, RuntimeFailure, require_authorization,
                       codex_subscription_auth, subscription_token, _chatgpt_auth)
from .coordinator_proxy import provider_socket
from .repository_candidate_export import CandidateExportError, compose_candidate
from .repository_sessions import (
    PACKET_SCHEMA, RepositorySessionError, RepositorySessionManager, _area, _canonical_json,
    _git, _mirror_git, _safe_path, validate_packet,
)
from .service import PlatformError


def resolve_base(recipe):
    harness = recipe["harness"]
    try:
        policy.check_coordinator(recipe["mode"], harness)
    except policy.PolicyError as exc:
        raise PlatformError(exc.code, exc.message, 403) from None
    repo = harness["repository"]
    try:
        mirror = _safe_path(repo["mirror_root"], "mirror")
        for area in repo["allowed_areas"]:
            _area(area)
        ref = "refs/heads/" + repo["branch"]
        _git("check-ref-format", ref)
        if _mirror_git(mirror, "rev-parse", "--is-bare-repository").strip() != b"true":
            raise ValueError
        base = _mirror_git(mirror, "rev-parse", "--verify", ref + "^{commit}").decode().strip()
        if not re.fullmatch("[0-9a-f]{40}", base):
            raise ValueError
        return base
    except (RepositorySessionError, OSError, ValueError):
        raise PlatformError("coordinator_base_unavailable", "Cannot resolve the configured synthetic branch") from None


def _clone(path, source, base, branch):
    # Fetch just the pinned history. No hard links, alternates, tracking refs or remote.
    _git("init", "--object-format=sha1", "-b", branch, str(path))
    _git("fetch", "--no-tags", "--no-write-fetch-head", str(source), base, cwd=path)
    _git("reset", "--hard", base, cwd=path)


def _boundary(work, executable, codex_home=None, proxy=None):
    """Expose the runtime read-only and the disposable attempt directories read/write."""
    binary = shutil.which(executable)
    git = shutil.which("git")
    bwrap = shutil.which("bwrap")
    if not binary or not git or not bwrap:
        raise RuntimeFailure("coordinator_runtime_unavailable")
    command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session",
               "--proc", "/proc", "--dev", "/dev", "--remount-ro", "/dev",
               "--bind", str(work.parent / "tmp"), "/tmp",
               "--bind", str(work.parent / "home"), "/home/session"]
    for path in ("/usr", "/bin", "/lib", "/lib64", "/nix/store", "/etc/resolv.conf",
                 "/etc/hosts", "/etc/ssl/certs/ca-certificates.crt", "/run/current-system/sw/share/nix-ld/lib"):
        if Path(path).exists():
            command += ["--ro-bind", path, path]
    if codex_home is not None:
        command += ["--bind", str(codex_home), "/home/session/.codex",
                    "--ro-bind", str(codex_home.parent / "auth.json"), "/home/session/.codex/auth.json"]
    target = Path(binary).resolve()
    if target.is_relative_to("/usr") or target.is_relative_to("/nix/store"):
        command += ["--symlink", str(target), "/runtime/cli"]
    elif modules := next((d for d in target.parents if d.name == "node_modules"), None):
        command += ["--ro-bind", str(modules), "/runtime/node_modules",
                    "--symlink", str("/runtime" / target.relative_to(modules.parent)), "/runtime/cli"]
    else:
        command += ["--ro-bind", str(target), "/runtime/cli"]
    if proxy:
        python = Path(sys.executable).resolve()
        if not (python.is_relative_to("/usr") or python.is_relative_to("/nix/store")):
            command += ["--ro-bind", sys.base_prefix, sys.base_prefix]
        command += ["--symlink", str(python), "/runtime/python3",
                    "--ro-bind", str(Path(__file__).with_name("coordinator_proxy.py")), "/runtime/proxy.py",
                    "--ro-bind", str(proxy), "/runtime/provider"]
    command += ["--ro-bind", str(Path(git).resolve()), "/runtime/git",
                "--bind", str(work), "/work",
                "--remount-ro", "/", "--chdir", "/work", "--"]
    return command


async def _transfer(runner, work, base, ref):
    # Even post-session Git reads of the tool-controlled .git stay inside a
    # fresh namespace. Only bounded bundle bytes cross into the verifier.
    prefix = _boundary(work, "git")
    env = {"PATH": "/runtime:/usr/bin:/bin", "HOME": "/home/session", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": "/dev/null"}

    async def git(*args):
        return await runner.native_process(
            [*prefix, "/runtime/git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args],
            cwd=work, env=env, prompt="")

    if (await git("symbolic-ref", "HEAD")).strip() != ref.encode():
        raise RuntimeFailure("coordinator_branch_changed")
    if await git("status", "--porcelain", "--ignored", "--untracked-files=all"):
        raise RuntimeFailure("coordinator_dirty_candidate")
    return await git("bundle", "create", "-", ref, "^" + base)


def _reject_credentials(data, secrets):
    if any(secret in data for secret in secrets):
        raise RuntimeFailure("coordinator_credential_in_result")


def _inspect(clean, base, secrets, budget):
    # Count every path, including repeated references to a single compressed blob.
    listing = _git("ls-tree", "-rlz", "FETCH_HEAD", cwd=clean)
    for entry in listing.split(b"\0")[:-1]:
        size = entry.split(b"\t", 1)[0].split()[-1]
        budget -= 4096 + (0 if size == b"-" else int(size))
        if budget < 0:
            raise RuntimeFailure("coordinator_checkout_too_large")
    # Inspect uncompressed objects, including intermediate commits and deleted files.
    objects = _git("rev-list", "--objects", "--no-object-names", base + "..FETCH_HEAD", cwd=clean)
    for oid in objects.decode("ascii").splitlines():
        kind = _git("cat-file", "-t", oid, cwd=clean).decode().strip()
        _reject_credentials(_git("cat-file", kind, oid, cwd=clean), secrets)


def _verify(root, packet, ref, limit, secrets, budget):
    clean = root / "clean"
    _git("-c", "fetch.fsckObjects=true", "fetch", "--no-tags", str(root / "incoming.bundle"),
         ref, cwd=clean)
    _inspect(clean, packet.base_sha, secrets, budget)
    _git("reset", "--hard", "FETCH_HEAD", cwd=clean)
    manager = RepositorySessionManager(root / "state", None)
    mirror = clean / ".git"
    receipt = manager._candidate_snapshot(packet, clean, mirror)
    if not receipt["publication_eligible"]:
        raise RuntimeFailure("coordinator_candidate_ineligible")
    digest = hashlib.sha256(_canonical_json(receipt)).hexdigest()
    return json.loads(compose_candidate(manager, packet, clean, mirror, receipt, digest, limit, ref=ref))


async def run_session(runner, job, fence, limit):
    recipe = job.resolved
    harness = recipe["harness"]
    try:
        policy.check_coordinator(recipe.get("mode"), harness)
        repo = harness["repository"]
        packet = validate_packet({
            "schema_version": PACKET_SCHEMA, "job_id": job.id, "attempt_id": f"{job.id}-{job.attempts}",
            "binding_id": harness["id"], "workspace_id": "development", "repository_id": repo["id"],
            "base_sha": recipe.get("coordinator_base"), "allowed_areas": repo["allowed_areas"],
            "deadline": datetime.fromtimestamp(job.execution_deadline, timezone.utc).isoformat(),
            "generation": job.generation, "fence": fence,
        })
        require_authorization(runner.authorization_check)
        return await _dispatch(runner, recipe, job.task, packet, limit)
    except policy.PolicyError as exc:
        raise RuntimeFailure(exc.code) from None
    except (RepositorySessionError, OSError, ValueError):
        raise RuntimeFailure("coordinator_candidate_unavailable") from None


def _limits():
    defaults = {"MEMORY_MIB": 2048, "PROCESSES": 256, "CPUS": 2, "SCRATCH_MIB": 512}
    values = [int(os.getenv("SOVITE_COORDINATOR_" + key, default)) for key, default in defaults.items()]
    if min(values) <= 0:
        raise ValueError
    memory, processes, cpu, scratch = values
    return memory << 20, processes, cpu, scratch << 20


def _scope(root):
    memory, processes, cpu, scratch = _limits()
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise RuntimeFailure("coordinator_runtime_unavailable")
    command = []
    if os.getenv("SOVITE_COORDINATOR_CONTAINER") != "1":
        command = ["systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={memory}",
                   "-p", "MemorySwapMax=0", "-p", f"TasksMax={processes}", "-p", f"CPUQuota={cpu * 100}%"]
    # This outer namespace runs trusted Git and Python only. All writes,
    # including verification, go to the same size-limited private mount.
    return [*command, sys.executable, "-IS", str(Path(__file__).with_name("coordinator_limits.py")),
            str(memory), str(processes), str(cpu), bwrap, "--unshare-all", "--die-with-parent",
            "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--size", str(scratch), "--tmpfs", str(root), "--setenv", "TMPDIR", str(root),
            "--", sys.executable, "-B", "-m", "sovite.coordinator_session"]


async def _dispatch(runner, recipe, task, packet, limit):
    harness, model = recipe["harness"], recipe["model"]
    hosts = policy.SUBSCRIPTION_HOSTS[model["adapter"]]
    if not any(d["id"] == model["destination"] and hosts.issubset(d.get("allowed_hosts", []))
               for d in recipe["destinations"]):
        raise RuntimeFailure("coordinator_provider_undeclared")

    # Keep the full destination declaration requirement, but never relay refresh traffic.
    hosts = hosts - {"auth.openai.com"}

    def authorize(reader, writer):
        try:
            require_authorization(runner.authorization_check)
            writer.write(b"1")
        except RuntimeFailure:
            pass
        finally:
            writer.close()

    with tempfile.TemporaryDirectory(prefix="sovite-") as directory:
        private = Path(directory).resolve()
        root = private / "scratch"
        root.mkdir()
        codex = harness["kind"] == "coordinator-codex"
        auth = (codex_subscription_auth(harness, private, disposable=True) if codex else
                contextlib.nullcontext(subscription_token(harness)))
        with auth as credential:
            payload = json.dumps([str(root), recipe, task, packet.as_dict(), limit, credential])
            env = dict(PATH=os.environ["PATH"], XDG_RUNTIME_DIR=f"/run/user/{os.getuid()}")
            async with provider_socket(private / "proxy", hosts), await asyncio.start_unix_server(
                    authorize, private / "authorize"):
                raw = await runner.native_process(_scope(root), cwd=Path(__file__).resolve().parents[1],
                                                  env=env, prompt=payload)
        require_authorization(runner.authorization_check)
        result = json.loads(raw)
        if "error" in result:
            raise RuntimeFailure(result["error"])
        return result


def _authorize(path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(str(path))
        return sock.recv(1) == b"1"


def _session_auth(credential, deadline, secrets):
    auth = _chatgpt_auth(credential.encode())
    tokens = {k: v.strip() if isinstance(v, str) else v for k, v in auth["tokens"].items()}
    secrets.extend(v.encode() for v in tokens.values() if isinstance(v, str) and v)
    # Use exp only to reject short-lived credentials. The provider authenticates the token.
    try:
        _, payload, _ = tokens["access_token"].split(".")
        claims = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4),
                                             altchars=b"-_", validate=True))
        expires = claims["exp"]
        # Require Unix seconds, rejecting millisecond and finer timestamps.
        required = max(datetime.now(timezone.utc).timestamp(), datetime.fromisoformat(deadline).timestamp())
        if type(expires) is not int or not required + 60 < expires < 10**10:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise RuntimeFailure("coordinator_access_token_lifetime") from None

    # Codex expects a refresh_token field. Never delegate rotation to the CLI.
    session_tokens = {key: tokens[key] for key in ("access_token", "account_id", "id_token") if key in tokens}
    session_tokens["refresh_token"] = "sovite-refresh-disabled"
    secrets.append(session_tokens["refresh_token"].encode())
    return json.dumps({"auth_mode": "chatgpt", "tokens": session_tokens,
                       "last_refresh": datetime.now(timezone.utc).isoformat()})


async def _attempt(directory, recipe, task, packet_data, limit, credential):
    root = Path(directory)
    runner = AdapterRunner()
    runner.authorization_check = lambda: _authorize(root.parent / "authorize")
    harness = recipe["harness"]
    repo = harness["repository"]
    packet = validate_packet(packet_data)
    home = None
    secrets = [credential.encode()]
    if harness["kind"] == "coordinator-codex":
        home = root / "codex"
        home.mkdir(mode=0o700)
        credential = _session_auth(credential, packet.deadline, secrets)
        (root / "auth.json").write_text(credential)
    branch = "session/" + packet.attempt_id
    ref = "refs/heads/" + branch
    work = root / "work"
    (root / "home").mkdir()
    (root / "tmp").mkdir()
    _clone(root / "clean", _safe_path(repo["mirror_root"], "mirror"), packet.base_sha, branch)
    _clone(work, root / "clean", packet.base_sha, branch)
    executable = harness.get("executable", harness["kind"].removeprefix("coordinator-"))
    _git("config", "protocol.allow", "never", cwd=work)
    prefix = _boundary(work, executable, home, root.parent / "proxy")
    start = datetime.now(timezone.utc).isoformat()
    await runner.launch_coordinator(recipe, task, work, prefix, credential)
    stop = datetime.now(timezone.utc).isoformat()
    bundle = await _transfer(runner, work, packet.base_sha, ref)
    (root / "incoming.bundle").write_bytes(bundle)
    fs = os.statvfs(root)
    candidate = _verify(root, packet, ref, limit, secrets, fs.f_blocks * fs.f_frsize)
    result = {"kind": "coordinator-session", "candidate": candidate, "session": {
        "repository_id": repo["id"], "base": packet.base_sha, "head": candidate["tip_sha"],
        "branch": branch, "harness": harness["kind"], "model": recipe["model"]["model"],
        "start": start, "stop": stop, "outcome": "completed"}}
    result["credential_scan"] = candidate["bundle_sha256"]
    _reject_credentials(base64.b64decode(candidate["bundle_base64"]), secrets)
    _reject_credentials(json.dumps(result, ensure_ascii=False).encode(), secrets)
    return result


if __name__ == "__main__":
    try:
        print(json.dumps(asyncio.run(_attempt(*json.load(sys.stdin)))))
    except RuntimeFailure as error:
        print(json.dumps({"error": error.code}))
    except (CandidateExportError, RepositorySessionError, OSError, ValueError):
        print(json.dumps({"error": "coordinator_candidate_unavailable"}))
