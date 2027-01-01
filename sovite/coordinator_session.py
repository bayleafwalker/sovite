"""Development-only coordinator. The native process never sees the owner mirror."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import policy
from .adapters import RuntimeFailure, require_authorization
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


def _boundary(work, executable, codex_home=None):
    """Expose the runtime read-only and the disposable attempt directories read/write."""
    binary = shutil.which(executable)
    git = shutil.which("git")
    bwrap = shutil.which("bwrap")
    if not binary or not git or not bwrap:
        raise RuntimeFailure("coordinator_runtime_unavailable")
    command = [bwrap, "--unshare-all", "--share-net", "--die-with-parent", "--new-session",
               "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home/session"]
    for path in ("/usr", "/bin", "/lib", "/lib64", "/nix/store", "/etc/resolv.conf",
                 "/etc/hosts", "/etc/ssl/certs/ca-certificates.crt", "/run/current-system/sw/share/nix-ld/lib"):
        if Path(path).exists():
            command += ["--ro-bind", path, path]
    if codex_home is not None:
        command += ["--bind", str(codex_home), "/home/session/.codex"]
    command += ["--ro-bind", str(Path(git).resolve()), "/runtime/git",
                "--ro-bind", str(Path(binary).resolve()), "/runtime/cli",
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


def _verify(root, packet, ref, limit):
    clean = root / "clean"
    _git("-c", "fetch.fsckObjects=true", "fetch", "--no-tags", str(root / "incoming.bundle"),
         ref, cwd=clean)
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
        branch = "session/" + packet.attempt_id
        ref = "refs/heads/" + branch
        with tempfile.TemporaryDirectory(prefix="sovite-coordinator-") as directory:
            root = Path(directory).resolve()
            work = root / "work"
            _clone(root / "clean", _safe_path(repo["mirror_root"], "mirror"), packet.base_sha, branch)
            _clone(work, root / "clean", packet.base_sha, branch)
            executable = harness.get("executable", harness["kind"].removeprefix("coordinator-"))
            _git("config", "protocol.allow", "never", cwd=work)
            codex = harness["kind"] == "coordinator-codex"
            home_root = os.getenv("SOVITE_NATIVE_HOME_ROOT") if codex else None
            with tempfile.TemporaryDirectory(prefix="sovite-native-home-", dir=home_root or root) as home:
                codex_home = Path(home).resolve() if codex else None
                prefix = _boundary(work, executable, codex_home)
                start = datetime.now(timezone.utc).isoformat()
                await runner.launch_coordinator(recipe, job.task, work, codex_home, prefix)
            stop = datetime.now(timezone.utc).isoformat()
            (root / "incoming.bundle").write_bytes(await _transfer(runner, work, packet.base_sha, ref))
            candidate = _verify(root, packet, ref, limit)
            require_authorization(runner.authorization_check)
            return {"kind": "coordinator-session", "candidate": candidate, "session": {
                "repository_id": repo["id"], "base": packet.base_sha, "head": candidate["tip_sha"],
                "branch": branch, "harness": harness["kind"], "model": recipe["model"]["model"],
                "start": start, "stop": stop, "outcome": "completed"}}
    except policy.PolicyError as exc:
        raise RuntimeFailure(exc.code) from None
    except (CandidateExportError, RepositorySessionError, OSError):
        raise RuntimeFailure("coordinator_candidate_unavailable") from None
