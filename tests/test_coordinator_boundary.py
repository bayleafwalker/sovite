"""Offline checks for the development worker's Linux boundary."""
import asyncio
from pathlib import Path
import shutil
import socket

import pytest

from sovite import coordinator_proxy as proxy
from sovite import coordinator_session as session
from sovite.coordinator_limits import check_limits
from test_coordinator_session import git, bundle_for


@pytest.mark.skipif(not shutil.which("bwrap"), reason="requires Bubblewrap")
def test_namespaces_and_root_are_mandatory(tmp_path):
    command = session._boundary(tmp_path, "git")
    assert "--unshare-all" in command
    assert "--share-net" not in command
    assert ["--remount-ro", "/"] == command[-5:-3]


def test_coordinator_image_has_both_clis_and_boundary():
    docker = (Path(__file__).parents[1] / "Dockerfile").read_text()
    stage = docker.split("FROM native-claude AS coordinator-session\n")[1].split("\nFROM ")[0]
    assert "git bubblewrap" in stage
    assert "COPY --from=codex-package" in stage
    assert "codex --version && claude --version" in stage
    assert "SOVITE_COORDINATOR_CONTAINER=1" in stage


def test_native_codex_image_uses_the_sandbox_helper_shipped_with_codex():
    docker = (Path(__file__).parents[1] / "Dockerfile").read_text()
    stage = docker.split("FROM runtime AS native-codex\n")[1]
    assert " bubblewrap " not in stage.split("RUN apt-get")[1].split("\n")[0]
    assert "! command -v bwrap" in stage and "codex-resources/bwrap" in stage


def test_documented_docker_options_match_verified_session():
    guide = (Path(__file__).parents[1] / "docs/repository-runtime.md").read_text()
    options = guide.split("target `coordinator-session`")[1].split("```sh\n")[1].split("```")[0]
    assert set(options.replace("\\\n", " ").split()) == {
        "--memory=2g", "--memory-swap=2g", "--pids-limit=256", "--cpus=2",
        "--security-opt=seccomp=unconfined", "--security-opt=systempaths=unconfined",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
    }


@pytest.mark.parametrize("name", ["memory.max", "memory.swap.max", "pids.max", "cpu.max"])
def test_unbounded_or_oversized_container_refused(tmp_path, name):
    settings = {"memory.max": "1024", "memory.swap.max": "0", "pids.max": "64", "cpu.max": "200000 100000"}
    for key, value in settings.items():
        (tmp_path / key).write_text(value)
    check_limits(tmp_path, 1024, 64, 2)
    for value in ("max", "9999999"):
        (tmp_path / name).write_text(value + (" 100000" if name == "cpu.max" else ""))
        with pytest.raises(ValueError):
            check_limits(tmp_path, 1024, 64, 2)
    (tmp_path / name).unlink()
    with pytest.raises(FileNotFoundError):
        check_limits(tmp_path, 1024, 64, 2)


def test_scope_uses_configured_limits(tmp_path, monkeypatch):
    for key in ("MEMORY_MIB", "PROCESSES", "CPUS", "SCRATCH_MIB", "CONTAINER"):
        monkeypatch.delenv("SOVITE_COORDINATOR_" + key, raising=False)
    assert session._limits() == (2048 << 20, 256, 2, 512 << 20)
    monkeypatch.setattr(shutil, "which", lambda name: "/bin/" + name)
    monkeypatch.setenv("SOVITE_COORDINATOR_MEMORY_MIB", "768")
    monkeypatch.setenv("SOVITE_COORDINATOR_PROCESSES", "48")
    monkeypatch.setenv("SOVITE_COORDINATOR_SCRATCH_MIB", "32")
    monkeypatch.setenv("SOVITE_COORDINATOR_CPUS", "1")
    command = session._scope(tmp_path)
    assert {"MemoryMax=805306368", "MemorySwapMax=0", "TasksMax=48", "CPUQuota=100%"} <= set(command)
    assert command[command.index("-IS") + 2:][:3] == ["805306368", "48", "1"]
    assert command[command.index("--size"):][:4] == ["--size", "33554432", "--tmpfs", str(tmp_path)]
    monkeypatch.setenv("SOVITE_COORDINATOR_MEMORY_MIB", "0")
    with pytest.raises(ValueError):
        session._scope(tmp_path)


def test_checkout_budget_counts_repeated_blobs(tmp_path):
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "commit", "--allow-empty", "-m", "base")
    for name in ("one", "two"):
        (tmp_path / name).write_bytes(bytes(1024 * 1024))
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "tiny pack")
    git(tmp_path, "fetch", ".", "main")
    with pytest.raises(session.RuntimeFailure, match="checkout_too_large"):
        session._inspect(tmp_path, "HEAD^", [], 1500000)


def test_proxy_pins_public_address(monkeypatch):
    async def probe():
        address = "127.0.0.1"

        async def resolve(*args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, 443))]

        async def connect(host, port, **kwargs):
            assert host == "1.1.1.1" and port == 443
            return "connected"

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        monkeypatch.setattr(asyncio, "open_connection", connect)
        for address in ("127.0.0.1", "169.254.169.254", "192.168.1.1", "224.0.0.1"):
            with pytest.raises(ValueError):
                await proxy._public_connection("api.anthropic.com")
        address = "1.1.1.1"
        assert await proxy._public_connection("api.anthropic.com") == "connected"

    asyncio.run(probe())


def test_no_implicit_provider():
    bundle = bundle_for("/mirror", "claude")
    recipe = {"harness": bundle["harnesses"][0], "model": bundle["models"][0], "destinations": []}
    with pytest.raises(session.RuntimeFailure, match="provider_undeclared"):
        asyncio.run(session._dispatch(None, recipe, "", None, 1))


def test_dispatch_refuses_revocation_after_process_exit(tmp_path, monkeypatch):
    from types import SimpleNamespace

    bundle = bundle_for("/mirror", "claude")
    recipe = {"harness": bundle["harnesses"][0], "model": bundle["models"][0],
              "destinations": bundle["destinations"]}
    monkeypatch.setenv("TEST_CLAUDE_TOKEN", "test-token")
    monkeypatch.setattr(session, "_scope", lambda root: ["fixture"])
    authorized = True

    async def finish(*args, **kwargs):
        nonlocal authorized
        authorized = False
        return b'{"candidate":{}}'

    runner = SimpleNamespace(authorization_check=lambda: authorized, native_process=finish)
    with pytest.raises(session.RuntimeFailure, match="authorization_revoked"):
        asyncio.run(session._dispatch(runner, recipe, "", SimpleNamespace(as_dict=dict), 1))
    assert not authorized


def test_operator_credential_fifo_cannot_block(tmp_path):
    import os
    import subprocess
    import sys

    fifo = tmp_path / "auth.json"
    os.mkfifo(fifo)
    # Bound even the regression where open waits forever for a writer.
    subprocess.run([sys.executable, "-c", """
from pathlib import Path
import sys
from sovite.adapters import _credential_bytes, RuntimeFailure
try:
    _credential_bytes(Path(sys.argv[1]))
except RuntimeFailure as error:
    assert error.code == "subscription_credential_invalid"
else:
    raise AssertionError("accepted FIFO")
""", str(fifo)], check=True, timeout=5)
