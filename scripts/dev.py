#!/usr/bin/env python3
"""Per-worktree development commands behind ./dev (see docs/DEVELOPMENT.md).

Only the standard library is used until the worktree environment exists.
"""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / "scripts"))

import dev_ci  # noqa: E402  (needs the path above)

VENV = ROOT / ".venv"
PYTHON = VENV / "bin" / "python"
STAMP = VENV / ".sovite-dev-stamp"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yaml"
# What CI's test job installs. Never more, so an import that fails there fails here.
EXTRAS = "test"
# Default for ./dev check: policy, caller discovery, MCP, CLI, workflow and Compose boundaries.
FAST_TESTS = (
    "tests/test_policy.py", "tests/test_policy_v1alpha2.py", "tests/test_route_policy.py",
    "tests/test_discovery.py", "tests/test_mcp_envelope.py", "tests/test_cli_help.py",
    "tests/test_attempt_lineage.py", "tests/test_workflows.py", "tests/test_workflow_examples.py",
    "tests/test_compose_boundaries.py", "tests/test_dev_entrypoint.py",
)
# Jobs whose tests accept only the port CI publishes. Other jobs get a free port.
FIXED_PORT_JOBS = {"work-projection-postgresql", "execution-owner-postgresql"}
# A database container belongs to the run that holds the flock on its lock file in
# this tree. The label records that file's inode and the kernel boot, so neither
# a copy of the tree nor another machine takes the container for its own.
LABEL = "sovite.dev.lock"
LOCKS = ROOT / ".state" / "dev-pg"

USAGE = """usage: ./dev <command> [arguments]

  setup [--force]          create or refresh .venv (Python 3.12, CI's pip install)
  check [FILE|-k EXPR]     focused tests; with neither, a fast subset
  test [pytest args]       CI's test job, as ci.yaml has it (with args: pytest only)
  pg [JOB...] [-- args]    CI's PostgreSQL jobs on disposable containers (--list)
  smoke [--keep]           API + worker on loopback, one synthetic job, then stop
  helm [args]              scripts/validate_deployment.py
"""


class DevError(Exception):
    pass


class Interrupted(BaseException):
    pass


def say(message):
    print(f"dev: {message}", file=sys.stderr, flush=True)


def clean_environment():
    """The caller's environment without settings that change test behaviour."""
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("SOVITE_", "PG")) and key != "PYTHONPATH"}
    env["VIRTUAL_ENV"] = str(VENV)
    env["PATH"] = str(VENV / "bin") + os.pathsep + env.get("PATH", "")
    return env


def setup_command(arguments):
    if not setup(force="--force" in arguments):
        say("environment is current")
    return 0


def require_helm():
    if not shutil.which("helm"):
        raise DevError("helm is not on PATH. Install Helm 4 (CI uses v4.3.1; https://helm.sh/docs/intro/install/, "
                       "or nix profile install nixpkgs#kubernetes-helm).")


def require_docker():
    if not shutil.which("docker"):
        raise DevError("docker is not on PATH. Install Docker Engine (https://docs.docker.com/engine/install/).")
    try:
        result = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                                capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        raise DevError("docker info did not answer within 20 s. Start or repair the Docker daemon.") from None
    if result.returncode or not result.stdout.strip():
        raise DevError("No usable Docker daemon. Start it and make sure this user may use it "
                       "(docker group or DOCKER_HOST): " + result.stderr.strip()[-300:])


# --- environment -------------------------------------------------------------

def install_commands():
    """CI's install, with pip: uv resolves the locked vuoro-service wheel differently."""
    pip = [str(PYTHON), "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    return [[*pip, "-r", "requirements.lock"], [*pip, "-e", f".[{EXTRAS}]"]]


def fingerprint():
    digest = hashlib.sha256()
    for name in ("requirements.lock", "pyproject.toml"):
        digest.update((ROOT / name).read_bytes())
    # The root is included because a copied .venv still points at its old tree.
    digest.update(f"{ROOT}\0{install_commands()}\0{sys.version_info[:2]}".encode())
    return digest.hexdigest()


def current():
    return PYTHON.exists() and STAMP.exists() and STAMP.read_text() == fingerprint()


def setup(force=False):
    if not force and current():
        return False
    (ROOT / ".state").mkdir(mode=0o700, exist_ok=True)
    with (ROOT / ".state" / "dev-setup.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not force and current():
            return False
        started = time.monotonic()
        say(f"creating {VENV} (needs network)")
        env = {**os.environ}
        env.pop("VIRTUAL_ENV", None)
        env.pop("PYTHONPATH", None)
        venv = ["uv", "venv", "--quiet", "--clear", "--seed", "--python", sys.executable, str(VENV)]
        for command in (venv, *install_commands()):
            if subprocess.run(command, cwd=ROOT, env=env).returncode:
                raise DevError("environment setup failed in: " + shlex.join(command)
                               + "\nIt needs network access to PyPI and github.com, and git on PATH.")
        STAMP.write_text(fingerprint())
        say(f"environment ready in {time.monotonic() - started:.1f} s")
    return True


# --- processes ---------------------------------------------------------------

def descendants(root):
    children = {}
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                fields = (entry / "stat").read_text().rpartition(")")[2].split()
            except OSError:
                continue
            if fields[0] != "Z":
                children.setdefault(int(fields[1]), []).append(int(entry.name))
    found, queue = [], [root]
    while queue:
        for child in children.get(queue.pop(), []):
            found.append(child)
            queue.append(child)
    return found


def signal_all(pids, signum):
    for pid in pids:
        try:
            os.kill(pid, signum)
        except (ProcessLookupError, PermissionError):
            pass


def run(command, *, env):
    """Run in its own session so that an interrupt can end the whole tree."""
    process = subprocess.Popen(command, cwd=ROOT, env=env, start_new_session=True, stdin=subprocess.DEVNULL)
    try:
        return process.wait()
    except BaseException:
        tree = [process.pid, *descendants(process.pid)]
        signal_all(tree, signal.SIGINT)  # lets pytest run fixture finalizers
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            pass
        signal_all([*tree, *descendants(process.pid)], signal.SIGKILL)
        process.wait()
        raise


def interrupt_handlers():
    def handler(signum, frame):
        for name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(name, signal.SIG_IGN)  # do not interrupt the cleanup
        raise Interrupted(signum)
    for name in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(name, handler)


# --- commands ----------------------------------------------------------------

def pytest(arguments):
    return run([str(PYTHON), "-m", "pytest", "-rs", *arguments], env=clean_environment())


def check(arguments):
    setup()
    # A file or a -k/-m expression selects from the whole suite; otherwise (also with
    # options such as -x or -vv) the fast subset runs.
    selects = any(argument.startswith(("-k", "-m")) or (ROOT / argument.partition("::")[0]).exists()
                  for argument in arguments if argument)
    return pytest(arguments if selects else [*FAST_TESTS, *arguments])


def shell(script, env):
    """A workflow step, as the runner's shell runs it."""
    return run(["bash", "-e", "-c", script], env=env)


def load_workflow():
    import yaml  # available inside the environment only
    return yaml.safe_load(WORKFLOW.read_text())


def optional_dependencies():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["optional-dependencies"]


def inside_environment(command, arguments):
    """Create the environment and re-run inside it, which has PyYAML and psycopg."""
    setup()
    if Path(sys.prefix) != VENV:
        os.execv(str(PYTHON), [str(PYTHON), __file__, command, *arguments])


# What a person does about a failed probe.
HOST_FIXES = {
    "bwrap": "Install Bubblewrap and git and allow unprivileged user namespaces. On Debian or Ubuntu the "
             "package is bubblewrap. On NixOS it can be put on PATH for this command only:\n"
             "    nix shell nixpkgs#bubblewrap -c ./dev test",
    "systemd-run": "Run from a login session with a user systemd manager, on cgroup v2 with cpu, memory and "
                   "pids delegated to user@<uid>.service and swap accounting. Check with "
                   "`systemctl show user@$(id -u).service -p DelegateControllers`. On NixOS, if they are "
                   'missing: systemd.services."user@".serviceConfig.Delegate = "cpu memory pids";',
}


def probe_command(program, script):
    """The unprivileged command that ends a host preparation step."""
    return script[script.rindex(f"\n{program} ") + 1:]


def probe(command, env):
    """Run a probe; returns its exit status and output."""
    try:
        result = subprocess.run(["bash", "-e", "-c", command], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, errors="replace", timeout=60)
    except subprocess.TimeoutExpired:
        return 124, "no answer within 60 s"
    return result.returncode, (result.stderr + result.stdout).strip()[-2000:]


def check_host(program, name, script, env):
    """Verify what a CI step prepares with sudo. Runs only that step's final, unprivileged probe."""
    required = ["bwrap", "git"]
    if program == "systemd-run":
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
        env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={env['XDG_RUNTIME_DIR']}/bus")
        required = ["systemd-run"]
    command = probe_command(program, script)
    missing = [tool for tool in required if not shutil.which(tool, path=env["PATH"])]
    status, output = (127, "not on PATH: " + ", ".join(missing)) if missing else probe(command, env)
    if status:
        raise DevError(
            f"the {program} probe failed (from ci.yaml step {name!r}).\n"
            f"probe:\n{command}\n"
            f"error (exit {status}):\n{output or '(no output)'}\n"
            f"fix: {HOST_FIXES[program]}\n"
            "./dev never runs sudo or changes the host. The tests that need this would be skipped or cannot "
            "run here, and CI requires them, so ./dev test stops before running anything. "
            "`./dev check tests` runs the suite without that requirement.")


def full_test(arguments):
    require_helm()
    if not shutil.which("docker"):
        say("warning: docker is not on PATH, so the Compose render test will skip (CI runs it)")
    inside_environment("test", arguments)
    plan = dev_ci.test_plan(load_workflow(), optional_dependencies())
    if arguments:
        return pytest(arguments)
    work = Path(tempfile.mkdtemp(prefix="sovite-test-"))
    try:
        env = clean_environment()
        env["RUNNER_TEMP"] = str(work)
        for kind, name, script in plan:
            if kind in dev_ci.HOST_STEPS.values():
                check_host(kind, name, script, env)
        for kind, _, script in plan:
            status = 0
            if kind == "pytest":
                status = shell(script, env)
            elif kind == "helm":
                status = validate_deployment([])
            if status:
                return status
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def validate_deployment(arguments):
    require_helm()
    setup()
    return run([str(PYTHON), "scripts/validate_deployment.py", *arguments], env=clean_environment())


def smoke(arguments):
    setup()
    status = run([str(PYTHON), "scripts/dev_smoke.py", *arguments], env=clean_environment())
    if status or "--help" in arguments or "-h" in arguments:
        return status
    return pytest(["tests/test_landing.py::test_synthetic_landing"])


# --- PostgreSQL jobs ---------------------------------------------------------

@contextmanager
def signals_held():
    """Deliver an interrupt after the block, not in the middle of it."""
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def docker(*arguments, check=True, timeout=120):
    # Its own session: a terminal's Ctrl-C must not cut off a request the daemon is still carrying out.
    result = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout,
                            start_new_session=True)
    if check and result.returncode:
        raise DevError(f"docker {arguments[0]} failed: {result.stderr.strip()[-500:]}")
    return result


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def claim(container):
    """Lock held for as long as this run owns the container; returns it and the label value."""
    LOCKS.mkdir(parents=True, exist_ok=True)
    stream = (LOCKS / f"{container}.lock").open("x")
    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return stream, f"{os.fstat(stream.fileno()).st_ino}:{boot_id()}"


def remove_stale_containers():
    """Remove databases that a killed run of this tree left behind, and no others."""
    listing = docker("ps", "-a", "--filter", f"label={LABEL}",
                     "--format", '{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Label "' + LABEL + '"}}')
    for line in listing.stdout.splitlines():
        container, name, state, owner = line.split("\t")
        inode, _, boot = owner.partition(":")
        path = LOCKS / f"{name}.lock"
        try:
            stream = path.open("r+")
        except OSError:
            continue  # not started from this tree
        with stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue  # its run is alive
            # After a reboot, or on another machine, only a stopped container is certainly unused.
            if str(os.fstat(stream.fileno()).st_ino) != inode or (boot != boot_id() and state not in {"created", "exited", "dead"}):
                continue
            say(f"removing abandoned test database {container}")
            if not docker("rm", "-f", "-v", container, check=False).returncode:
                path.unlink(missing_ok=True)


def ensure_image(image):
    if docker("image", "inspect", image, check=False).returncode:
        say(f"pulling {image} (needs network)")
        if subprocess.run(["docker", "pull", image]).returncode:
            raise DevError(f"cannot pull {image}; connect to the network or load the image")


def port_is_free(port):
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def lock_port(port):
    """Serialize worktrees that need the same fixed port."""
    path = f"/tmp/sovite-dev-port-{port}.lock"
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
    except PermissionError:
        descriptor = os.open(path, os.O_RDONLY)
    stream = os.fdopen(descriptor, "r")
    try:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        say(f"waiting for another run that holds port {port}")
        fcntl.flock(stream, fcntl.LOCK_EX)
    if not port_is_free(port):
        stream.close()
        raise DevError(f"127.0.0.1:{port} is in use, and this job's tests accept only that port. Free it and retry.")
    return stream


def wait_for_postgres(container, port, password):
    import psycopg
    deadline = time.monotonic() + 90
    while True:
        try:
            # TCP is enabled only by the final server, not the image's init server.
            psycopg.connect(host="127.0.0.1", port=port, user="postgres", password=password,
                            dbname="postgres", connect_timeout=2).close()
            return
        except psycopg.OperationalError:
            state = docker("inspect", "--format", "{{.State.Running}}", container, check=False)
            if state.stdout.strip() != "true" or time.monotonic() > deadline:
                logs = docker("logs", "--tail", "30", container, check=False)
                raise DevError("PostgreSQL did not become ready:\n" + logs.stdout + logs.stderr) from None
            time.sleep(0.5)


def run_job(name, job, extra):
    password, ci_port, image = job["password"], job["port"], job["image"]
    ensure_image(image)
    work = Path(tempfile.mkdtemp(prefix="sovite-pg-", dir="/tmp"))
    work.chmod(0o755)
    container = None
    owner = None
    started = False
    port_lock = None
    keep_work = False
    mounts, sockets = [], {}
    try:
        if name in FIXED_PORT_JOBS:
            port_lock = lock_port(ci_port)
            publish = f"127.0.0.1:{ci_port}:5432"
        else:
            publish = "127.0.0.1::5432"
        for index, source in enumerate(job["sockets"]):
            local = work / f"socket{index}"
            local.mkdir()
            mounts += ["-v", f"{local}:/var/run/postgresql"]
            sockets[source] = str(local)
        container = "sovite-dev-pg-" + secrets.token_hex(6)
        owner, label = claim(container)
        with signals_held():
            docker("run", "-d", "--pull=never", "--name", container, "--label", f"{LABEL}={label}",
                   "-e", "POSTGRES_PASSWORD=" + password, "-p", publish, *mounts, image)
            started = True
        port = int(docker("port", container, "5432/tcp").stdout.split()[0].rsplit(":", 1)[1])
        wait_for_postgres(container, port, password)

        def localize(text):
            for source, local in sockets.items():
                text = text.replace(source, local)
            if port != ci_port:
                text = text.replace(f"port={ci_port}", f"port={port}").replace(f":{ci_port}/", f":{port}/")
            return text

        env = clean_environment()
        env.update({key: localize(value) for key, value in job["env"].items()})
        env.update(RUNNER_TEMP=str(work), GITHUB_RUN_ID="local", GITHUB_RUN_ATTEMPT="1")
        # The report gives counts and skip reasons even where pytest output is suppressed.
        report = work / "junit.xml"
        env["PYTEST_ADDOPTS"] = shlex.join(["-rs", f"--junitxml={report}", *extra])

        for kind, script in job["actions"]:
            if kind == "pull":
                ensure_image(script)
                continue
            status = shell(localize(script), env)
            if kind != "setup":
                summarize(report)
                if status and kind == "diagnostics":
                    keep_work = True
                    say(f"diagnostics kept under {work} (the CI supervisor discards raw pytest output; "
                        "narrow the rerun with -- -k EXPR)")
            if status:
                return status
        return 0
    finally:
        with signals_held():
            if container:
                if sockets:
                    # The image gives the socket directory to its own user; let it be deleted.
                    docker("exec", "-u", "root", container, "sh", "-c",
                           'rm -f "$1"/.s.PGSQL.*; chown "$2" "$1"; chmod 700 "$1"', "sh",
                           "/var/run/postgresql", f"{os.getuid()}:{os.getgid()}", check=False)
                removed = docker("rm", "-f", "-v", container, check=False)
            if owner:
                # If `docker run` never succeeded here, the daemon may still create the container
                # after this removal. The record stays so that the next run removes it.
                if started and not removed.returncode:
                    (LOCKS / f"{container}.lock").unlink(missing_ok=True)
                owner.close()
            if port_lock:
                port_lock.close()
            if not keep_work:
                shutil.rmtree(work, ignore_errors=True)


def summarize(report):
    if not report.exists():
        say("pytest wrote no report, so there are no counts for this job")
        return
    cases = list(ElementTree.parse(report).iter("testcase"))
    failed = [case for case in cases if case.find("failure") is not None or case.find("error") is not None]
    reasons = Counter(node.get("message") for case in cases for node in case.findall("skipped"))
    skipped = sum(reasons.values())
    say(f"{len(cases) - len(failed) - skipped} passed, {len(failed)} failed, {skipped} skipped")
    for reason, count in reasons.most_common():
        say(f"  skipped {count}: {reason}")
    for case in failed:
        say(f"  failed: {case.get('classname')}::{case.get('name')}")


def pg(arguments):
    split = arguments.index("--") if "--" in arguments else len(arguments)
    names, extra = arguments[:split], arguments[split + 1:]
    listing = "--list" in names
    if not listing:
        require_docker()
    inside_environment("pg", arguments)
    jobs = dev_ci.database_jobs(load_workflow(), optional_dependencies())
    if listing:
        print("\n".join(jobs))
        return 0
    unknown = [name for name in names if name not in jobs]
    if unknown:
        raise DevError(f"unknown job {unknown[0]!r}; choose from: {', '.join(jobs)}")
    remove_stale_containers()
    results = []
    for name in names or jobs:
        say(f"=== {name}")
        started = time.monotonic()
        status = run_job(name, jobs[name], extra)
        results.append((name, status, time.monotonic() - started))
    for name, status, seconds in results:
        say(f"{name}: {'passed' if not status else f'FAILED ({status})'} in {seconds:.0f} s")
    return int(any(status for _, status, _ in results))


def main(arguments):
    command, rest = (arguments[0], arguments[1:]) if arguments else ("help", [])
    commands = {
        "setup": lambda: setup_command(rest),
        "check": lambda: check(rest),
        "test": lambda: full_test(rest),
        "pg": lambda: pg(rest),
        "smoke": lambda: smoke(rest),
        "helm": lambda: validate_deployment(rest),
    }
    if command not in commands:
        print(USAGE, end="")
        return 0 if command in {"help", "-h", "--help"} else 2
    interrupt_handlers()
    try:
        return commands[command]()
    except (DevError, dev_ci.Drift) as error:
        say(str(error))
        return 3
    except subprocess.TimeoutExpired as error:
        say(f"timed out: {shlex.join(map(str, error.cmd))}")
        return 3
    except Interrupted as stop:
        say("interrupted; cleanup finished")
        return 128 + stop.args[0]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
