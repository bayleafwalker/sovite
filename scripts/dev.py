#!/usr/bin/env python3
"""Per-worktree development commands behind ./dev (see docs/DEVELOPMENT.md).

Only the standard library is used until the worktree environment exists.
"""
from __future__ import annotations

from collections import Counter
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
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
VENV = ROOT / ".venv"
PYTHON = VENV / "bin" / "python"
STAMP = VENV / ".sovite-dev-stamp"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yaml"
# CI installs '.[test]' in most jobs and '.[test,retention]' for candidate retention.
EXTRAS = "test,retention"
# Default for ./dev check: policy, caller discovery, MCP, CLI, workflow and Compose boundaries.
FAST_TESTS = (
    "tests/test_policy.py", "tests/test_policy_v1alpha2.py", "tests/test_route_policy.py",
    "tests/test_discovery.py", "tests/test_mcp_envelope.py", "tests/test_cli_help.py",
    "tests/test_attempt_lineage.py", "tests/test_workflows.py", "tests/test_workflow_examples.py",
    "tests/test_compose_boundaries.py",
)
# Jobs whose tests accept only the port CI publishes. Other jobs get a free port.
FIXED_PORT_JOBS = {"work-projection-postgresql", "execution-owner-postgresql"}
LABEL = "sovite.dev.owner"

USAGE = """usage: ./dev <command> [arguments]

  setup [--force]          create or refresh .venv (Python 3.12, CI's install)
  check [FILE|-k EXPR]     focused tests; with neither, a fast subset
  test [pytest args]       CI's main test job: full pytest, then the Helm check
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

def fingerprint():
    digest = hashlib.sha256()
    for name in ("requirements.lock", "pyproject.toml"):
        digest.update((ROOT / name).read_bytes())
    # The root is included because a copied .venv still points at its old tree.
    digest.update(f"{ROOT}\0{EXTRAS}\0{sys.version_info[:2]}".encode())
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
        say(f"creating {VENV} (first use of a package needs network)")
        env = {**os.environ, "UV_LINK_MODE": os.environ.get("UV_LINK_MODE", "copy")}
        env.pop("VIRTUAL_ENV", None)
        pip = ["uv", "pip", "install", "--python", str(PYTHON)]
        for command in (
            ["uv", "venv", "--quiet", "--clear", "--seed", "--python", sys.executable, str(VENV)],
            [*pip, "-r", "requirements.lock"],
            [*pip, "-e", f".[{EXTRAS}]"],
        ):
            if subprocess.run(command, cwd=ROOT, env=env).returncode:
                raise DevError("environment setup failed in: " + shlex.join(command)
                               + "\nThe first run needs network access to PyPI and github.com, and git on PATH.")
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


def run(command, *, env, stdin_text=None):
    """Run in its own session so that an interrupt can end the whole tree."""
    process = subprocess.Popen(command, cwd=ROOT, env=env, start_new_session=True,
                               stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL, text=True)
    try:
        if stdin_text is not None:
            process.stdin.write(stdin_text)
            process.stdin.close()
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


def full_test(arguments):
    require_helm()
    if not shutil.which("docker"):
        say("warning: docker is not on PATH, so the Compose render test will skip (CI runs it)")
    setup()
    status = pytest(arguments)
    if arguments:
        return status
    return status or validate_deployment([])


def validate_deployment(arguments):
    require_helm()
    setup()
    return run([str(PYTHON), "scripts/validate_deployment.py", *arguments], env=clean_environment())


def smoke(arguments):
    setup()
    return run([str(PYTHON), "scripts/dev_smoke.py", *arguments], env=clean_environment())


# --- PostgreSQL jobs ---------------------------------------------------------

def load_jobs():
    import yaml  # available inside the environment only
    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    return {name: job for name, job in jobs.items() if "postgres" in job.get("services", {})}


def process_start(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[19]
    except (OSError, IndexError):
        return ""


def docker(*arguments, check=True, timeout=120):
    result = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise DevError(f"docker {arguments[0]} failed: {result.stderr.strip()[-500:]}")
    return result


def remove_stale_containers():
    """Remove databases left by a run that was killed without a chance to clean up."""
    listing = docker("ps", "-a", "--filter", f"label={LABEL}", "--format", '{{.ID}} {{.Label "' + LABEL + '"}}')
    for line in listing.stdout.splitlines():
        container, _, owner = line.partition(" ")
        pid, _, started = owner.partition(":")
        if pid.isdigit() and process_start(int(pid)) != started:
            say(f"removing abandoned test database {container}")
            docker("rm", "-f", "-v", container, check=False)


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
    service = job["services"]["postgres"]
    password = service["env"]["POSTGRES_PASSWORD"]
    ci_port = int(str(service["ports"][0]).split(":")[0])
    image = service["image"]
    ensure_image(image)
    work = Path(tempfile.mkdtemp(prefix="sovite-pg-", dir="/tmp"))
    work.chmod(0o755)
    container = None
    port_lock = None
    keep_work = False
    try:
        if name in FIXED_PORT_JOBS:
            port_lock = lock_port(ci_port)
            publish = f"127.0.0.1:{ci_port}:5432"
        else:
            publish = "127.0.0.1::5432"
        mounts, sockets = [], {}
        for index, volume in enumerate(service.get("volumes", [])):
            source, target = volume.split(":", 1)
            local = work / f"socket{index}"
            local.mkdir()
            mounts += ["-v", f"{local}:{target}"]
            sockets[source] = str(local)
        container = "sovite-dev-pg-" + secrets.token_hex(6)
        docker("run", "-d", "--pull=never", "--name", container,
               "--label", f"{LABEL}={os.getpid()}:{process_start(os.getpid())}",
               "-e", "POSTGRES_PASSWORD=" + password, "-p", publish, *mounts, image)
        port = int(docker("port", container, "5432/tcp").stdout.split()[0].rsplit(":", 1)[1])
        wait_for_postgres(container, port, password)

        def localize(text):
            for source, local in sockets.items():
                text = text.replace(source, local)
            if port != ci_port:
                text = text.replace(f"port={ci_port}", f"port={port}").replace(f":{ci_port}/", f":{port}/")
            return text

        env = clean_environment()
        env.update({key: localize(str(value)) for key, value in job.get("env", {}).items()})
        env.update(RUNNER_TEMP=str(work), GITHUB_RUN_ID="local", GITHUB_RUN_ATTEMPT="1")
        # The report gives counts and skip reasons even where pytest output is suppressed.
        report = work / "junit.xml"
        env["PYTEST_ADDOPTS"] = shlex.join(["-rs", f"--junitxml={report}", *extra])

        for step in job["steps"]:
            script = step.get("run", "").strip()
            if not script or script.startswith("pip install"):
                continue
            heredoc = re.fullmatch(r"python - <<'(\w+)'\n(.*)\n\1", script, re.DOTALL)
            if heredoc:
                status = run([str(PYTHON), "-"], env=env, stdin_text=localize(heredoc.group(2)))
            elif script.startswith("docker pull "):
                ensure_image(script.split()[2])
                continue
            elif script.startswith(("python -m pytest ", "python scripts/ci/pg_test_diagnostics.py ")):
                status = run(["bash", "-euo", "pipefail", "-c", localize(script)], env=env)
                summarize(report)
                if status and "pg_test_diagnostics.py" in script:
                    keep_work = True
                    say(f"diagnostics kept under {work} (the CI supervisor discards raw pytest output; "
                        "narrow the rerun with -- -k EXPR)")
            else:
                raise DevError(f"job {name} has a step ./dev pg does not understand; update scripts/dev.py:\n{script}")
            if status:
                return status
        return 0
    finally:
        if container:
            for source in sockets.values():
                # The image gives the socket directory to its own user; let it be deleted.
                for mount in mounts[1::2]:
                    if mount.startswith(source + ":"):
                        target = mount.split(":", 1)[1]
                        docker("exec", "-u", "root", container, "sh", "-c",
                               'rm -f "$1"/.s.PGSQL.*; chown "$2" "$1"; chmod 700 "$1"', "sh",
                               target, f"{os.getuid()}:{os.getgid()}", check=False)
            docker("rm", "-f", "-v", container, check=False)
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
    setup()
    if Path(sys.prefix) != VENV:  # re-run inside the environment, which has PyYAML and psycopg
        os.execv(str(PYTHON), [str(PYTHON), __file__, "pg", *arguments])
    jobs = load_jobs()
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
    except DevError as error:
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
