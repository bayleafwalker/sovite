"""What ./dev test and ./dev pg take from .github/workflows/ci.yaml.

This is not a workflow interpreter. It accepts the shapes ./dev reproduces and
raises Drift, naming the job and the item, for anything else.
"""
from __future__ import annotations

import hashlib
import re

# Jobs with a postgres service, which ./dev pg runs.
DATABASE_JOBS = ("candidate-retention", "work-projection-postgresql", "resource-targets",
                 "execution-owner-postgresql")
# contract-support (Nix and a pinned Vuoro checkout) is not reproduced.
KNOWN_JOBS = {"test", "contract-support", *DATABASE_JOBS}
CHECKOUT, SETUP_PYTHON = "actions/checkout@v4", "actions/setup-python@v5"
SETUP_HELM = "azure/setup-helm@v4.3.0"
RUNNERS = ("ubuntu-latest", "ubuntu-24.04")
POSTGRES_OPTIONS = "--health-cmd pg_isready --health-interval 5s --health-timeout 5s --health-retries 12"

# Host preparation (sudo) that is never run here, by SHA-256 of the exact script.
# The value is the program whose probe, the script's last command, is run instead.
HOST_STEPS = {
    "e4dd594fbb469a39b292957852c2612a25de34c6a68ba3812f54140c111ecf13": "bwrap",
    "c70e8d189ddaadb63846757c5878cc96728c7bee535cc5fa9ace1a8312fa5a5a": "systemd-run",
}

TEST_SCRIPT = re.compile(
    r'python -m pytest(?: --junitxml="\$RUNNER_TEMP/results\.xml")?'
    r"(?:\npython - \"\$RUNNER_TEMP/results\.xml\" <<'PY'\n(?:(?!PY$).*\n)*PY)?", re.MULTILINE)
PYTEST = re.compile(r"python -m pytest(?: (?:tests/\w+\.py|-q|-rs|-o faulthandler_timeout=\d+))*")
DIAGNOSTICS = re.compile(
    r"python scripts/ci/pg_test_diagnostics\.py --timeout-seconds \d+ "
    r'--diagnostics-dir "\$\{RUNNER_TEMP\}/sovite-work-projection-\$\{GITHUB_RUN_ID\}-\$\{GITHUB_RUN_ATTEMPT\}"')
PIP = re.compile(r"pip install -r requirements\.lock && pip install -e '\.\[([a-z,-]+)\]'")
PULL = re.compile(r"docker pull ([A-Za-z0-9][\w./:@-]*)")
# A setup script makes one connection, first, and only runs statements on it.
SETUP = re.compile(
    r"python - <<'(\w+)'\nimport psycopg\n"
    r"with psycopg\.connect\('([^'\n]*)',autocommit=True\) as connection:\n"
    r"((?:    .*\n)+)\1")
SETUP_FORBIDDEN = re.compile(r"\bconnect\b|\bimport\b|__|host|\bport\b|://")
WORD = r"[A-Za-z0-9_.-]+"


class Drift(Exception):
    pass


def stop(where, item, detail=""):
    raise Drift(f".github/workflows/ci.yaml {where}: {item}. ./dev does not reproduce this; "
                "update scripts/dev_ci.py to match CI." + detail)


def unknown_step(where, script):
    detail = ""
    if "sudo " in script:
        detail = ("\nIt prepares the CI host. If ./dev may still run only its final probe, record this SHA-256 "
                  "in HOST_STEPS in scripts/dev_ci.py:\n" + hashlib.sha256(script.encode()).hexdigest())
    stop(where, "unknown or changed step", f"{detail}\nThe step's script:\n{script}")


def require_actions(job, where, *actions):
    """The tool stands in for these, so a job without one is a changed job."""
    used = {step.get("uses") for step in job["steps"]}
    for action in actions:
        if action not in used:
            stop(where, f"no {action} step")


def only(mapping, allowed, where):
    for key in mapping:
        if key not in allowed:
            stop(where, f"unsupported key {key!r}")


def check_workflow(workflow):
    # YAML 1.1 reads the key `on` as True.
    only(workflow, {"name", True, "permissions", "jobs"}, "(workflow level)")
    jobs = workflow["jobs"]
    for name in jobs:
        if name not in KNOWN_JOBS:
            stop(f"job {name}", "unknown job (new or renamed)")
    for name in sorted(KNOWN_JOBS - set(jobs)):
        stop(f"job {name}", "job is missing (removed or renamed)")
    if "services" in jobs["contract-support"]:
        stop("job contract-support", "new services")
    return jobs


def check_install(extras, optional, where):
    """The environment holds '.[test]'; another extra may only repeat what that has."""
    names = set(extras.split(","))
    if "test" not in names:
        stop(where, f"installs extras {extras!r} without 'test'")
    for name in sorted(names - {"test"}):
        if name not in optional or not set(optional[name]) <= set(optional["test"]):
            stop(where, f"extra {name!r} installs packages that the test environment does not have")


def steps_of(job, where):
    """Yield (where, name, script); actions that need nothing here are consumed."""
    for index, step in enumerate(job["steps"], 1):
        name = step.get("name", f"#{index}")
        at = f"{where}, step {name!r}"
        body = {key: value for key, value in step.items() if key != "name"}
        if "uses" in body:
            action = body["uses"]
            if action == CHECKOUT:
                only(body, {"uses"}, at)
            elif action == SETUP_PYTHON:
                if body != {"uses": action, "with": {"python-version": "3.12"}}:
                    stop(at, f"changed {action}")
            elif action == SETUP_HELM and where == "job test":
                if body != {"uses": action, "with": {"version": "v4.3.1"}}:
                    stop(at, f"changed {action}")
            elif action == "actions/upload-artifact@v4" and where != "job test":
                # Publishes diagnostics from CI; ./dev keeps them on disk instead.
                only(body, {"uses", "if", "with"}, at)
                only(body["with"], {"name", "path", "retention-days", "if-no-files-found"}, at)
                if body.get("if") != "always()":
                    stop(at, "changed condition")
            else:
                stop(at, f"unknown action {action!r}")
            continue
        only(body, {"run"}, at)
        script = body["run"].strip()
        if "${{" in script:
            stop(at, "uses a ${{ }} expression")
        yield at, name, script


def test_plan(workflow, optional):
    """CI's test job as ordered (kind, step name, script) actions."""
    job = check_workflow(workflow)["test"]
    only(job, {"runs-on", "timeout-minutes", "steps"}, "job test")
    if job["runs-on"] not in RUNNERS:
        stop("job test", f"runs-on {job['runs-on']!r}")
    require_actions(job, "job test", CHECKOUT, SETUP_PYTHON, SETUP_HELM)
    plan = []
    for at, name, script in steps_of(job, "job test"):
        install = PIP.fullmatch(script)
        host = HOST_STEPS.get(hashlib.sha256(script.encode()).hexdigest())
        if install:
            if install.group(1) != "test":
                stop(at, f"installs extras {install.group(1)!r}, not 'test'")
            plan.append(("install", name, script))
        elif host:
            plan.append((host, name, script))
        elif TEST_SCRIPT.fullmatch(script):
            plan.append(("pytest", name, script))
        elif script == "python scripts/validate_deployment.py":
            plan.append(("helm", name, script))
        else:
            unknown_step(at, script)
    for kind in ("install", "pytest"):
        if kind not in [action[0] for action in plan]:
            stop("job test", f"no {kind} step")
    return plan


def check_dsn(value, port, sockets, where):
    """Accept only connection strings whose port or socket ./dev replaces."""
    url = re.fullmatch(rf"postgresql\+psycopg://{WORD}:{WORD}@127\.0\.0\.1:(\d+)/{WORD}", value)
    if url and url.group(1) == port:
        return
    socket = re.fullmatch(rf"postgresql\+psycopg://{WORD}:{WORD}@/{WORD}\?host=(/tmp/[\w-]+)", value)
    if socket and socket.group(1) in sockets:
        return
    words = [word.partition("=") for word in value.split(" ")]
    fields = {key: text for key, _, text in words}
    if (len(fields) == len(words) and set(fields) <= {"host", "port", "user", "password", "dbname"}
            and all(re.fullmatch(WORD, text) for text in fields.values())
            and fields.get("host") == "127.0.0.1" and fields.get("port") == port):
        return
    stop(where, f"connection setting in a form or port that is not rewritten: {value!r}")


def database_job(name, job, optional):
    where = f"job {name}"
    only(job, {"runs-on", "timeout-minutes", "services", "env", "steps"}, where)
    if job["runs-on"] not in RUNNERS:
        stop(where, f"runs-on {job['runs-on']!r}")
    only(job["services"], {"postgres"}, f"{where}, services")
    service = job["services"]["postgres"]
    at = f"{where}, service postgres"
    only(service, {"image", "env", "ports", "volumes", "options"}, at)
    only(service["env"], {"POSTGRES_PASSWORD"}, f"{at}, env")
    password = str(service["env"]["POSTGRES_PASSWORD"])
    if not re.fullmatch(WORD, password):
        stop(at, "POSTGRES_PASSWORD is not a literal")
    if not re.fullmatch(r"postgres:\d+(\.\d+)*", service["image"]):
        stop(at, f"image {service['image']!r}")
    if " ".join(service.get("options", "").split()) != POSTGRES_OPTIONS:
        stop(at, "changed options")
    ports = service["ports"]
    mapping = re.fullmatch(r"(\d+):5432", str(ports[0])) if len(ports) == 1 else None
    if not mapping:
        stop(at, f"ports {ports!r}")
    port = mapping.group(1)
    volumes = service.get("volumes", [])
    sockets = []
    for volume in volumes:
        socket = re.fullmatch(r"(/tmp/[\w-]+):/var/run/postgresql", volume)
        if not socket:
            stop(at, f"volume {volume!r}")
        sockets.append(socket.group(1))
    env = {}
    for key, value in job.get("env", {}).items():
        value = str(value)
        if not re.fullmatch(r"SOVITE_[A-Z0-9_]+", key):
            stop(f"{where}, env", f"variable {key!r}")
        if value != "1":
            check_dsn(value, port, sockets, f"{where}, env {key}")
        env[key] = value
    require_actions(job, where, CHECKOUT, SETUP_PYTHON)
    actions, installs = [], 0
    for at, _, script in steps_of(job, where):
        install, pull, setup = PIP.fullmatch(script), PULL.fullmatch(script), SETUP.fullmatch(script)
        if install:
            check_install(install.group(1), optional, at)
            installs += 1
        elif pull:
            actions.append(("pull", pull.group(1)))
        elif setup and not SETUP_FORBIDDEN.search(setup.group(3)):
            check_dsn(setup.group(2), port, sockets, at)
            actions.append(("setup", script))
        elif PYTEST.fullmatch(script):
            actions.append(("test", script))
        elif DIAGNOSTICS.fullmatch(script):
            actions.append(("diagnostics", script))
        else:
            unknown_step(at, script)
    if not installs:
        stop(where, "no install step")
    if not {"test", "diagnostics"} & {kind for kind, _ in actions}:
        stop(where, "no test step")
    return {"image": service["image"], "password": password, "port": int(port), "sockets": sockets,
            "env": env, "actions": actions}


def database_jobs(workflow, optional):
    jobs = check_workflow(workflow)
    return {name: database_job(name, job, optional) for name, job in jobs.items() if name in DATABASE_JOBS}
