"""Protections of ./dev (scripts/dev.py, scripts/dev_ci.py). No Docker, uv or network."""
import copy
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import sys

import pytest
import yaml

from scripts import dev

dev_ci = dev.dev_ci
ROOT = Path(__file__).resolve().parents[1]
CURRENT = yaml.safe_load((ROOT / ".github/workflows/ci.yaml").read_text())
OPTIONAL = dev.optional_dependencies()
PROJECTION, OWNER = "work-projection-postgresql", "execution-owner-postgresql"


def read_all(workflow):
    return dev_ci.test_plan(workflow, OPTIONAL), dev_ci.database_jobs(workflow, OPTIONAL)


def test_current_workflow_is_understood():
    plan, jobs = read_all(CURRENT)
    assert set(jobs) == set(dev_ci.DATABASE_JOBS)
    assert {"install", "pytest"} <= {kind for kind, _, _ in plan}


def step(job, needle):
    return next(step for step in job["steps"] if needle in step.get("run", "") + step.get("uses", ""))


def drop(job, needle):
    job["steps"].remove(step(job, needle))


def edit(job, needle, old, new):
    found = step(job, needle)
    assert old in found["run"]
    found["run"] = found["run"].replace(old, new)


def service(job):
    return job["services"]["postgres"]


DRIFT = {
    "workflow env": ("workflow level", lambda w, j: w.update(env={"A": "1"})),
    "workflow defaults": ("workflow level", lambda w, j: w.update(defaults={})),
    "new job": ("job new-postgresql", lambda w, j: w["jobs"].update({"new-postgresql": {}})),
    "renamed job": ("job db", lambda w, j: w["jobs"].update(db=w["jobs"].pop(PROJECTION))),
    "removed job": ("job resource-targets", lambda w, j: w["jobs"].pop("resource-targets")),
    "contract services": ("contract-support", lambda w, j: w["jobs"]["contract-support"].update(services={})),
    "test env": ("job test: unsupported key 'env'", lambda w, j: w["jobs"]["test"].update(env={"A": "1"})),
    "test step env": ("unsupported key 'env'", lambda w, j: step(w["jobs"]["test"], "pytest").update(env={})),
    "test new step": ("job test", lambda w, j: w["jobs"]["test"]["steps"].append({"run": "make extra"})),
    "test second line": ("job test", lambda w, j: edit(w["jobs"]["test"], "python -m pytest", "pytest",
                                                       "pytest\nmake extra")),
    "test extras": ("installs extras", lambda w, j: edit(w["jobs"]["test"], "pip install", "[test]",
                                                         "[test,retention]")),
    "helm version": ("changed azure", lambda w, j: step(w["jobs"]["test"], "setup-helm").update(
        {"with": {"version": "v9"}})),
    "working directory": ("working-directory", lambda w, j: step(j, "pytest").update({"working-directory": "x"})),
    "step env": ("unsupported key 'env'", lambda w, j: step(j, "pytest").update(env={})),
    "step shell": ("unsupported key 'shell'", lambda w, j: step(j, "pytest").update(shell="sh")),
    "new action": ("unknown action", lambda w, j: j["steps"].append({"uses": "a/b@v1"})),
    "python version": ("changed actions/setup-python", lambda w, j: step(j, "setup-python").update(
        {"with": {"python-version": "3.13"}})),
    "no test python": ("no actions/setup-python", lambda w, j: drop(w["jobs"]["test"], "setup-python")),
    "no test helm": ("no azure/setup-helm", lambda w, j: drop(w["jobs"]["test"], "setup-helm")),
    "no test checkout": ("no actions/checkout", lambda w, j: drop(w["jobs"]["test"], "checkout")),
    "no job python": ("no actions/setup-python", lambda w, j: drop(j, "setup-python")),
    "job key": ("unsupported key 'container'", lambda w, j: j.update(container="x")),
    "second service": ("unsupported key 'redis'", lambda w, j: j["services"].update(redis={})),
    "service key": ("unsupported key 'db'", lambda w, j: j.update(services={"db": service(j)})),
    "service env": ("unsupported key 'TZ'", lambda w, j: service(j)["env"].update(TZ="UTC")),
    "service options": ("changed options", lambda w, j: service(j).update(options="--shm-size 1g")),
    "service command": ("unsupported key 'command'", lambda w, j: service(j).update(command="x")),
    "image": ("image", lambda w, j: service(j).update(image="postgis/postgis:16")),
    "extra install": ("unknown or changed step", lambda w, j: j["steps"].append({"run": "pip install x"})),
    "install line": ("unknown or changed step", lambda w, j: edit(j, "pip install", "'.[test]'",
                                                                  "'.[test]'\nalembic upgrade head")),
    "pytest line": ("unknown or changed step", lambda w, j: edit(j, "python -m pytest", "-q", "-q\nmake x")),
    "expression": ("${{ }}", lambda w, j: edit(j, "python -m pytest", "-q", "-q ${{ vars.X }}")),
    "env expression": ("not rewritten", lambda w, j: j["env"].update(SOVITE_X="${{ secrets.X }}")),
    "libpq variable": ("variable 'PGPORT'", lambda w, j: j["env"].update(PGPORT="1")),
}


@pytest.mark.parametrize("case", DRIFT)
def test_unreproduced_workflow_content_stops(case):
    message, change = DRIFT[case]
    workflow = copy.deepcopy(CURRENT)
    change(workflow, workflow["jobs"]["resource-targets"])
    with pytest.raises(dev_ci.Drift) as stopped:
        read_all(workflow)
    assert message in str(stopped.value)


@pytest.mark.parametrize("value", [
    "host=127.0.0.1 dbname=postgres user=postgres",
    "host=127.0.0.1 port = 5432 dbname=postgres",
    "host=localhost port=5432 dbname=postgres",
    "host=127.0.0.1 port=6000 dbname=postgres",
    "postgresql+psycopg://u:p@127.0.0.1/db",
    "postgresql+psycopg://u:p@localhost:5432/db",
    "postgresql+psycopg://u:p@127.0.0.1:5432/db?port=6000",
    "postgresql://u:p@[::1]:5432/db",
    "5432",
])
def test_port_forms_that_are_not_rewritten_stop(value):
    workflow = copy.deepcopy(CURRENT)
    workflow["jobs"][PROJECTION]["env"]["SOVITE_TEST_POSTGRES_URL"] = value
    with pytest.raises(dev_ci.Drift, match="not rewritten"):
        read_all(workflow)


@pytest.mark.parametrize("old,new", [
    (" port=5432", ""),
    ("port=5432", "port=6000"),
    ("CREATE DATABASE", "' ); psycopg.connect(); ('"),
])
def test_setup_script_connections_are_checked(old, new):
    workflow = copy.deepcopy(CURRENT)
    edit(workflow["jobs"][PROJECTION], "PYSETUP", old, new)
    with pytest.raises(dev_ci.Drift):
        read_all(workflow)


def test_extra_with_more_packages_than_test_stops():
    optional = {**OPTIONAL, "retention": [*OPTIONAL["retention"], "left-pad"]}
    with pytest.raises(dev_ci.Drift, match="retention"):
        dev_ci.database_jobs(CURRENT, optional)


def test_setup_installs_what_ci_installs_with_pip():
    commands = dev.install_commands()
    assert all(command[:4] == [str(dev.PYTHON), "-m", "pip", "install"] for command in commands)
    ci = " && ".join("pip install " + " ".join(c[-2:]).replace(".[test]", "'.[test]'") for c in commands)
    assert ci == step(CURRENT["jobs"]["test"], "pip install")["run"]


def run_full_test(monkeypatch, *, tools, probed=(0, "")):
    ran = []
    monkeypatch.setattr(dev, "require_helm", lambda: None)
    monkeypatch.setattr(dev, "inside_environment", lambda *a: None)
    monkeypatch.setattr(dev, "validate_deployment", lambda a: ran.append("helm") or 0)
    monkeypatch.setattr(dev.shutil, "which", lambda name, path=None: "/x/" + name if name in tools else None)

    def shell(script, env):
        assert env["RUNNER_TEMP"]
        ran.append(script)
        return 0

    monkeypatch.setattr(dev, "shell", shell)
    monkeypatch.setattr(dev, "probe", lambda command, env: ran.append(command) or probed)
    return ran, lambda: dev.full_test([])


def test_full_test_runs_probes_then_tests_without_sudo(monkeypatch):
    ran, call = run_full_test(monkeypatch, tools={"bwrap", "git", "systemd-run", "docker"})
    assert call() == 0
    assert [script.split()[0] for script in ran] == ["bwrap", "systemd-run", "python", "helm"]
    assert "--junitxml" in ran[2] and "Coordinator end-to-end sessions" in ran[2]
    assert not any("sudo" in script for script in ran)
    # The probes test a capability, not where a distribution keeps a program.
    assert ran[0].endswith(" -- true") and "/bin/" not in ran[0] + ran[1]


def test_real_probe_reports_status_and_error():
    status, output = dev.probe("echo why >&2; exit 7", dict(os.environ))
    assert (status, output) == (7, "why")


@pytest.mark.parametrize("tools,probed,expected", [
    ({"git", "systemd-run"}, (0, ""), ["bwrap probe failed", "not on PATH: bwrap", "nix shell nixpkgs#bubblewrap"]),
    ({"bwrap", "git", "systemd-run"}, (1, "bwrap: boom"), ["bwrap probe failed", "-- true", "bwrap: boom",
                                                          "package is bubblewrap"]),
])
def test_failed_probe_names_itself_its_error_and_the_fix(monkeypatch, tools, probed, expected):
    ran, call = run_full_test(monkeypatch, tools=tools, probed=probed)
    with pytest.raises(dev.DevError) as stopped:
        call()
    for text in [*expected, "skipped or cannot run"]:
        assert text in str(stopped.value)
    assert not any(script.startswith("python") or script == "helm" for script in ran)


def test_changed_host_step_says_what_to_record(monkeypatch):
    workflow = copy.deepcopy(CURRENT)
    edit(workflow["jobs"]["test"], "apt-get install", "bubblewrap", "bubblewrap jq")
    with pytest.raises(dev_ci.Drift, match="prerequisites") as stopped:
        dev_ci.test_plan(workflow, OPTIONAL)
    advice, _, script = str(stopped.value).partition("\nThe step's script:\n")
    assert "HOST_STEPS in scripts/dev_ci.py" in advice and script.endswith("-- true")
    # Recording the printed hash is all it takes.
    monkeypatch.setitem(dev_ci.HOST_STEPS, advice.split()[-1], "bwrap")
    dev_ci.test_plan(workflow, OPTIONAL)


class FakeDocker:
    def __init__(self):
        self.containers, self.removed = {}, []

    def __call__(self, command, *arguments, **_):
        out = ""
        if command == "run":
            name = arguments[arguments.index("--name") + 1]
            label = arguments[arguments.index("--label") + 1].partition("=")[2]
            self.containers[name] = ("running", label)
        elif command == "port":
            out = "127.0.0.1:40000\n"
        elif command == "ps":
            out = "".join(f"id-{n}\t{n}\t{s}\t{label}\n" for n, (s, label) in self.containers.items())
        elif command == "rm":
            name = arguments[-1].removeprefix("id-")
            self.removed.append(name)
            self.containers.pop(name, None)
        return subprocess.CompletedProcess([], 0, out, "")


@pytest.fixture
def fake_docker(monkeypatch, tmp_path):
    fake = FakeDocker()
    monkeypatch.setattr(dev, "docker", fake)
    monkeypatch.setattr(dev, "LOCKS", tmp_path / "locks")
    return fake


def test_only_abandoned_containers_of_this_tree_are_removed(fake_docker, monkeypatch, tmp_path):
    stream, label = dev.claim("mine")
    fake_docker.containers["mine"] = ("running", label)
    fake_docker.containers["elsewhere"] = ("running", label)  # no lock file in this tree
    dev.remove_stale_containers()
    assert fake_docker.removed == []  # held, whatever PID namespace the owner is in

    stream.close()
    shutil.copytree(dev.LOCKS, tmp_path / "copy")  # a copied tree has other inodes
    with monkeypatch.context() as patched:
        patched.setattr(dev, "LOCKS", tmp_path / "copy")
        dev.remove_stale_containers()
    with monkeypatch.context() as patched:
        patched.setattr(dev, "boot_id", lambda: "other-machine")
        dev.remove_stale_containers()
    assert fake_docker.removed == []

    dev.remove_stale_containers()
    assert fake_docker.removed == ["mine"]
    assert not (dev.LOCKS / "mine.lock").exists()


def test_a_running_job_owns_its_container(fake_docker, monkeypatch):
    during = []

    def shell(script, env):
        dev.remove_stale_containers()
        during.append((list(fake_docker.removed), len(fake_docker.containers)))
        return 0

    monkeypatch.setattr(dev, "shell", shell)
    monkeypatch.setattr(dev, "ensure_image", lambda image: None)
    monkeypatch.setattr(dev, "wait_for_postgres", lambda *a: None)
    job = dev_ci.database_jobs(CURRENT, OPTIONAL)["candidate-retention"]
    assert dev.run_job("candidate-retention", job, []) == 0
    assert during == [([], 1)]
    assert len(fake_docker.removed) == 1 and list(dev.LOCKS.iterdir()) == []


def candidate_job(monkeypatch):
    monkeypatch.setattr(dev, "ensure_image", lambda image: None)
    monkeypatch.setattr(dev, "wait_for_postgres", lambda *a: None)
    monkeypatch.setattr(dev, "shell", lambda script, env: 0)
    return dev_ci.database_jobs(CURRENT, OPTIONAL)["candidate-retention"]


@pytest.mark.parametrize("failure", [dev.Interrupted(2), subprocess.TimeoutExpired("docker run", 120),
                                     dev.DevError("docker run failed")])
def test_the_record_outlives_an_unfinished_docker_run(fake_docker, monkeypatch, failure):
    job = candidate_job(monkeypatch)
    late = []

    def docker(command, *arguments, **options):
        if command == "run":  # the request reaches the daemon, which has not created anything yet
            late.extend(arguments)
            raise failure
        return fake_docker(command, *arguments, **options)

    monkeypatch.setattr(dev, "docker", docker)
    with pytest.raises(type(failure)):
        dev.run_job("candidate-retention", job, [])
    assert len(list(dev.LOCKS.iterdir())) == 1

    fake_docker("run", *late)  # now the daemon creates it
    (name, (_, label)), = fake_docker.containers.items()
    fake_docker.containers[name] = ("created", label)
    fake_docker.removed.clear()
    dev.remove_stale_containers()
    assert fake_docker.removed == [name] and not list(dev.LOCKS.iterdir())


@pytest.mark.parametrize("during", ["run", "rm"])  # the first signal is handled once, so one at a time
def test_an_interrupt_waits_for_docker_and_leaves_nothing(fake_docker, monkeypatch, during):
    job = candidate_job(monkeypatch)
    finished = []

    def docker(command, *arguments, **options):
        result = fake_docker(command, *arguments, **options)
        if command == during:
            signal.raise_signal(signal.SIGINT)
            finished.append(command)  # not reached if the signal is delivered at once
        return result

    monkeypatch.setattr(dev, "docker", docker)
    previous = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        dev.interrupt_handlers()
        with pytest.raises(dev.Interrupted):
            dev.run_job("candidate-retention", job, [])
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    assert finished == [during]
    assert not fake_docker.containers and not list(dev.LOCKS.iterdir())


def test_docker_is_outside_the_terminal_process_group(monkeypatch):
    seen = {}
    monkeypatch.setattr(dev.subprocess, "run",
                        lambda command, **options: seen.update(options) or subprocess.CompletedProcess([], 0, "", ""))
    dev.docker("run")
    assert seen["start_new_session"] is True


@pytest.mark.parametrize("state,removed", [("created", True), ("exited", True), ("running", False),
                                           ("paused", False)])
def test_after_a_reboot_only_unused_containers_are_removed(fake_docker, monkeypatch, state, removed):
    stream, label = dev.claim("old")
    stream.close()
    fake_docker.containers["old"] = (state, label)
    monkeypatch.setattr(dev, "boot_id", lambda: "next-boot")
    dev.remove_stale_containers()
    assert fake_docker.removed == (["old"] if removed else [])


@pytest.mark.parametrize("override", [False, True])
def test_local_state_directory(monkeypatch, tmp_path, override):
    (tmp_path / "scripts").mkdir()
    for name in ("local_platform.py", "installation.py"):
        shutil.copy(ROOT / "scripts" / name, tmp_path / "scripts" / name)
    (tmp_path / "real").mkdir()
    (tmp_path / ".state").mkdir()
    (tmp_path / ".state" / "local").symlink_to(tmp_path / "real")
    monkeypatch.syspath_prepend(str(tmp_path / "scripts"))
    monkeypatch.delenv("SOVITE_LOCAL_STATE", raising=False)
    if override:
        monkeypatch.setenv("SOVITE_LOCAL_STATE", str(tmp_path / ".state" / "local"))
    local = runpy.run_path(str(tmp_path / "scripts" / "local_platform.py"))["LOCAL"]
    # Without the override the symlink path is kept, as before ./dev existed.
    assert local == ((tmp_path / "real").resolve() if override else tmp_path.resolve() / ".state" / "local")
