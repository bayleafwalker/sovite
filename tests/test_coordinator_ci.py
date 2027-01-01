from pathlib import Path

import yaml


def test_hosted_runner_prepares_userns_before_probe():
    workflow = Path(__file__).parents[1] / ".github/workflows/ci.yaml"
    job = yaml.safe_load(workflow.read_text())["jobs"]["test"]
    assert job["runs-on"] == "ubuntu-24.04"
    commands = [line.strip() for step in job["steps"] for line in step.get("run", "").splitlines()]
    prepare = commands.index("sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0")
    assert commands[prepare - 1] == "if test -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns; then"
    probe = next(i for i, line in enumerate(commands) if line.startswith("bwrap --unshare-all "))
    suite = next(i for i, line in enumerate(commands) if line.startswith("python -m pytest "))
    assert prepare < probe < suite
