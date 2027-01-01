import asyncio
import base64
import hashlib
import shutil
import subprocess

import pytest

from sovite import policy
from sovite.worker import Worker
from test_result_access import installed, configure
from test_subscription_providers import provider_bundle, provision_auth
from test_workflow_admission import request


def bundle_for(mirror, cli="codex"):
    bundle = provider_bundle(cli + "-subscription")
    bundle["harnesses"][0].update(kind="coordinator-" + cli, repository={
        "id": "fixture", "mirror_root": str(mirror), "branch": "main", "synthetic": True,
        "allowed_areas": ["src"]})
    return bundle


@pytest.mark.parametrize("synthetic", [False, None])
def test_synthetic_required(synthetic):
    bundle = bundle_for("/mirror")
    repo = bundle["harnesses"][0]["repository"]
    if synthetic is None:
        del repo["synthetic"]
    else:
        repo["synthetic"] = synthetic
    with pytest.raises(policy.PolicyError, match="declared synthetic") as error:
        policy.validate_bundle(bundle)
    assert error.value.code == "coordinator_synthetic_only"


def test_development_required():
    bundle = bundle_for("/mirror")
    bundle["mode"] = "enforced"
    with pytest.raises(policy.PolicyError, match="development mode") as error:
        policy.validate_bundle(bundle)
    assert error.value.code == "coordinator_development_only"


def git(path, *args):
    return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Test", "-c", "user.email=t@example.invalid",
                                    "-C", str(path), *args], text=True).strip()


@pytest.mark.skipif(not shutil.which("bwrap"), reason="requires Bubblewrap")
@pytest.mark.parametrize("cli,extra,error", [
    ("codex", "", None), ("claude", "", None),
    ("claude", "echo dirty > src/dirty", "coordinator_dirty_candidate"),
    ("codex", "git switch -qc other", "coordinator_branch_changed"),
    ("codex", "echo outside > other; git add other; git commit -qm outside", "coordinator_candidate_ineligible"),
])
def test_coordinator_session(installed, tmp_path, cli, extra, error, monkeypatch):
    platform, _ = installed
    src = tmp_path / "source"
    src.mkdir()
    git(src, "init", "-b", "main")
    (src / "src").mkdir()
    (src / "src/base").write_text("initial")
    git(src, "add", ".")
    git(src, "commit", "-m", "initial")
    base = git(src, "rev-parse", "HEAD")
    mirror = tmp_path / "mirror.git"
    git(src, "clone", "--bare", ".", str(mirror))
    bundle = bundle_for(mirror, cli)
    executable = tmp_path / cli
    executable.write_text(f"""#!/bin/sh
set -eu
test "$PWD" = /work
test ! -e '{mirror}'
test -z "$(git remote)"
test -z "${{FJ_TOKEN:-}}"
test "$(git rev-parse HEAD)" = {base}
if (echo escaped > '{tmp_path}/escaped'); then exit 1; fi
case "$*" in
  *workspace-write*features.shell_tool=true*) test -f "$CODEX_HOME/auth.json" ;;
  *--tools*Bash*) test "$CLAUDE_CODE_OAUTH_TOKEN" = test-token ;;
  *) exit 2 ;;
esac
echo changed > src/change
git add src/change
git commit -qm changed
{extra}
echo '{{"subtype":"success","result":"ok"}}'
""")
    executable.chmod(0o700)
    bundle["harnesses"][0]["executable"] = str(executable)
    provision_auth(monkeypatch, tmp_path)
    monkeypatch.setenv("TEST_CLAUDE_TOKEN", "test-token")
    monkeypatch.setenv("FJ_TOKEN", "must-not-inherit")
    configure(platform, bundle, return_contract="class-aware")
    row = platform.submit("incident-forensics", "edit", "cloud-codex", "coordinator-test", "C0")
    assert row.resolved["coordinator_base"] == base
    git(src, "commit", "--allow-empty", "-m", "advance")
    git(mirror, "fetch", str(src), "main:main")
    refs = git(mirror, "show-ref")
    worker = Worker(platform)
    asyncio.run(worker.execute(worker.claim()))
    job = platform.get_job(row.id)
    assert git(mirror, "show-ref") == refs
    assert not (tmp_path / "escaped").exists()
    url = "/api/coordinator-sessions/" + row.receipt
    assert request(platform, "GET", url, token=platform.settings.caller_tokens["stranger"]).status_code == 404
    record = request(platform, "GET", url, token=platform.settings.caller_tokens["cloud-codex"]).json()
    if error:
        assert job.status == record["outcome"] == "failed"
        assert job.error_code == error and not job.artifact_key
        assert record["head"] is None and record["base"] == base
        assert record["start"] <= record["stop"]
        return
    assert job.status == "completed", job.error_code
    response = request(platform, "POST", "/mcp", token=platform.settings.caller_tokens["cloud-codex"],
        json={"jsonrpc":"2.0", "id":1, "method":"tools/call",
              "params":{"name":"task_status", "arguments":{"receipt": row.receipt}}})
    result = response.json()["result"]["structuredContent"]["result"]
    session, candidate = result["session"], result["candidate"]
    assert session == record
    assert session["base"] == base and session["head"] == candidate["tip_sha"] != base
    assert session["harness"] == "coordinator-" + cli
    assert session["model"] == bundle["models"][0]["model"]
    assert session["start"] <= session["stop"] and session["outcome"] == "completed"
    assert candidate["receipt_projection"]["changed_paths"] == ["src/change"]
    assert "fence" not in candidate["receipt_projection"]
    data = base64.b64decode(candidate["bundle_base64"])
    assert hashlib.sha256(data).hexdigest() == candidate["bundle_sha256"]
    path = tmp_path / "candidate.bundle"
    path.write_bytes(data)
    git(src, "bundle", "verify", str(path))
    git(src, "fetch", str(path), "refs/heads/" + session["branch"])
    assert git(src, "rev-parse", "FETCH_HEAD^") == base
    assert git(src, "show", "FETCH_HEAD:src/change") == "changed"


def test_coordinator_requires_explicit_selection():
    from sovite.route_policy import installed_binding_exclusion
    bundle = bundle_for("/mirror")
    harness = bundle["harnesses"][0]
    model = bundle["models"][0]
    assert policy.native_harness_kind(harness) is None  # fixed answer-only service cannot launch it
    assert installed_binding_exclusion({"selector": {}}, model, harness, []) == "coordinator_requires_explicit_selection"
    assert installed_binding_exclusion({"harness_kind": "coordinator-codex"}, model, harness, []) is None
    harness["kind"] = "native-codex"
    with pytest.raises(policy.PolicyError, match="Only coordinator"):
        policy.validate_bundle(bundle)


def test_coordinator_missing_branch_refused_at_admission(installed, tmp_path):
    from sovite.service import PlatformError
    platform, _ = installed
    mirror = tmp_path / "empty.git"
    git(tmp_path, "init", "--bare", str(mirror))
    configure(platform, bundle_for(mirror))
    with pytest.raises(PlatformError) as error:
        platform.submit("incident-forensics", "edit", "cloud-codex", "missing-branch", "C0")
    assert error.value.code == "coordinator_base_unavailable"
