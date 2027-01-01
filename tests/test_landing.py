"""A real coordinator export, released artifact, audit database and bare remote."""
import asyncio
import json
import subprocess
import sys
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from sovite import cli, coordinator_session as coordinator, landing as owner
from sovite.db import AuditEvent
from sovite.landing import Refusal, landing
from sovite.worker import Worker
from test_coordinator_session import bundle_for, git
from test_result_access import configure, installed


class Crash(BaseException):
    pass


class Fake:
    def __init__(self, remote):
        self.remote = remote
        self.effects = []
        self.crash = self.error = self.pr = None
        self.done = False
        self.verifications = 0

    def after(self, step):
        if self.crash == step:
            self.crash = None
            raise Crash

    def fetch(self, path, target):
        git(path, "fetch", str(self.remote), target)
        return git(path, "rev-parse", "FETCH_HEAD")

    def push(self, path, branch, head):
        if branch not in git(self.remote, "show-ref"):
            git(path, "push", str(self.remote), f"{head}:refs/heads/{branch}")
            self.effects.append("push")
        assert git(self.remote, "rev-parse", branch) == head
        self.after("push")

    def pull(self, branch, head, target, *, create):
        if not self.pr:
            assert create
            self.pr = branch, head, target
            self.effects.append("pull")
        assert self.pr == (branch, head, target)
        self.after("pull")
        return 12

    def merged(self, number, head):
        assert number == 12 and head == self.pr[1]
        return self.done

    def verify(self, number, head, target, checks, reviewer):
        assert (number, target, checks, reviewer) == (12, "main", ["ci"], "peer")
        assert git(self.remote, "rev-parse", self.pr[0]) == head
        self.verifications += 1
        self.after("verify")
        if self.error:
            raise Refusal(self.error)

    def merge(self, number, head):
        assert not self.done and number == 12
        old = git(self.remote, "rev-parse", "main")
        tree = git(self.remote, "merge-tree", "--write-tree", old, head)
        commit = git(self.remote, "commit-tree", tree, "-p", old, "-p", head, "-m", "merged")
        git(self.remote, "update-ref", "refs/heads/main", commit, old)
        self.effects.append("merge")
        self.done = True
        self.after("merge")


@pytest.fixture
def setup(installed, tmp_path, monkeypatch):
    platform, _ = installed
    source, remote = tmp_path / "source", tmp_path / "remote.git"
    source.mkdir()
    git(source, "init", "-b", "main")
    (source / "src").mkdir()
    (source / "src/base").write_text("base")
    git(source, "add", ".")
    git(source, "commit", "-m", "base")
    git(source, "clone", "--bare", ".", str(remote))
    fake = Fake(remote)
    monkeypatch.setattr(owner, "make_forge", lambda grant: fake)
    monkeypatch.setattr(coordinator, "_boundary", lambda *args: [])

    async def transfer(runner, path, base, ref):
        return subprocess.check_output(["git", "-C", str(path), "bundle", "create", "-", ref, "^" + base])

    monkeypatch.setattr(coordinator, "_transfer", transfer)

    def start(change="src/base", restore=False, omit=None, scan=True, **options):
        bundle = bundle_for(remote, "claude")
        repo = bundle["harnesses"][0]["repository"]
        repo["allowed_areas"] += [".github", ".forgejo", ".gitea"]
        repo["landing"] = dict(repository="forgejo:org/synthetic", origin="https://forge.invalid",
                               target="main", required_checks=["ci"], reviewer="peer",
                               accept_forgejo_release_authority="write-repository-spans-files-prs-and-releases")
        repo["landing"].update(options)
        if omit == "landing":
            del repo["landing"]
        elif omit:
            del repo["landing"][omit]
        configure(platform, bundle, return_contract="class-aware")
        row = platform.submit("incident-forensics", "edit", "cloud-codex", "land", "C0")
        worker = Worker(platform)
        job = worker.claim()

        async def edit(self, recipe, task, work, *args):
            file = work / change
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("changed")
            git(work, "add", ".")
            git(work, "commit", "-m", "changed")
            if restore:
                git(work, "rm", change)
                git(work, "commit", "-m", "restore")
                (work / "src/base").write_text("clean")
                git(work, "commit", "-am", "final")

        monkeypatch.setattr(coordinator.AdapterRunner, "launch_coordinator", edit)
        packet = dict(schema_version=coordinator.PACKET_SCHEMA, job_id=row.id,
                      attempt_id=f"{row.id}-{job.attempts}", binding_id=job.resolved["harness"]["id"],
                      workspace_id="development", repository_id=repo["id"], base_sha=row.resolved["coordinator_base"],
                      allowed_areas=repo["allowed_areas"], deadline=datetime.fromtimestamp(
                          2100000000, timezone.utc).isoformat(), generation=row.generation, fence=job.execution_fence)
        root = tmp_path / "scratch"
        root.mkdir()
        result = asyncio.run(coordinator._attempt(root, row.resolved, "edit", packet, 1000000, "fake-secret"))
        if not scan:
            del result["credential_scan"]
        worker.finish(row.id, artifact=platform.store.put(row.id, result), fence=job.execution_fence)
        return row.receipt

    return platform, start, fake, source


@pytest.mark.parametrize("step", owner.STEPS)
def test_resume_after_effect_before_receipt(setup, step):
    platform, start, fake, _ = setup
    receipt = start()
    fake.crash = step
    with pytest.raises(Crash):
        landing(platform, receipt, "run")
    status = landing(platform, receipt, "status")
    assert status["state"] == step + "_in_progress"
    assert status["history"][-1]["kind"] == "landing.intent"
    for _ in range(2):
        assert landing(platform, receipt, "run") == {"state": "merged", "number": 12}
    assert fake.effects == ["push", "pull", "merge"]
    events = landing(platform, receipt, "status")["history"]
    assert [e["step"] for e in events] == [s for s in owner.STEPS for _ in range(2)]
    assert all(r["intent"] == i["sequence"] for i, r in zip(events[::2], events[1::2]))
    assert "fake-secret" not in json.dumps(events) and "bundle_base64" not in json.dumps(events)
    assert git(fake.remote, "show", "main:src/base") == "changed"


@pytest.mark.parametrize("options,code", [
    ({"omit": "landing"}, "landing_not_granted"),
    ({"omit": "accept_forgejo_release_authority"}, "forgejo_gap_not_accepted"),
    ({"omit": "reviewer"}, "review_condition_missing"),
    ({"omit": "required_checks"}, "checks_missing"),
    ({"target": "other"}, "target_denied"),
    ({"excluded_paths": ["src/base"]}, "path_excluded"),
    ({"scan": False}, "credential_scan_required"),
    *[({"change": f"{p}/workflows/run.yml", "restore": True}, "path_excluded")
      for p in (".github", ".gitea", ".forgejo")],
])
def test_refuse_before_push(setup, options, code):
    platform, start, fake, _ = setup
    receipt = start(**options)
    with pytest.raises(Refusal, match=code):
        landing(platform, receipt, "run")
    assert not fake.effects


def test_explicit_workflow_grant_and_target(setup):
    platform, start, fake, _ = setup
    receipt = start(change=".forgejo/workflows/test.yml", allow_workflows=True)
    with pytest.raises(Refusal, match="target_denied"):
        landing(platform, receipt, "run", "release")
    assert not fake.effects
    assert landing(platform, receipt, "run")["state"] == "merged"


@pytest.mark.parametrize("error", ["checks_failed", "checks_missing", "review_missing", "checks_pending"])
def test_verify_refusal_and_resume(setup, error):
    platform, start, fake, _ = setup
    receipt = start()
    fake.error = error
    with pytest.raises(Refusal, match=error):
        landing(platform, receipt, "run")
    assert fake.effects == ["push", "pull"]
    fake.error = None
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert fake.verifications == 3


@pytest.mark.parametrize("move", ["diverged", "conflict", "clean"])
def test_moving_main(setup, move):
    platform, start, fake, source = setup
    receipt = start()
    if move == "diverged":
        git(source, "checkout", "--orphan", "new")
    (source / ("src/base" if move == "conflict" else "other")).write_text("movement")
    git(source, "add", ".")
    git(source, "commit", "-m", "advance")
    git(fake.remote, "fetch", str(source), "HEAD")
    git(fake.remote, "update-ref", "refs/heads/main", "FETCH_HEAD")
    if move == "clean":
        assert landing(platform, receipt, "run")["state"] == "merged"
        assert git(fake.remote, "show", "main:other") == "movement"
    else:
        with pytest.raises(Refusal, match="rebase_needed"):
            landing(platform, receipt, "run")
        assert not fake.effects


@pytest.mark.parametrize("forge", [True, False])
def test_forged_or_replayed_receipt(setup, forge):
    platform, start, fake, _ = setup
    receipt = start()
    fake.error = "checks_pending"
    with pytest.raises(Refusal):
        landing(platform, receipt, "run")
    with platform.db.sessions.begin() as s:
        event = s.scalars(select(AuditEvent).where(AuditEvent.action == "landing.receipt")).first()
        if forge:
            event.detail = {**event.detail, "outcome": "forged"}
        else:
            platform.db.audit(s, "operator", event.action, event.target, event.detail)
    with pytest.raises(Refusal, match="history_invalid"):
        landing(platform, receipt, "run")
    assert not fake.done


def test_abandon_and_cli_status(setup, monkeypatch, capsys):
    platform, start, fake, _ = setup
    receipt = start()
    fake.crash = "pull"
    with pytest.raises(Crash):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "abandon")["state"] == "abandoned"
    assert landing(platform, receipt, "run")["state"] == "abandoned"
    assert not fake.done
    monkeypatch.setattr(cli.Settings, "from_env", lambda: platform.settings)
    monkeypatch.setattr(sys, "argv", ["sovite", "landing", "status", receipt])
    cli.main()
    assert json.loads(capsys.readouterr().out)["state"] == "abandoned"


@pytest.mark.parametrize("reason", ["coordinator_development_only", "coordinator_synthetic_only"])
def test_runtime_boundary_even_after_release(setup, monkeypatch, reason):
    platform, start, fake, _ = setup
    receipt = start()
    authorize = platform.authorize_existing_job

    def change(*args, **kwargs):
        recipe = authorize(*args, **kwargs)
        if reason == "coordinator_development_only":
            recipe["mode"] = "enforced"
        else:
            recipe["harness"]["repository"]["synthetic"] = False
        return recipe

    monkeypatch.setattr(platform, "authorize_existing_job", change)
    with pytest.raises(Refusal, match=reason):
        landing(platform, receipt, "run")
    assert not fake.effects


def test_recheck_at_merge_and_wait(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    monkeypatch.setattr(owner.time, "sleep", lambda seconds: None)
    verify = fake.verify

    def changing(*args):
        verify(*args)
        if fake.verifications == 1:
            raise Refusal("checks_pending")
        if fake.verifications == 3:
            raise Refusal("checks_failed")

    fake.verify = changing
    with pytest.raises(Refusal, match="checks_failed"):
        landing(platform, receipt, "run", wait=60)
    assert fake.verifications == 3 and not fake.done
    assert landing(platform, receipt, "run")["state"] == "merged"


def test_abandon_resolves_lost_merge_ack(setup):
    platform, start, fake, _ = setup
    receipt = start()
    merge = fake.merge

    def lost(*args):
        merge(*args)
        raise OSError("private upstream text")

    fake.merge = lost
    with pytest.raises(Refusal, match="landing_unavailable"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "abandon")["state"] == "merged"
    assert "private upstream" not in json.dumps(landing(platform, receipt, "status"))


def test_artifact_substitution(setup):
    from sovite.db import Job
    platform, start, fake, _ = setup
    receipt = start()
    with platform.db.sessions.begin() as s:
        job = s.scalar(select(Job).where(Job.receipt == receipt))
        job.artifact_key, job.artifact_sha256 = platform.store.put(job.id, {"fake": True})
    with pytest.raises(Refusal, match="release_invalid"):
        landing(platform, receipt, "run")
    assert not fake.effects


def test_main_rename_cannot_redirect_into_exclusion(setup):
    platform, start, fake, source = setup
    receipt = start(excluded_paths=["src/protected"])
    git(source, "mv", "src/base", "src/protected")
    git(source, "commit", "-m", "move")
    git(fake.remote, "fetch", str(source), "main:main")
    with pytest.raises(Refusal, match="path_excluded"):
        landing(platform, receipt, "run")
    assert not fake.effects


def test_literal_secret_refused_by_session_before_release(setup):
    platform, start, fake, _ = setup
    with pytest.raises(coordinator.RuntimeFailure) as error:
        start(change="src/fake-secret", restore=True)
    assert error.value.code == "coordinator_credential_in_result"
    assert not fake.effects


def test_revoked_authority_blocks_resume_but_preserves_history(setup):
    platform, start, fake, _ = setup
    receipt = start()
    fake.error = "review_missing"
    with pytest.raises(Refusal, match="review_missing"):
        landing(platform, receipt, "run")
    platform.inhibit("incident-forensics", "fixture revocation")
    fake.error = None
    with pytest.raises(Refusal, match="authority_revoked"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["history"][-1]["outcome"] == "review_missing"
    assert not fake.done
