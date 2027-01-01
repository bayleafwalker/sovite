"""A real coordinator export, released artifact, audit database and bare remote."""
import asyncio
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sovite import landing_forge as ports
import json
import subprocess
import sys
from types import SimpleNamespace
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select

from sovite import cli, coordinator_session as coordinator, landing as owner
from sovite.db import AuditEvent
from sovite.landing import Refusal
from sovite.worker import Worker
from test_coordinator_session import bundle_for, git
from test_result_access import configure, installed


class Crash(BaseException):
    pass


def landing(platform, receipt, action, *args, **kwargs):
    if action == "run" and "approval" not in kwargs:
        message = owner.landing(platform, receipt, "review-input", *args)["message"]
        kwargs["approval"] = platform.peer.sign(message.encode()).hex()
    return owner.landing(platform, receipt, action, *args, **kwargs)


class Fake:
    """POST /v1/landings with a separate Git object database."""
    def __init__(self, remote):
        self.remote = remote
        self.effects = []
        self.requests = []
        self.crash = self.pr = self.commit = None
        self.checks = "success"
        self.override = {}
        self.verifications = 0
        self.required_checks = ["ci"]
        self.target = "main"
        self.require_approving_review = False
        self.capabilities = {"repo.write", "pr.manage", "pr.read", "pr.merge"}
        self.active = True
        self.http = 200
        self.elsewhere = False
        self.max_commits = 100

    @property
    def done(self):
        return bool(self.commit)

    def limits(self, base, head):
        # Count paths per commit, including changes reverted later. Only the
        # directories along a changed path need comparison on each side.
        names = comparisons = entries = paths = 0
        seen = set()
        for commit in git(self.remote, "rev-list", base + ".." + head).splitlines():
            changed = git(self.remote, "diff", "-z", "--no-renames", "--name-only",
                          commit + "^", commit).split("\0")
            directories = set()
            for path in filter(None, changed):
                parts = path.split("/")
                if any(len(part.encode()) > 255 for part in parts):
                    return "name-too-long"
                if len(path.encode()) > 4096:
                    return "path-too-long"
                if len(parts) > 65:
                    return "tree-too-deep"
                directories.update("/".join(parts[:i]) for i in range(len(parts)))
                names += len(path.encode())
                paths += 1
            if paths > 5000 or names > 512 * 1024:
                return "too-many-changed-paths"
            comparisons += len(directories)
            if comparisons > 5000:
                return "candidate-too-large"
            for revision in (commit, commit + "^"):
                for line in git(self.remote, "ls-tree", "-rtd", revision).splitlines() + [
                        "040000 tree " + git(self.remote, "rev-parse", revision + "^{tree}") + "\t"]:
                    meta, name = line.split("\t", 1)
                    tree = meta.split()[-1]
                    if name in directories and tree not in seen:
                        seen.add(tree)
                        count = len(git(self.remote, "ls-tree", tree).splitlines())
                        entries += count
                        if count > 10000 or entries > 100000:
                            return "too-many-entries"
        return None

    def post(self, body):
        payload = json.loads(body)
        self.requests.append(payload)
        step, branch, head = (payload[k] for k in ("operation", "branch", "head"))
        assert branch.startswith("session/") and branch.count("/") == 1
        assert payload["repository"] in ("forgejo:org/synthetic", "github:org/synthetic")
        answer = dict(payload)
        answer.update(outcome="succeeded", landing_id="lnd_fixture", repeated=step in self.effects,
                      reason_code=None, message="secret upstream", pull_request=None, state=None,
                      checks=None, merge_commit=None, target=self.target,
                      require_approving_review=self.require_approving_review)
        if self.http != 200 or len(body) > 8 * 1024 * 1024:
            return (self.http if self.http != 200 else 400), {}
        if not self.active:
            return 200, dict(answer, outcome="refused", reason_code="context-no-longer-active")
        if dict(publish="repo.write", pull="pr.manage", status="pr.read", merge="pr.merge")[step] not in self.capabilities:
            return 200, dict(answer, outcome="refused", reason_code="delegation-capability-excluded")
        if step == "publish":
            ids = set()
            commits = [o for o in payload["objects"] if o["type"] == "commit"]
            if len(commits) > self.max_commits:
                return 200, dict(answer, outcome="refused", reason_code="candidate-too-large")
            if any(len(base64.b64decode(c["data"])) > 65536 for c in commits):
                return 200, dict(answer, outcome="refused", reason_code="commit-too-large")
            for item in answer.pop("objects"):
                oid = subprocess.check_output(["git", "-C", str(self.remote), "hash-object", "-w",
                                               "-t", item["type"], "--stdin"],
                                              input=base64.b64decode(item["data"], validate=True))
                ids.add(oid.decode().strip())
            base = answer.pop("base")
            assert ids == set(git(self.remote, "rev-list", "--objects", "--no-object-names",
                                  base + ".." + head).splitlines())
            if reason := self.limits(base, head):
                return 200, dict(answer, outcome="refused", reason_code=reason)
            if step not in self.effects:
                git(self.remote, "update-ref", "refs/heads/" + branch, head, "0" * 40)
                self.effects.append(step)
        else:
            assert set(payload) == {"operation", "repository", "branch", "head"}
            if git(self.remote, "rev-parse", branch) != head:
                return 200, dict(answer, outcome="refused", reason_code="head-sha-mismatch")
            if step == "pull" and not self.pr:
                self.pr = branch, head
                self.effects.append(step)
            if self.pr != (branch, head):
                return 200, dict(answer, outcome="refused", reason_code="pull-request-missing")
            answer["required_checks"] = self.required_checks
            if step == "status":
                answer["target_seen"] = git(self.remote, "rev-parse", self.target + ("^" if self.done else ""))
                if self.done:
                    answer["merged_onto"] = answer["target_seen"]
                self.verifications += 1
                answer["checks"] = self.checks
            if step == "merge" and not self.done:
                if self.checks != "success":
                    return 200, dict(answer, outcome="refused", reason_code="checks-not-successful")
                old = git(self.remote, "rev-parse", self.target)
                tree = git(self.remote, "merge-tree", "--write-tree", old, head)
                self.commit = git(self.remote, "commit-tree", tree, "-p", old, "-p", head, "-m", "merged")
                if self.elsewhere:
                    git(self.remote, "update-ref", "refs/heads/other", self.commit)
                    answer.update(outcome="failed", reason_code="merged-into-another-branch")
                else:
                    git(self.remote, "update-ref", "refs/heads/" + self.target, self.commit, old)
                    answer.update(target_seen=old, merged_onto=old)
                self.effects.append(step)
            answer.update(pull_request=12, state="merged" if self.done else "open", merge_commit=self.commit)
        if self.elsewhere and self.done:
            answer.update(outcome="failed", reason_code="merged-into-another-branch")
        if self.crash == step:
            self.crash = None
            raise Crash
        return 200, dict(answer, **self.override.get(step, {}))


@pytest.fixture
def setup(installed, tmp_path, monkeypatch, request):
    platform, _ = installed
    if getattr(request, "param", None) == "postgresql":
        from sovite.service import Platform
        url = os.environ.get("SOVITE_TEST_POSTGRES_URL")
        if not url:
            if os.environ.get("SOVITE_RESOURCE_REQUIRE_PG") == "1":
                pytest.fail("Landing needs PostgreSQL in resource-targets")
            pytest.skip("No disposable PostgreSQL supplied")
        admin = create_engine(url)
        schema = "landing_" + uuid.uuid4().hex
        with admin.begin() as conn:
            conn.exec_driver_sql(f'CREATE SCHEMA "{schema}"')

        def cleanup():
            platform.db.engine.dispose()
            with admin.begin() as conn:
                conn.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
            admin.dispose()

        request.addfinalizer(cleanup)
        platform.settings.database_url = url
        platform.settings.database_schema = schema
        platform = Platform(platform.settings)
        platform.db.migrate()
        platform.initialize()
    source, remote = tmp_path / "source", tmp_path / "remote.git"
    source.mkdir()
    git(source, "init", "-b", "main")
    (source / "src").mkdir()
    (source / "src/base").write_text("base")
    git(source, "add", ".")
    git(source, "commit", "-m", "base")
    git(source, "clone", "--bare", ".", str(remote))
    forge = tmp_path / "forge.git"
    git(source, "clone", "--bare", ".", str(forge))
    fake = Fake(forge)
    fake.mirror = remote
    platform.peer = Ed25519PrivateKey.generate()
    monkeypatch.setattr(ports, "post", fake.post)
    monkeypatch.setattr(coordinator, "_boundary", lambda *args: [])

    async def transfer(runner, path, base, ref):
        return subprocess.check_output(["git", "-C", str(path), "bundle", "create", "-", ref, "^" + base])

    monkeypatch.setattr(coordinator, "_transfer", transfer)

    def start(change="src/base", restore=False, omit=None, scan=True, synthetic=True, **options):
        bundle = bundle_for(remote, "claude")
        repo = bundle["harnesses"][0]["repository"]
        repo["allowed_areas"] += [".github", ".forgejo", ".gitea"]
        repo["synthetic"] = synthetic
        repo["landing"] = dict(repository="forgejo:org/synthetic", attempt_branches="session/*",
                               target="main", required_checks=["ci"], reviewer="peer",
                               review_key=platform.peer.public_key().public_bytes_raw().hex())
        repo["landing"].update(options)
        if omit == "landing":
            del repo["landing"]
        elif omit:
            del repo["landing"][omit]
        configure(platform, bundle, return_contract="class-aware")
        row = platform.submit("incident-forensics", "edit", "cloud-codex", "land-" + str(len(fake.requests)), "C0")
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
        root = tmp_path / row.id
        root.mkdir()
        result = asyncio.run(coordinator._attempt(root, row.resolved, "edit", packet, 1000000, "fake-secret"))
        if scan == "forged":
            result["candidate"]["bundle_sha256"] = result["credential_scan"] = "0" * 64
        if not scan:
            del result["credential_scan"]
        elif scan == "other":
            result["credential_scan"] = "0" * 64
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
    assert status["state"] == ("unresolved" if step == "merge" else step + "_in_progress")
    assert status["history"][-1]["kind"] == "landing.invoke"
    for _ in range(2):
        assert landing(platform, receipt, "run") == {"state": "merged", "number": 12}
    assert fake.effects == ["publish", "pull", "merge"]
    events = landing(platform, receipt, "status")["history"]
    assert [e["step"] for e in events if e["kind"] == "landing.invoke"] == (
        ["publish", "pull", "status", "merge", "status"] if step == "merge"
        else list(owner.STEPS[:owner.STEPS.index(step)+1]) + list(owner.STEPS[owner.STEPS.index(step):]))
    for i, v, r in zip(events[::3], events[1::3], events[2::3]):
        assert r["invoked"] and r["intent"] == v["intent"] == i["sequence"]
    assert "fake-secret" not in json.dumps(events) and "bundle_base64" not in json.dumps(events)
    assert git(fake.remote, "show", "main:src/base") == "changed"


@pytest.mark.parametrize("options,code", [
    ({"omit": "landing"}, "landing_not_granted"),
    ({"omit": "review_key"}, "review_condition_missing"),
    ({"omit": "reviewer"}, "review_condition_missing"),
    ({"excluded_paths": ["src/base"]}, "path_excluded"),
    ({"scan": "forged"}, "candidate_invalid"),
    ({"excluded_paths": ["SRC/BASE"]}, "path_excluded"),
    ({"excluded_paths": ["src/base/child"]}, "path_excluded"),
    ({"scan": False}, "credential_scan_required"),
    ({"scan": "other"}, "credential_scan_required"),
    *[({"change": f"{p}/workflows/run.yml", "restore": True}, "path_excluded")
      for p in (".github", ".gitea", ".forgejo")],
])
def test_refuse_before_push(setup, options, code):
    platform, start, fake, _ = setup
    receipt = start(**options)
    with pytest.raises(Refusal, match=code):
        landing(platform, receipt, "run")
    assert not fake.effects
    status = landing(platform, receipt, "status")
    denial = status["denials"][-1]
    assert denial["reason_code"] == code and denial["subject"] == "cloud-codex"
    assert denial["actor"] == owner.pwd.getpwuid(os.getuid()).pw_name
    assert denial["repository"] and len(denial["head"]) == 40
    if code in owner.INTRINSIC:
        assert status["state"] == "refused"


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
    fake.checks = error.removeprefix("checks_") if error.startswith("checks_") else "success"
    with pytest.raises(Refusal, match=error):
        landing(platform, receipt, "run", **({"approval": None} if error == "review_missing" else {}))
    assert fake.effects == ["publish", "pull"]
    event = landing(platform, receipt, "status")["history"][-1]
    assert event["step"] == "status" and event["reason_code"] == error
    fake.checks = "success"
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert fake.verifications == 2


@pytest.mark.parametrize("move", ["diverged", "conflict", "clean"])
def test_moving_main(setup, move):
    platform, start, fake, source = setup
    receipt = start(repository="local:org/synthetic")
    fake.remote = fake.mirror
    if move == "diverged":
        git(source, "checkout", "--orphan", "new")
    (source / ("src/base" if move == "conflict" else "other")).write_text("movement")
    git(source, "add", ".")
    git(source, "commit", "-m", "advance")
    git(fake.remote, "fetch", str(source), "HEAD")
    git(fake.remote, "update-ref", "refs/heads/main", "FETCH_HEAD")
    if move == "clean":
        with pytest.raises(Refusal, match="checks_missing"):
            landing(platform, receipt, "run")
        mark_check(platform, receipt, fake.remote)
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
    fake.checks = "pending"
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
    fake.checks = "pending"
    monkeypatch.setattr(owner, "time", SimpleNamespace(
        monotonic=owner.time.monotonic, sleep=lambda seconds: setattr(fake, "checks", "failed")))
    with pytest.raises(Refusal, match="checks_failed"):
        landing(platform, receipt, "run", wait=60)
    assert fake.verifications == 2 and not fake.done
    fake.checks = "success"
    assert landing(platform, receipt, "run")["state"] == "merged"


def test_abandon_does_not_guess_lost_merge_ack(setup):
    platform, start, fake, _ = setup
    receipt = start()
    fake.override["merge"] = dict(outcome="unknown", reason_code="forge-outcome-unknown")
    with pytest.raises(Refusal, match="forge-outcome-unknown"):
        landing(platform, receipt, "run")
    with pytest.raises(Refusal, match="merge_unresolved"):
        landing(platform, receipt, "abandon")
    fake.override.clear()
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert fake.effects.count("merge") == 1
    assert "secret upstream" not in json.dumps(landing(platform, receipt, "status"))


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
    git(fake.mirror, "fetch", str(source), "main:main")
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

    with pytest.raises(Refusal, match="review_missing"):
        landing(platform, receipt, "run", approval=None)
    platform.inhibit("incident-forensics", "fixture revocation")
    fake.checks = "success"
    with pytest.raises(Refusal, match="authority_revoked"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["history"][-1]["reason_code"] == "review_missing"
    assert not fake.done
    assert landing(platform, receipt, "abandon")["state"] == "abandoned"


def mark_check(platform, receipt, mirror):
    message = json.loads(landing(platform, receipt, "review-input")["message"])
    binding = message["binding"]
    git(mirror, "update-ref", ports.check_ref("ci"), binding["head"])


@pytest.mark.parametrize("kind", ["local", "forgejo", "github"])
def test_synthetic_landing(setup, kind):
    platform, start, fake, source = setup
    receipt = start(repository=kind + ":org/synthetic")
    (source / "src/base").write_text("unscanned")
    remote = fake.remote
    if kind == "local":
        remote = fake.mirror
        with pytest.raises(Refusal, match="checks_missing"):
            landing(platform, receipt, "run")
        mark_check(platform, receipt, remote)
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert git(remote, "show", "main:src/base") == "changed"
    assert bool(fake.requests) == (kind != "local")


@pytest.mark.parametrize("step", owner.STEPS)
def test_delegation_denial_holds_attempt(setup, step):
    platform, start, fake, _ = setup
    receipt = start()
    fake.capabilities.remove(dict(publish="repo.write", pull="pr.manage", status="pr.read", merge="pr.merge")[step])
    with pytest.raises(Refusal, match="delegation-capability-excluded") as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == ("unknown" if step == "merge" else "unfinished")
    assert landing(platform, receipt, "status")["state"] == ("unresolved" if step == "merge" else step)
    assert not fake.done


def test_review_exact_binding_and_changed_head(setup):
    platform, start, fake, _ = setup
    receipt = start()
    message = json.loads(landing(platform, receipt, "review-input")["message"])
    binding = message["binding"]
    wrong = platform.peer.sign(owner.review_input(dict(binding, head="0" * 40))).hex()
    with pytest.raises(Refusal, match="review_invalid"):
        landing(platform, receipt, "run", approval=wrong)
    assert fake.effects == ["publish", "pull"]
    git(fake.remote, "update-ref", "refs/heads/" + binding["branch"], binding["base"])
    with pytest.raises(Refusal, match="head-sha-mismatch"):
        landing(platform, receipt, "run")
    assert not fake.done


def test_no_checks_and_retryable_broker_failure(setup):
    platform, start, fake, _ = setup
    receipt = start()
    fake.override["status"] = dict(outcome="failed", reason_code="forge-read-failed")
    with pytest.raises(Refusal, match="forge-read-failed"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["history"][-1]["outcome"] == "failed"
    fake.override.clear()
    fake.checks = "none-possible"
    with pytest.raises(Refusal, match="checks_missing"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["history"][-1]["outcome"] == "unfinished"
    assert not fake.done


def test_one_owner_until_abandon(setup):
    platform, start, fake, _ = setup
    first = start()
    with pytest.raises(Refusal, match="review_missing"):
        landing(platform, first, "run", approval=None)
    second = start()
    with pytest.raises(Refusal, match="repository_busy"):
        landing(platform, second, "run")
    assert len(fake.requests) == 3
    landing(platform, first, "abandon")
    fake.pr = None
    fake.effects.clear()
    assert landing(platform, second, "run")["state"] == "merged"


@pytest.mark.parametrize("state", ["operator_required", "unresolved"])
def test_merge_holds_repository(setup, state):
    platform, start, fake, _ = setup
    first = start()
    if state == "operator_required":
        fake.override["merge"] = dict(merged_onto="0" * 40)
    else:
        fake.override["merge"] = dict(outcome="unknown", reason_code="merge-unverified",
                                      state=None, merge_commit=None)
    with pytest.raises(Refusal):
        landing(platform, first, "run")
    assert landing(platform, first, "status")["state"] == state
    count = len(fake.requests)
    with pytest.raises(Refusal, match="repository_busy"):
        landing(platform, start(), "run")
    assert len(fake.requests) == count


def test_real_admission_requires_explicit_forge_policy(setup):
    from sovite import policy
    platform, start, fake, _ = setup
    with pytest.raises(policy.PolicyError, match="declared synthetic"):
        policy.check_coordinator("development", {"repository": {"synthetic": False, "landing": {
            "repository": "github:org/sample"}}})
    with pytest.raises(policy.PolicyError, match="declared synthetic"):
        policy.check_coordinator("development", {"repository": {"synthetic": False, "landing": {
            "repository": "local:org/sample", "admit_real": True}}})
    with pytest.raises(policy.PolicyError, match="broker_review"):
        policy.check_coordinator("development", {"repository": {"synthetic": False, "landing": {
            "repository": "github:org/sample", "admit_real": True}}})
    receipt = start(synthetic=False, admit_real=True, broker_review="required")
    fake.require_approving_review = True
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert fake.done


def test_broker_cannot_skip_status_or_claim_a_different_pull(setup):
    platform, start, fake, _ = setup
    receipt = start()
    for change in (dict(state="merged"), dict(pull_request=45), dict(landing_id="lnd_other")):
        fake.override["status"] = change
        with pytest.raises(Refusal) as error:
            landing(platform, receipt, "run")
        assert error.value.outcome == "unknown"
        assert not fake.done
    fake.override.clear()
    fake.override["merge"] = dict(reason_code="target-moved-at-merge")
    with pytest.raises(Refusal, match="target-moved-at-merge") as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == "failed"
    assert landing(platform, receipt, "status")["state"] == "operator_required"


def test_local_lost_ack_and_stale_check(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start(repository="local:org/synthetic")
    with pytest.raises(Refusal, match="checks_missing"):
        landing(platform, receipt, "run")
    mark_check(platform, receipt, fake.mirror)
    original = ports.Local.execute

    def lose_ack(self, operation, *args):
        answer = original(self, operation, *args)
        if operation == "merge":
            raise Crash
        return answer

    with monkeypatch.context() as patch:
        patch.setattr(ports.Local, "execute", lose_ack)
        with pytest.raises(Crash):
            landing(platform, receipt, "run")
    merged = git(fake.mirror, "rev-parse", "main")
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert git(fake.mirror, "rev-parse", "main") == merged


@pytest.mark.parametrize("options", [
    {"target": "mian"}, {"target": "refs/heads/main"}, {"required_checks": []},
    {"required_checks": ["*"]}, {"omit": "required_checks"},
    *[{"excluded_paths": [p]} for p in ("deploy/", "*.yml", "!file", "a//b", "../a",
                                         "a/ b", "a\\b", "a/.", "a" * 256, ".git", "a/.git/x", ".GiT", "a.",
                                         "é", "a:b", "a$b", "a~1", "a#", "a'b", "/a", "a /b")],
    *[{"attempt_branches": p} for p in ("*/x", "s*/x", "single", "a/**", "a//b", "refs/x",
                                         "a/..", "a/.x", "a/b.", "a/b.lock", "a/?", "a/@",
                                         "a/b..c", "a/" + "x" * 199)],
])
def test_activation_rejects_bad_landing(options):
    from sovite import policy
    bundle = bundle_for("/mirror")
    grant = dict(repository="local:org/sample", target="main", required_checks=["ci"],
                 attempt_branches="session/*")
    if "omit" in options:
        del grant[options["omit"]]
    else:
        grant.update(options)
    bundle["harnesses"][0]["repository"]["landing"] = grant
    with pytest.raises(policy.PolicyError):
        policy.validate_bundle(bundle)


def test_local_ignores_mirror_commands_and_rewrites(setup, tmp_path):
    platform, start, fake, _ = setup
    receipt = start(repository="local:org/synthetic")
    marker = tmp_path / "ran"
    git(fake.mirror, "config", "protocol.ext.allow", "always")
    git(fake.mirror, "config", f"url.ext::touch {marker} %.insteadOf", "/")
    git(fake.mirror, "config", "core.fsmonitor", f"touch {marker}")
    git(fake.mirror, "config", "url.file:///missing.insteadOf", "/tmp/")
    with pytest.raises(Refusal, match="checks_missing"):
        landing(platform, receipt, "run")
    mark_check(platform, receipt, fake.mirror)
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert not marker.exists()
    assert ports._git_env()["GIT_ALLOW_PROTOCOL"] == "file"


@pytest.mark.parametrize("setup", ["sqlite", "postgresql"], indirect=True)
def test_audit_writer_during_port(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    blocked, release = Event(), Event()

    def post(body):
        if json.loads(body)["operation"] == "publish":
            blocked.set()
            assert release.wait(30)
        return fake.post(body)

    def write():
        with platform.db.sessions.begin() as session:
            platform.db.audit(session, "other", "concurrent", "fixture")

    monkeypatch.setattr(ports, "post", post)
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(landing, platform, receipt, "run")
        try:
            assert blocked.wait(30)
            pool.submit(write).result(timeout=10)
            with pytest.raises(Refusal, match="landing_busy"):
                owner.landing(platform, receipt, "abandon")
        finally:
            release.set()
        assert running.result()["state"] == "merged"
    assert platform.db.verify_audit()["valid"]


def test_lost_merge_then_untrusted_reads(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    fake.crash = "merge"
    with pytest.raises(Crash):
        landing(platform, receipt, "run")
    assert fake.done

    def unresolved():
        with pytest.raises(Refusal) as error:
            owner.landing(platform, receipt, "run")
        assert error.value.outcome == "unknown"
        assert landing(platform, receipt, "status")["state"] == "unresolved"
        with pytest.raises(Refusal, match="merge_unresolved"):
            landing(platform, receipt, "abandon")

    for fake.http in (401, 403, 409):
        unresolved()
    fake.http, fake.active = 200, False
    unresolved()
    fake.active = True
    for change in (dict(head="0" * 40), dict(landing_id="lnd_other"), dict(pull_request=99),
                   dict(repeated=None), dict(outcome="unknown", reason_code="token_secret")):
        fake.override["status"] = change
        unresolved()
    fake.override.clear()
    with monkeypatch.context() as patch:
        patch.setattr(ports, "post", lambda body: (_ for _ in ()).throw(TimeoutError()))
        unresolved()
    assert "token_secret" not in json.dumps(landing(platform, receipt, "status"))
    second = start()
    with pytest.raises(Refusal, match="repository_busy"):
        landing(platform, second, "run")
    assert owner.landing(platform, receipt, "run")["state"] == "merged"
    assert sum(r["operation"] == "merge" for r in fake.requests) == 1


@pytest.mark.parametrize("state,real", [("open", False), ("closed", False), ("moved", False), ("moved", True)])
def test_delayed_merge(setup, state, real, monkeypatch):
    platform, start, fake, _ = setup
    options = dict(synthetic=False, admit_real=True, broker_review="not_required") if real else {}
    receipt = start(**options)
    held = []

    def delay(body):
        if json.loads(body)["operation"] == "merge":
            held.append(body)
            raise TimeoutError
        return fake.post(body)

    monkeypatch.setattr(ports, "post", delay)
    fake.override["status"] = {}
    for attempt in range(2):
        if attempt and state == "moved":
            tip = git(fake.remote, "commit-tree", "main^{tree}", "-p", "main", "-m", "advance")
            git(fake.remote, "update-ref", "refs/heads/main", tip)
        elif attempt:
            fake.override["status"]["state"] = state
        with pytest.raises(Refusal) as error:
            landing(platform, receipt, "run")
        assert error.value.outcome == "unknown"
        assert landing(platform, receipt, "status")["state"] == "unresolved"
    with pytest.raises(Refusal, match="repository_busy"):
        landing(platform, start(**options), "run")
    with pytest.raises(Refusal, match="merge_unresolved"):
        landing(platform, receipt, "abandon")
    fake.override.clear()
    fake.post(held[0])
    if state == "moved":
        with pytest.raises(Refusal, match="policy_mismatch"):
            owner.landing(platform, receipt, "run")
        status = landing(platform, receipt, "status")
        assert status["state"] == "operator_required"
        answer = status["history"][-1]["answer"]
        assert answer["state"] == "merged" and answer["merged_onto"] == tip
        assert answer["merge_commit"] == git(fake.remote, "rev-parse", "main")
    else:
        assert owner.landing(platform, receipt, "run")["state"] == "merged"
    assert len(held) == 1 and fake.done


@pytest.mark.parametrize("reason,outcome", [
    ("review-missing", "refused"), ("checks-not-successful", "refused"),
    ("pull-request-not-mergeable", "refused"), ("forge-read-failed", "refused"),
    ("forge-read-failed", "failed"),
])
def test_precondition_retry(setup, monkeypatch, reason, outcome):
    platform, start, fake, _ = setup
    receipt = start()

    def refuse(body):
        request = json.loads(body)
        if request["operation"] == "merge":
            return 200, dict(request, outcome=outcome, reason_code=reason,
                             landing_id="lnd_fixture", repeated=False)
        return fake.post(body)

    with monkeypatch.context() as patch:
        patch.setattr(ports, "post", refuse)
        with pytest.raises(Refusal, match=reason) as error:
            landing(platform, receipt, "run")
        assert error.value.outcome == "unfinished"
    assert landing(platform, receipt, "status")["state"] == "status"
    assert landing(platform, receipt, "run")["state"] == "merged"
    assert fake.verifications == 2 and fake.effects.count("merge") == 1


@pytest.mark.parametrize("step", ["status", "merge"])
@pytest.mark.parametrize("state", ["open", "closed"])
def test_uncertainty_precedes_policy_comparison(step, state):
    progress = owner.Progress(state="unresolved" if step == "status" else "ready", number=4, landing_id="id")
    answer = dict(landing_id="id", number=4, outcome="succeeded", state=state,
                  target_match=False, review_match=False, checks_match=False)
    assert owner.decide(progress, step, answer, {}, {}, None, None, real=True)[:2] == ("unresolved", "unknown")


@pytest.mark.parametrize("reason,outcome,repeated", [
    ("review-missing", "unknown", False),
    ("review-missing", "refused", True),
    ("forge-merge-refused", "refused", False),
])
def test_merge_refusal_not_retryable(reason, outcome, repeated):
    progress = owner.Progress(state="ready", number=4, landing_id="id")
    answer = dict(landing_id="id", number=4, outcome=outcome, reason_code=reason, repeated=repeated)
    assert owner.decide(progress, "merge", answer, {}, {}, None, None) == ("unresolved", "unknown", reason)


def test_killed_before_call(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()

    def kill(body):
        if json.loads(body)["operation"] == "merge":
            raise Crash
        return fake.post(body)

    with monkeypatch.context() as patch:
        patch.setattr(ports, "post", kill)
        with pytest.raises(Crash):
            landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["state"] == "unresolved"
    with pytest.raises(Refusal, match="pull_still_open"):
        owner.landing(platform, receipt, "run")
    assert not fake.done


@pytest.mark.parametrize("result", ["merged_elsewhere", "merged_by_other"])
def test_distinct_ends(setup, result):
    platform, start, fake, _ = setup
    receipt = start()
    if result == "merged_elsewhere":
        fake.elsewhere = True
    else:
        fake.override["status"] = dict(state="merged", merge_commit="1" * 40)
    with pytest.raises(Refusal) as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == "failed"
    assert landing(platform, receipt, "status")["state"] == result
    assert landing(platform, receipt, "abandon")["state"] == result
    with pytest.raises(Refusal) as repeat:
        owner.landing(platform, receipt, "run")
    assert repeat.value.outcome == "failed"


@pytest.mark.parametrize("change", ["target_seen", "merged_onto", "required_checks"])
def test_policy_disagreement_and_resolve(setup, change, monkeypatch, capsys):
    platform, start, fake, _ = setup
    receipt = start()
    fake.override["merge"] = {change: ["other"] if change == "required_checks" else "0" * 40}
    with pytest.raises(Refusal) as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == "failed" and fake.done
    assert landing(platform, receipt, "status")["state"] == "operator_required"
    with pytest.raises(Refusal, match="merge_unresolved"):
        landing(platform, receipt, "abandon")
    platform.inhibit("incident-forensics", "fixture")
    monkeypatch.setattr(cli.Settings, "from_env", lambda: platform.settings)
    monkeypatch.setattr(sys, "argv", ["sovite", "landing", "resolve", receipt, "--observed", "merged",
                                     "--target-head", fake.commit])
    for action in ("resolve", "status", "run"):
        sys.argv[2] = action
        with pytest.raises(SystemExit) as exit:
            cli.main()
        assert exit.value.code == 7
        result = json.loads(capsys.readouterr().out)
        assert result["state"] == "operator_declared" and result["declared"] == "merged"
        assert result["resolved_by"] == owner.pwd.getpwuid(os.getuid()).pw_name
        assert not result["confirmed"]
    event = landing(platform, receipt, "status")["history"][-1]
    assert event["actor"] == owner.pwd.getpwuid(os.getuid()).pw_name
    assert event["target_head"] == fake.commit and not event["invoked"]


@pytest.mark.parametrize("event", ["failed_checks", "revoked", "conflict", "intent_crash"])
def test_before_merge_dispatch(setup, event, monkeypatch):
    platform, start, fake, source = setup
    receipt = start()
    original = owner.perform

    def perform(*args):
        step = args[-2]["step"]
        if step == "merge":
            if event == "intent_crash":
                raise Crash
            if event == "revoked":
                platform.inhibit("incident-forensics", "revoked just before send")
            if event == "conflict":
                (source / "src/base").write_text("conflict")
                git(source, "commit", "-am", "move")
                git(fake.mirror, "fetch", str(source), "main:main")
        result = original(*args)
        if step == "status" and event == "failed_checks":
            raise Crash
        return result

    with monkeypatch.context() as patch:
        patch.setattr(owner, "perform", perform)
        if event in ("failed_checks", "intent_crash"):
            with pytest.raises(Crash):
                landing(platform, receipt, "run")
        else:
            with pytest.raises(Refusal, match="authority_revoked" if event == "revoked" else "rebase_needed"):
                landing(platform, receipt, "run")
    if event == "failed_checks":
        fake.checks = "failed"
        with pytest.raises(Refusal, match="checks_failed"):
            landing(platform, receipt, "run")
        assert fake.verifications == 2
    assert not any(r["operation"] == "merge" for r in fake.requests)
    assert landing(platform, receipt, "abandon")["state"] == ("refused" if event == "conflict" else "abandoned")
    history = landing(platform, receipt, "status")["history"]
    assert all(not e["invoked"] for e in history if e["step"] == "merge" and e["kind"] == "landing.receipt")


def test_limit_frees_repository(setup):
    platform, start, fake, _ = setup
    first = start()
    fake.max_commits = 0
    with pytest.raises(Refusal, match="candidate-too-large") as error:
        landing(platform, first, "run")
    assert error.value.outcome == "refused"
    assert landing(platform, first, "status")["state"] == "refused"
    fake.max_commits = 100
    assert landing(platform, start(), "run")["state"] == "merged"


def test_local_cas_loss_can_abandon(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start(repository="local:org/synthetic")
    with pytest.raises(Refusal, match="checks_missing"):
        landing(platform, receipt, "run")
    mark_check(platform, receipt, fake.mirror)
    transaction = ports.Local.transaction

    def race(self, *commands):
        git(fake.mirror, "update-ref", "refs/heads/main", self.read(ports.check_ref("ci")))
        transaction(self, *commands)

    monkeypatch.setattr(ports.Local, "transaction", race)
    with pytest.raises(Refusal, match="refs_changed"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "abandon")["state"] == "abandoned"


@pytest.mark.parametrize("invalid", ["head", "linear"])
def test_bundle_exact_history(tmp_path, invalid):
    work = tmp_path / "source"
    work.mkdir()
    git(work, "init", "-b", "main")
    git(work, "commit", "--allow-empty", "-m", "base")
    base = git(work, "rev-parse", "HEAD")
    mirror = tmp_path / "remote.git"
    git(work, "clone", "--bare", ".", str(mirror))
    git(work, "checkout", "-b", "session/test")
    git(work, "commit", "--allow-empty", "-m", "change")
    if invalid == "linear":
        other = git(work, "commit-tree", "HEAD^{tree}", "-p", base, "-m", "other")
        git(work, "merge", "--no-ff", other, "-m", "merge")
    head = git(work, "rev-parse", "HEAD")
    data = subprocess.check_output(["git", "-C", str(work), "bundle", "create", "-", "session/test", "^"+base])
    binding = dict(base=base, head=head, branch="session/test")
    # Use another reachable, linear head so the ancestry gate cannot mask the exact-head assertion.
    if invalid == "head":
        git(work, "commit", "--allow-empty", "-m", "second")
        data = subprocess.check_output(["git", "-C", str(work), "bundle", "create", "-", "session/test", "^"+base])
    with pytest.raises(Refusal, match="candidate_invalid"):
        owner.prepare(tmp_path / "git", dict(mirror_root=str(mirror), landing={}, allowed_areas=["src"]),
                      binding, data)


@pytest.mark.parametrize("outcome,code", [("refused", 3), ("failed", 4), ("unknown", 5), ("unfinished", 6)])
def test_cli_outcomes(monkeypatch, capsys, tmp_path, outcome, code):
    def refuse(*args, **kwargs):
        raise Refusal("fixture", outcome)
    monkeypatch.setattr(owner, "landing", refuse)
    monkeypatch.setattr(sys, "argv", ["sovite", "landing", "run", "fixture"])
    settings = cli.Settings(database_url=f"sqlite:///{tmp_path}/fixture.db", artifact_path=str(tmp_path))
    monkeypatch.setattr(cli.Settings, "from_env", lambda: settings)
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == code
    assert json.loads(capsys.readouterr().out) == {outcome: "fixture"}


def test_review_again_at_dispatch(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    original = owner.perform

    def change(*args):
        if args[-2]["step"] == "merge":
            return original(*args[:-1], "00" * 64)
        return original(*args)

    monkeypatch.setattr(owner, "perform", change)
    with pytest.raises(Refusal, match="review_invalid"):
        landing(platform, receipt, "run")
    assert all(r["operation"] != "merge" for r in fake.requests)
    assert landing(platform, receipt, "status")["history"][-1]["invoked"] is False


@pytest.mark.parametrize("reason,state", [
    ("pull-request-merged-elsewhere", "merged_by_other"),
    ("merged-into-another-branch", "merged_elsewhere"),
    ("context-no-longer-active", "unresolved"),
    ("path-excluded", "unresolved"),
])
def test_reconcile_by_reason(reason, state):
    progress = owner.Progress(state="unresolved", number=4, landing_id="id")
    answer = dict(landing_id="id", outcome="refused", reason_code=reason)
    if reason == "merged-into-another-branch":
        answer.update(outcome="failed", state="merged", number=4)
    assert owner.decide(progress, "status", answer, {}, {}, None, None)[0] == state

@pytest.mark.parametrize("pattern,branch,allowed", [
    ("session/*", "session/a/b", False), ("session/pre*", "session/pre", False),
    ("session/pre*", "session/pre-1", True), ("a/*/b-*", "a/x/b-1", True),
    ("session/literal", "session/literal", True),
])
def test_broker_patterns(pattern, branch, allowed):
    from sovite import policy
    bundle = bundle_for("/mirror")
    bundle["harnesses"][0]["repository"]["landing"] = dict(
        repository="local:org/sample", target="main", required_checks=["ci"],
        excluded_paths=["a B/.file_1-+@", "/".join(["a" * 255] * 16)], attempt_branches=pattern)
    policy.validate_bundle(bundle)
    assert policy.allows_attempt(pattern, branch) is allowed


def test_pattern_must_cover_actual_attempt(setup):
    platform, start, fake, _ = setup
    with pytest.raises(Refusal, match="branch_denied"):
        landing(platform, start(attempt_branches="other/*"), "run")
    assert not fake.requests


def test_merge_into_different_branch_at_same_tip(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start(synthetic=False, admit_real=True, broker_review="not_required")
    tip = git(fake.remote, "rev-parse", "main")
    git(fake.remote, "branch", "release", tip)

    def switch_target(body):
        if json.loads(body)["operation"] == "merge":
            fake.target = "release"
        return fake.post(body)

    monkeypatch.setattr(ports, "post", switch_target)
    with pytest.raises(Refusal, match="policy_mismatch") as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == "failed"
    assert git(fake.remote, "rev-parse", "main") == tip
    assert git(fake.remote, "rev-parse", "release") == fake.commit
    assert landing(platform, receipt, "status")["state"] == "operator_required"


@pytest.mark.parametrize("step", ["publish", "pull", "status", "merge"])
@pytest.mark.parametrize("field,value", [("target", "release"), ("require_approving_review", True),
                                         ("require_approving_review", 0)])
def test_broker_policy_mismatch(setup, step, field, value):
    platform, start, fake, _ = setup
    receipt = start()
    fake.override[step] = {field: value}
    with pytest.raises(Refusal, match="policy_mismatch"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["state"] == "operator_required"
    assert fake.requests[-1]["operation"] == step


def test_required_review_cannot_be_disabled_by_broker(setup):
    platform, start, fake, _ = setup
    receipt = start(synthetic=False, admit_real=True, broker_review="required")
    fake.override["publish"] = dict(outcome="refused", reason_code="review-missing")
    with pytest.raises(Refusal, match="policy_mismatch"):
        landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["state"] == "operator_required"


@pytest.mark.parametrize("step,key", [
    *((step, key) for step in ("publish", "pull", "status", "merge")
      for key in ("target", "require_approving_review")),
    ("status", "required_checks"), ("status", "target_seen"),
    ("merge", "required_checks"), ("merge", "target_seen"), ("merge", "merged_onto"),
])
@pytest.mark.parametrize("real", [True, False])
def test_policy_evidence(setup, monkeypatch, step, key, real):
    platform, start, fake, _ = setup
    receipt = start(synthetic=not real, admit_real=real, **({"broker_review": "not_required"} if real else {}))

    def omit(body):
        code, result = fake.post(body)
        if result["operation"] == step:
            del result[key]
        return code, result

    monkeypatch.setattr(ports, "post", omit)
    if real:
        with pytest.raises(Refusal, match="policy_mismatch") as error:
            landing(platform, receipt, "run")
        assert error.value.outcome == "failed"
        assert landing(platform, receipt, "status")["state"] == "operator_required"
        assert fake.done == (step == "merge")
    else:
        assert landing(platform, receipt, "run")["state"] == "merged"


@pytest.mark.parametrize("reason", ["excluded-path-holds-link", "landing-history-too-long", "future-private"])
def test_publish_refusal_releases(setup, monkeypatch, reason):
    platform, start, fake, _ = setup
    receipt = start()
    with monkeypatch.context() as patch:
        patch.setattr(ports, "post", lambda body: (200, dict(json.loads(body), landing_id="lnd_fixture",
                      repeated=False, outcome="refused", reason_code=reason)))
        with pytest.raises(Refusal, match=reason if reason in ports.REASONS else "unrecognized-reason"):
            landing(platform, receipt, "run")
    assert landing(platform, receipt, "status")["state"] == "refused"
    assert "future-private" not in json.dumps(landing(platform, receipt, "status"))
    fake.requests.append({})
    assert landing(platform, start(), "run")["state"] == "merged"


def test_unknown_publish_after_lost_answer(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    fake.crash = "publish"
    with pytest.raises(Crash):
        landing(platform, receipt, "run")
    monkeypatch.setattr(ports, "post", lambda body: (200, dict(json.loads(body), landing_id="lnd_fixture",
                        repeated=False, outcome="refused", reason_code="future-private")))
    with pytest.raises(Refusal) as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == "unknown"
    assert landing(platform, receipt, "status")["state"] == "publish"

def assert_attribution(platform, receipt):
    for event in landing(platform, receipt, "status")["history"]:
        assert event["subject"] == "cloud-codex"
        assert event["reviewer"] == "peer" and event["required_checks"] == ["ci"]


def test_cannot_declare_unsent_merge(setup):
    platform, start, fake, _ = setup
    receipt = start()
    fake.override["status"] = dict(required_checks=["other"])
    with pytest.raises(Refusal, match="policy_mismatch"):
        landing(platform, receipt, "run")
    with pytest.raises(Refusal, match="resolution_not_needed"):
        landing(platform, receipt, "resolve", observed="merged", target_head="a" * 40)
    assert not fake.done
    assert landing(platform, receipt, "abandon")["state"] == "abandoned"
    assert_attribution(platform, receipt)


@pytest.mark.parametrize("observed,agrees", [
    ("merged", True), ("merged", False), ("merged_by_other", True), ("merged_elsewhere", True),
])
def test_declaration_status_read(setup, observed, agrees):
    platform, start, fake, _ = setup
    receipt = start()
    fake.crash = "merge"
    with pytest.raises(Crash):
        landing(platform, receipt, "run")
    with pytest.raises(Refusal, match="observation_required"):
        landing(platform, receipt, "resolve", observed="merged", target_head="bogus")
    result = landing(platform, receipt, "resolve", observed=observed,
                     target_head=fake.commit if agrees else "a" * 40)
    assert fake.verifications == (1 if observed == "merged_elsewhere" else 2)
    assert result["confirmed"] is (agrees and observed != "merged_elsewhere")
    assert result["declared"] == observed and result["state"] == "operator_declared"
    assert owner.landing(platform, receipt, "run") == result
    assert_attribution(platform, receipt)


def test_local_declaration_requires_marker_on_main(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start(repository="local:org/synthetic")
    with pytest.raises(Refusal, match="checks_missing"):
        landing(platform, receipt, "run")
    mark_check(platform, receipt, fake.mirror)
    original = ports.Local.transaction

    def interrupt(self, *commands):
        original(self, *commands)
        raise subprocess.CalledProcessError(1, "git")

    monkeypatch.setattr(ports.Local, "transaction", interrupt)
    with pytest.raises(Refusal) as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == "unknown"
    commit = git(fake.mirror, "rev-parse", "main")
    base = git(fake.mirror, "rev-parse", "main^")
    with pytest.raises(Refusal, match="target_unverified"):
        landing(platform, receipt, "resolve", observed="merged", target_head=base)
    git(fake.mirror, "update-ref", "refs/heads/main", base)
    with pytest.raises(Refusal, match="target_unverified"):
        landing(platform, receipt, "resolve", observed="merged", target_head=commit)
    git(fake.mirror, "update-ref", "refs/heads/main", commit)
    assert landing(platform, receipt, "resolve", observed="merged", target_head=commit)["confirmed"]


@pytest.mark.parametrize("field", ["number", "state"])
def test_missing_pull_evidence(field):
    progress = owner.Progress(state="status", number=4, landing_id="id")
    answer = dict(outcome="succeeded", number=4, state="open", landing_id="id", checks="success")
    del answer[field]
    assert owner.decide(progress, "status", answer, {}, {}, None, None)[:2] == ("status", "unknown")


def test_target_exact(setup):
    platform, start, fake, _ = setup
    receipt = start()
    with pytest.raises(Refusal, match="target_denied"):
        owner.landing(platform, receipt, "run", target="refs/heads/main")
    assert not fake.requests


def test_allowed_areas_rechecked(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    prepare = owner.prepare

    def restrict(path, repo, *args):
        return prepare(path, dict(repo, allowed_areas=["src/b"]), *args)

    monkeypatch.setattr(owner, "prepare", restrict)
    with pytest.raises(Refusal, match="path_excluded"):
        landing(platform, receipt, "run")
    assert not fake.requests


def test_recovery_refusal_and_revocation(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    fake.crash = "merge"
    with pytest.raises(Crash):
        landing(platform, receipt, "run")

    def refuse(*args):
        raise Refusal("path_excluded")

    monkeypatch.setattr(ports.Broker, "execute", refuse)
    with pytest.raises(Refusal) as error:
        owner.landing(platform, receipt, "run")
    status = landing(platform, receipt, "status")
    assert error.value.outcome == "unknown" and status["state"] == "unresolved"
    assert status["history"][-4]["outcome"] == "unknown"
    platform.inhibit("incident-forensics", "fixture")
    with pytest.raises(Refusal, match="authority_revoked") as error:
        owner.landing(platform, receipt, "run")
    assert error.value.outcome == "unknown"


def test_reject_early_resolve_and_changed_binding(setup, monkeypatch):
    platform, start, fake, _ = setup
    receipt = start()
    with pytest.raises(Refusal, match="review_missing"):
        landing(platform, receipt, "run", approval=None)
    with pytest.raises(Refusal, match="resolution_not_needed"):
        landing(platform, receipt, "resolve", observed="closed", target_head="a" * 40)
    candidate = owner.candidate

    def changed(*args):
        data, binding = candidate(*args)
        return data, dict(binding, grant="other")

    monkeypatch.setattr(owner, "candidate", changed)
    with pytest.raises(Refusal, match="history_invalid"):
        owner.landing(platform, receipt, "review-input")
    with pytest.raises(Refusal, match="history_invalid"):
        owner.landing(platform, receipt, "run")
    assert not fake.done


def test_exclusive_locator_case(setup):
    platform, start, fake, _ = setup
    receipt = start()
    with pytest.raises(Refusal, match="review_missing"):
        landing(platform, receipt, "run", approval=None)
    with platform.db.sessions() as session, pytest.raises(Refusal, match="repository_busy"):
        owner.exclusive(session, "other", {"repository": "forgejo:ORG/Synthetic"})


@pytest.mark.parametrize("tamper", ["terminal", "binding", "intent", "double", "invoked", "unresolved"])
def test_replay_guards(tamper):
    binding = {"repository": "repo"}

    def intent(seq, step):
        return dict(kind="landing.intent", binding=binding, step=step, sequence=seq)

    def invoke(seq, step):
        return dict(kind="landing.invoke", binding=binding, step=step, intent=seq, current="base")

    def answer(seq, step, state):
        return dict(kind="landing.receipt", binding=binding, step=step, intent=seq,
                    invoked=True, next=state, outcome="succeeded", number=4)

    events = [intent(1, "publish"), invoke(1, "publish"), answer(1, "publish", "pull")]
    if tamper == "terminal":
        events[-1].update(next="abandoned")
        events.append(intent(4, "pull"))
    elif tamper == "binding":
        events[1].update(binding={})
    elif tamper == "intent":
        events[2].update(intent=2)
    elif tamper == "double":
        events.insert(2, events[1])
    elif tamper == "invoked":
        events[2].update(invoked=False)
    else:
        for i, (step, state) in enumerate([("pull", "status"), ("status", "ready"), ("merge", "unresolved")]):
            seq = 4 + 3 * i
            events.extend([intent(seq, step), invoke(seq, step), answer(seq, step, state)])
        events[-1].update(outcome="unknown")
        events.append(intent(13, "merge"))
    with pytest.raises(Refusal, match="history_invalid"):
        owner.replay(events, binding)


@pytest.mark.parametrize("failure", [401, 403, 409, "context-no-longer-active", "future-reason",
                                     "merge-unverified", "forge-outcome-unknown"])
def test_merge_uncertainty(setup, monkeypatch, failure):
    platform, start, fake, _ = setup
    receipt = start()

    def fail(body):
        request = json.loads(body)
        if request["operation"] != "merge":
            return fake.post(body)
        if isinstance(failure, int):
            return failure, {}
        outcome = "unknown" if failure in ("merge-unverified", "forge-outcome-unknown") else "refused"
        return 200, dict(request, landing_id="lnd_fixture", repeated=False, outcome=outcome, reason_code=failure)

    monkeypatch.setattr(ports, "post", fail)
    with pytest.raises(Refusal) as error:
        landing(platform, receipt, "run")
    assert error.value.outcome == "unknown"
    status = landing(platform, receipt, "status")
    assert status["state"] == "unresolved" and "future-reason" not in json.dumps(status)
    if failure == "merge-unverified":
        assert status["history"][-1]["reason_code"] == failure
    with pytest.raises(Refusal, match="pull_still_open"):
        owner.landing(platform, receipt, "run")
    result = landing(platform, receipt, "resolve", observed="still_open",
                     target_head=git(fake.remote, "rev-parse", "main"))
    assert result["declared"] == "still_open" and result["state"] == "operator_declared"
