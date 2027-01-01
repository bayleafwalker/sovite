"""Owner-only, explicit coordinator landing. Only the local release is input."""
from __future__ import annotations

import base64
import hashlib
import re
import tempfile
import time
from pathlib import Path

from sqlalchemy import select

from . import policy, results
from .db import AuditEvent, Job, digest
from .landing_forge import Forge, Refusal, make_forge
from .repository_sessions import _area, _canonical_json, _git, _run_git
from .service import PlatformError

STEPS = ("push", "pull", "verify", "merge")
WORKFLOWS = (".github/workflows", ".forgejo/workflows", ".gitea/workflows")


def require(ok, code="candidate_invalid"):
    if not ok:
        raise Refusal(code)


def authority(platform, session, job, target):
    try:
        recipe = platform.authorize_existing_job(session, job, purpose="observe")
    except PlatformError:
        raise Refusal("authority_revoked") from None
    harness = recipe["harness"]
    require(harness["kind"] in policy.COORDINATORS, "not_coordinator")
    repo = harness["repository"]
    require(recipe["mode"] == "development", "coordinator_development_only")
    require(repo.get("synthetic") is True, "coordinator_synthetic_only")
    require(harness == job.resolved["harness"], "authority_changed")
    grant = repo.get("landing")
    require(grant, "landing_not_granted")
    require(target == grant["target"] == repo["branch"] == "main", "target_denied")
    if grant["repository"].startswith("forgejo:"):
        require(grant.get("accept_forgejo_release_authority") ==
                "write-repository-spans-files-prs-and-releases", "forgejo_gap_not_accepted")
    require(grant.get("reviewer"), "review_condition_missing")
    require(grant.get("required_checks"), "checks_missing")
    require(results._projection(job)["status"] == "available", "candidate_unavailable")
    release = session.scalars(select(AuditEvent).where(
        AuditEvent.target == job.id, AuditEvent.action == "result.release_authorized")).one_or_none()
    require(release and release.detail == dict(grant_id=job.grant_id, generation=job.generation,
                                              artifact_sha256=job.artifact_sha256), "release_invalid")
    return repo


def candidate(platform, job, repo):
    result = results._read(platform, results._artifact(job))
    require(result.get("kind") == "coordinator-session")
    item = result["candidate"]
    attempt = f"{job.id}-{job.attempts}"
    base, head = job.resolved["coordinator_base"], item["tip_sha"]
    require(re.fullmatch("[a-f0-9]{40}", head) and head != base)
    require(item["schema_version"] == "sovite-repository-candidate-export/v1"
            and item["run_id"] == job.id and item["repository_id"] == repo["id"]
            and item["attempt_id"] == attempt and item["base_sha"] == base)
    record = result["session"]
    require(record["outcome"] == "completed" and record["branch"] == "session/" + attempt
            and record["harness"] == job.resolved["harness"]["kind"]
            and record["repository_id"] == repo["id"] and record["base"] == base and record["head"] == head)
    projection = item["receipt_projection"]
    require(hashlib.sha256(_canonical_json(projection)).hexdigest() == item["receipt_projection_sha256"]
            and projection["publication_eligible"] is True and projection["generation"] == job.generation
            and projection["job_id"] == job.id and all(projection[k] == item[k] for k in
                ("base_sha", "tip_sha", "attempt_id", "repository_id", "patch_sha256")))
    data = base64.b64decode(item["bundle_base64"], validate=True)
    require(hashlib.sha256(data).hexdigest() == item["bundle_sha256"])
    # The worker alone knows the disposable secrets. Its audited artifact binds
    # the successful object, bundle and final-result scans to these exact bytes.
    require(result.get("credential_scan") == item["bundle_sha256"], "credential_scan_required")
    return data, dict(attempt=attempt, generation=job.generation, grant=digest(repo["landing"]),
                      artifact=job.artifact_sha256, repository=repo["landing"]["repository"],
                      target=repo["branch"], branch=record["branch"], base=base, head=head)


def prepare(forge: Forge, path, repo, binding, data):
    base, head = binding["base"], binding["head"]
    _git("init", "--bare", "--object-format=sha1", str(path))
    current = forge.fetch(path, binding["target"])
    require(re.fullmatch("[a-f0-9]{40}", current), "forge_unavailable")
    require(_run_git("merge-base", "--is-ancestor", base, current, cwd=path)[0] == 0, "rebase_needed")
    bundle = path.parent / "candidate.bundle"
    bundle.write_bytes(data)
    _git("-c", "fetch.fsckObjects=true", "fetch", "--no-tags", str(bundle),
         "refs/heads/" + binding["branch"], cwd=path)
    require(_git("rev-parse", "FETCH_HEAD", cwd=path).decode().strip() == head)
    parents = _git("rev-list", "--parents", base + ".." + head, cwd=path).decode().splitlines()
    require(parents and all(len(line.split()) == 2 for line in parents) and parents[-1].split()[1] == base)
    # No rename detection or net-diff shortcut. Cover both sides of moves,
    # including files changed and then restored in an intermediate commit.
    changes = _git("log", "--format=", "--name-only", "--no-renames", "-z",
                   base + ".." + head, cwd=path)
    code, merged = _run_git("merge-tree", "--write-tree", current, head, cwd=path)
    require(code == 0, "rebase_needed")
    # A rename on main can redirect an otherwise allowed edit into a
    # protected file. Check the prospective merge relative to current main.
    changes += _git("diff", "--name-only", "--no-renames", "-z", current,
                    merged.decode().strip(), cwd=path)
    grant = repo["landing"]
    excluded = [_area(p) for p in grant.get("excluded_paths", [])]
    if not grant.get("allow_workflows"):
        excluded.extend(WORKFLOWS)
    for name in changes.decode().split("\0"):
        if name:
            require(any(name == p or name.startswith(p + "/") for p in repo["allowed_areas"])
                    and not any(name == p or name.startswith(p + "/") for p in excluded), "path_excluded")
    return current


def history(session, job_id):
    events = session.scalars(select(AuditEvent).where(
        AuditEvent.target == job_id, AuditEvent.action.in_(("landing.intent", "landing.receipt"))
    ).order_by(AuditEvent.sequence))
    return [dict(sequence=e.sequence, time=e.created_at, kind=e.action, **e.detail) for e in events]


def replay(events, binding):
    index, number, pending = 0, None, None
    for position, event in enumerate(events):
        require(event["binding"] == binding and index < len(STEPS), "history_invalid")
        step = event["step"]
        require(step in (STEPS[index], "abandon"), "history_invalid")
        if event["kind"] == "landing.intent":
            require(pending is None, "history_invalid")
            pending = event
        else:
            require(pending and pending["step"] == step and event["intent"] == pending["sequence"],
                    "history_invalid")
            pending = None
            if event["outcome"] == "ok":
                if step == "abandon":
                    require(position == len(events) - 1, "history_invalid")
                    return "abandoned", number, None
                if step == "pull":
                    number = event["number"]
                    require(type(number) is int and number > 0, "history_invalid")
                index += 1
    return (STEPS[index] if index < len(STEPS) else "merged"), number, pending


def perform(forge: Forge, step, number, repo, binding, data, abandon):
    branch, head, target = (binding[k] for k in ("branch", "head", "target"))
    grant = repo["landing"]
    if step == "abandon":
        return {}
    if number:
        require(forge.pull(branch, head, target, create=False) == number, "pull_changed")
        if forge.merged(number, head):
            require(step == "merge", "unexpected_merge")
            return {"number": number, "reconciled": True}
    require(not abandon, "interrupted")
    with tempfile.TemporaryDirectory(prefix="sovite-land-") as root:
        path = Path(root) / "git"
        current = prepare(forge, path, repo, binding, data)
        if step == "pull":
            return {"main": current, "number": forge.pull(branch, head, target, create=True)}
        if step == "push":
            forge.push(path, branch, head)
            return {"main": current}
        forge.verify(number, head, target, grant["required_checks"], grant["reviewer"])
        if step == "merge":
            forge.merge(number, head)
            require(forge.merged(number, head), "merge_unconfirmed")
        return {"main": current, "number": number, "checks": grant["required_checks"],
                "reviewer": grant["reviewer"]}


def landing(platform, receipt, action, target="main", *, wait=0):
    """Retry unresolved intents against live forge state, never a caller receipt."""
    require(action in ("run", "abandon", "status"), "invalid_action")
    db = platform.db
    require(db.verify_audit()["valid"], "history_invalid")
    with db.sessions() as session:
        job = session.scalar(select(Job).where(Job.receipt == receipt))
        require(job, "unknown_receipt")
        events = history(session, job.id)
        if action == "status":
            state = "not_started"
            if events:
                step, _, pending = replay(events, events[0]["binding"])
                state = step if not pending else pending["step"] + "_in_progress"
            return {"state": state, "history": events}
        repo = authority(platform, session, job, target)
    data, binding = candidate(platform, job, repo)
    forge = make_forge(repo["landing"])
    deadline = time.monotonic() + wait
    while True:
        with db.sessions.begin() as session:
            db.authority_lock(session)
            events = history(session, job.id)
            step, number, pending = replay(events, binding)
            if step in ("merged", "abandoned"):
                return {"state": step, "number": number}
            # A failed merge response may mean a lost acknowledgement. On
            # abandon, resolve it read-only before declaring the run abandoned.
            uncertain = (step == "merge" and events[-1]["step"] == "merge"
                         and events[-1].get("outcome") != "interrupted")
            if pending:
                step, intent = pending["step"], pending["sequence"]
            else:
                if action == "abandon" and not uncertain:
                    step = "abandon"
                intent = db.audit(session, "operator", "landing.intent", job.id,
                                  {"binding": binding, "step": step}).sequence
        # Commit the intent before the effect. Serialize concurrent resumes and
        # policy revocation with each individual effect, never across polling.
        with db.sessions.begin() as session:
            db.authority_lock(session)
            if history(session, job.id)[-1]["sequence"] != intent:
                continue
            outcome, detail = "ok", {}
            try:
                current_job = session.get(Job, job.id)
                require(authority(platform, session, current_job, target) == repo
                        and current_job.artifact_sha256 == binding["artifact"], "authority_changed")
                if action == "abandon" and step in ("push", "pull", "verify"):
                    raise Refusal("interrupted")
                detail = perform(forge, step, number, repo, binding, data, action == "abandon")
            except Refusal as exc:
                outcome = str(exc)
            except (KeyError, ValueError, TypeError, AttributeError):
                outcome = "invalid_evidence"
            except Exception:
                outcome = "landing_unavailable"
            db.audit(session, "operator", "landing.receipt", job.id,
                     dict(binding=binding, step=step, intent=intent, outcome=outcome, **detail))
        if outcome == "checks_pending" and time.monotonic() < deadline:
            time.sleep(min(5, max(0, deadline - time.monotonic())))
        elif outcome != "ok" and not (action == "abandon" and outcome == "interrupted"):
            raise Refusal(outcome)
