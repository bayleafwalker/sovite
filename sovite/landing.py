"""Owner-only, explicit coordinator landing. Only the local release is input."""
from __future__ import annotations

import base64
import hashlib
import re
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select

from . import policy, results
from .db import AuditEvent, Job, digest
from .landing_forge import Refusal, make_port
from .repository_sessions import _area, _canonical_json, _git, _run_git, _safe_path
from .service import PlatformError

STEPS = ("publish", "pull", "status", "merge")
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
    try:
        policy.check_coordinator(recipe["mode"], harness)
    except policy.PolicyError as exc:
        raise Refusal(exc.code) from None
    require(harness == job.resolved["harness"], "authority_changed")
    grant = repo.get("landing")
    require(grant, "landing_not_granted")
    require(target == grant["target"] == repo["branch"] == "main", "target_denied")
    require(grant.get("attempt_branches") == "session/*", "branch_denied")
    require(grant.get("reviewer") and grant.get("review_key"), "review_condition_missing")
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


def prepare(path, repo, binding, data):
    base, head = binding["base"], binding["head"]
    _git("init", "--bare", "--object-format=sha1", str(path))
    mirror = _safe_path(repo["mirror_root"], "mirror")
    require(_git("rev-parse", "--is-bare-repository", cwd=mirror).strip() == b"true")
    _git("fetch", "--no-tags", str(mirror), "refs/heads/main", cwd=path)
    current = _git("rev-parse", "FETCH_HEAD", cwd=path).decode().strip()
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
                    and not any(name.casefold() == p.casefold()
                                or name.casefold().startswith(p.casefold() + "/")
                                or p.casefold().startswith(name.casefold() + "/") for p in excluded), "path_excluded")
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
            if event["outcome"] == "refused":
                require(position == len(events) - 1, "history_invalid")
                return "refused", number, None
            if event["outcome"] == "succeeded":
                if step == "abandon":
                    require(position == len(events) - 1, "history_invalid")
                    return "abandoned", number, None
                if step == "pull":
                    number = event["number"]
                    require(type(number) is int and number > 0, "history_invalid")
                index += 1
            elif step == "merge" and event["outcome"] == "failed":
                index = STEPS.index("status")
    return (STEPS[index] if index < len(STEPS) else "merged"), number, pending


def exclusive(session, job_id, binding):
    # Under the audit lock, an unfinished attempt owns this repository across
    # polls and process restarts. A different job cannot take over its effects.
    latest = {}
    for event in session.scalars(select(AuditEvent).where(
            AuditEvent.action.in_(("landing.intent", "landing.receipt")),
            AuditEvent.target != job_id).order_by(AuditEvent.sequence)):
        if event.detail["binding"]["repository"].casefold() == binding["repository"].casefold():
            latest[event.target] = event.detail
    for event in latest.values():
        require(event.get("outcome") == "refused" or
                (event.get("outcome") == "succeeded" and event["step"] in ("merge", "abandon")),
                "repository_busy")


def review_input(binding):
    return _canonical_json(dict(statement="sovite/fresh-context-approval/v1", binding=binding))


def review(grant, binding, approval):
    require(approval, "review_missing")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(grant["review_key"]))
        key.verify(bytes.fromhex(approval), review_input(binding))
    except (InvalidSignature, ValueError, TypeError):
        raise Refusal("review_invalid") from None


def perform(port, step, number, repo, binding, data, approval):
    with tempfile.TemporaryDirectory(prefix="sovite-land-") as root:
        path = Path(root) / "git"
        current = prepare(path, repo, binding, data)
        if step == "merge":
            review(repo["landing"], binding, approval)
        answer = port.execute(step, binding, path, current)
    if answer["outcome"] != "succeeded":
        return answer
    if step != "publish":
        if not answer.get("number") or (number and answer["number"] != number):
            return dict(outcome="unknown", reason_code="pull_changed")
        if answer.get("state") != ("merged" if step == "merge" else "open"):
            return dict(outcome="unknown", reason_code="unexpected_pull_state")
    if step == "status":
        checks = answer.get("checks")
        if checks != "success":
            code = {"pending": "checks_pending", "failed": "checks_failed"}.get(checks, "checks_missing")
            answer.update(outcome="unfinished", reason_code=code)
        else:
            try:
                review(repo["landing"], binding, approval)
            except Refusal as exc:
                answer.update(outcome="unfinished", reason_code=str(exc))
            else:
                answer.update(approval=approval, reviewer=repo["landing"]["reviewer"])
    return answer


def abandon(db, job_id):
    """Stop locally even after revocation or artifact expiry. Never retry a write."""
    with db.sessions.begin() as session:
        db.authority_lock(session)
        events = history(session, job_id)
        require(events, "not_started")
        binding = events[0]["binding"]
        step, number, pending = replay(events, binding)
        if step in ("merged", "abandoned", "refused"):
            return {"state": step, "number": number}
        if step == "merge" and events[-1]["step"] == "merge":
            raise Refusal("merge_unresolved", "unknown")
        if pending:
            db.audit(session, "operator", "landing.receipt", job_id,
                     dict(binding=binding, step=step, intent=pending["sequence"],
                          outcome="unknown", reason_code="interrupted"))
        intent = db.audit(session, "operator", "landing.intent", job_id,
                          dict(binding=binding, step="abandon"))
        db.audit(session, "operator", "landing.receipt", job_id,
                 dict(binding=binding, step="abandon", intent=intent.sequence, outcome="succeeded"))
        return {"state": "abandoned", "number": number}


def landing(platform, receipt, action, target="main", *, wait=0, approval=None):
    require(action in ("run", "abandon", "status", "review-input"), "invalid_action")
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
        if action != "abandon":
            repo = authority(platform, session, job, target)
    if action == "abandon":
        return abandon(db, job.id)
    data, binding = candidate(platform, job, repo)
    if action == "review-input":
        return {"message": review_input(binding).decode()}
    port = make_port(repo)
    deadline = time.monotonic() + wait
    while True:
        with db.sessions.begin() as session:
            db.authority_lock(session)
            events = history(session, job.id)
            step, number, pending = replay(events, binding)
            if step == "refused":
                raise Refusal(events[-1]["reason_code"])
            if step in ("merged", "abandoned"):
                return {"state": step, "number": number}
            if not events:
                exclusive(session, job.id, binding)
            if step == "merge":
                verified = next(e for e in reversed(events) if e["step"] == "status"
                                and e.get("outcome") == "succeeded")
                require(verified["checks"] == "success" and verified["number"] == number, "history_invalid")
                approval = verified["approval"]
            if pending:
                step, intent = pending["step"], pending["sequence"]
            else:
                intent = db.audit(session, "operator", "landing.intent", job.id,
                                  {"binding": binding, "step": step}).sequence
        with db.sessions.begin() as session:
            db.authority_lock(session)
            if history(session, job.id)[-1]["sequence"] != intent:
                continue
            try:
                current_job = session.get(Job, job.id)
                require(authority(platform, session, current_job, target) == repo
                        and current_job.artifact_sha256 == binding["artifact"], "authority_changed")
                detail = perform(port, step, number, repo, binding, data, approval)
                if detail["outcome"] == "succeeded" and step != "publish":
                    published = next(e for e in events if e["step"] == "publish"
                                     and e.get("outcome") == "succeeded")
                    if detail.get("landing_id") != published.get("landing_id"):
                        detail = dict(outcome="unknown", reason_code="landing_changed")
            except Refusal as exc:
                detail = dict(outcome="unfinished", reason_code=str(exc))
            except Exception:
                detail = dict(outcome="unknown", reason_code="landing_unavailable")
            outcome = detail["outcome"]
            reason = detail.get("reason_code") or outcome
            if outcome != "succeeded":
                detail["reason_code"] = reason
            db.audit(session, "operator", "landing.receipt", job.id,
                     dict(binding=binding, step=step, intent=intent, **detail))
        if outcome == "unfinished" and reason == "checks_pending" and time.monotonic() < deadline:
            time.sleep(min(5, max(0, deadline - time.monotonic())))
        elif outcome != "succeeded":
            raise Refusal(reason, outcome)
