"""Owner-only, explicit coordinator landing. Only the local release is input."""
from __future__ import annotations

import base64
import hashlib
import fcntl
import os
import pwd
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import re
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select

from . import policy, results
from .db import AuditEvent, Job, MetadataRow, digest
from .landing_forge import CANDIDATE_ERRORS, Refusal, make_port, mirror_view
from .repository_sessions import _canonical_json, _git, _run_git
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
    require(policy.allows_attempt(grant["attempt_branches"], f"session/{job.id}-{job.attempts}"), "branch_denied")
    require(grant.get("reviewer") and grant.get("review_key"), "review_condition_missing")
    require(grant.get("required_checks"), "checks_missing")
    require(results._projection(job)["status"] == "available", "candidate_unavailable")
    release = session.scalars(select(AuditEvent).where(
        AuditEvent.target == job.id, AuditEvent.action == "result.release_authorized").limit(2)).one_or_none()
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
    mirror = mirror_view(repo, path)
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
    excluded = list(grant.get("excluded_paths", []))
    if not grant.get("allow_workflows"):
        excluded.extend(WORKFLOWS)
    for name in changes.decode().split("\0"):
        if name:
            require(any(name == p or name.startswith(p + "/") for p in repo["allowed_areas"])
                    and not any(name.casefold() == p.casefold()
                                or name.casefold().startswith(p.casefold() + "/")
                                or p.casefold().startswith(name.casefold() + "/") for p in excluded), "path_excluded")
    return current


def review_input(binding):
    return _canonical_json(dict(statement="sovite/fresh-context-approval/v1", binding=binding))


def review(grant, binding, approval):
    require(approval, "review_missing")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(grant["review_key"]))
        key.verify(bytes.fromhex(approval), review_input(binding))
    except (InvalidSignature, ValueError, TypeError):
        raise Refusal("review_invalid") from None


OBSERVATIONS = {"merged", "merged_elsewhere", "merged_by_other", "closed", "still_open"}
TERMINAL = OBSERVATIONS | {"abandoned", "refused", "operator_declared"}
INTRINSIC = CANDIDATE_ERRORS | {"candidate_invalid", "credential_scan_required",
                                "candidate_too_large", "path_excluded", "rebase_needed"}
NO_CHANGE = {"review-missing", "checks-not-successful", "pull-request-not-mergeable", "forge-read-failed"}
JOURNAL = ("landing.intent", "landing.invoke", "landing.receipt")


@dataclass
class Progress:
    state: str = "publish"
    number: int | None = None
    landing_id: str | None = None
    pending: dict | None = None
    invoked: bool = False
    current: str | None = None
    merge_sent: bool = False
    publish_uncertain: bool = False

    @property
    def unresolved(self):
        return self.state == "unresolved" or (
            self.invoked and self.pending and self.pending["step"] == "merge")


def history(session, job_id):
    events = session.scalars(select(AuditEvent).where(
        AuditEvent.target == job_id, AuditEvent.action.in_(JOURNAL)
    ).order_by(AuditEvent.sequence))
    return [dict(sequence=e.sequence, time=e.created_at, actor=e.actor, kind=e.action, **e.detail)
            for e in events]


def replay(events, binding):
    progress = Progress()
    for event in events:
        step = event["step"]
        require(event["binding"] == binding and progress.state not in TERMINAL, "history_invalid")
        if event["kind"] == "landing.intent":
            allowed = {
                "publish": {"publish", "abandon"}, "pull": {"pull", "abandon"},
                "status": {"status", "abandon"}, "ready": {"status", "merge", "abandon"},
                "unresolved": {"status", "resolve"}, "operator_required": {"resolve"} if progress.merge_sent else {"abandon"},
            }
            require(not progress.pending and step in allowed[progress.state], "history_invalid")
            progress.pending = event
            continue
        require(progress.pending and progress.pending["step"] == step
                and event["intent"] == progress.pending["sequence"], "history_invalid")
        if event["kind"] == "landing.invoke":
            require(not progress.invoked and (step in STEPS or step == "resolve"), "history_invalid")
            progress.invoked = True
            if step == "merge":
                progress.current = event["current"]
                progress.merge_sent = True
            continue
        require(event["invoked"] == progress.invoked, "history_invalid")
        if step == "publish" and progress.invoked and event["outcome"] == "unknown":
            progress.publish_uncertain = True
        if step == "publish" and event["outcome"] == "succeeded":
            progress.landing_id = event.get("landing_id")
        if step == "pull" and event["outcome"] == "succeeded":
            progress.number = event["number"]
            require(type(progress.number) is int and progress.number > 0, "history_invalid")
        if step == "merge" and event["next"] == "status":
            progress.merge_sent = False
        progress.state = event["next"]
        progress.pending = None
        progress.invoked = False
    return progress


def exclusive(session, job_id, binding):
    latest = {}
    for event in session.scalars(select(AuditEvent).where(
            AuditEvent.action.in_(JOURNAL), AuditEvent.target != job_id).order_by(AuditEvent.sequence)):
        if event.detail["binding"]["repository"].casefold() == binding["repository"].casefold():
            latest[event.target] = event.detail
    for event in latest.values():
        require(event.get("next") in TERMINAL, "repository_busy")


@contextmanager
def owner_lock(platform, job_id):
    # One integration owner. Serialize this attempt across CLI processes, even
    # during I/O. Kernel releases the lock on exit, including a process crash.
    root = Path(platform.settings.artifact_path) / ".landing-locks"
    root.mkdir(exist_ok=True, parents=True)
    with (root / digest(job_id)).open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refusal("landing_busy", "unfinished") from None
        yield


def attribution(intent):
    return {key: intent.get(key) for key in ("subject", "reviewer", "required_checks")}


def receipt(db, session, actor, job_id, intent, invoked, state, outcome, reason=None, **answer):
    db.audit(session, actor, "landing.receipt", job_id,
             dict(binding=intent["binding"], step=intent["step"], intent=intent["sequence"],
                  invoked=invoked, next=state, outcome=outcome, reason_code=reason, **attribution(intent), **answer))


def interrupt(db, session, actor, job_id, progress):
    if progress.pending:
        state = "unresolved" if progress.unresolved else progress.state
        receipt(db, session, actor, job_id, progress.pending, progress.invoked,
                state, "unknown" if progress.invoked else "unfinished", "interrupted")
        progress.state = state
        progress.pending = None
        progress.invoked = False


def decide(progress, step, answer, grant, binding, approval, current, *, real=False):
    """Return next state, public outcome and reason. Only bound evidence settles a send."""
    outcome, reason = answer["outcome"], answer.get("reason_code")
    uncertain = progress.state == "unresolved" or step == "merge"
    retry = "unresolved" if uncertain else step

    def unknown(code):
        return retry, "unknown", code

    if step != "publish" and answer.get("landing_id") != progress.landing_id:
        if "landing_id" in answer or outcome == "succeeded":
            return unknown("landing_changed")
    if progress.number and answer.get("number", progress.number) != progress.number:
        return unknown("pull_changed")
    state = answer.get("state")
    external_merge = (step != "publish" and reason == "pull-request-merged-elsewhere"
                      and outcome == "refused" and "landing_id" in answer)
    no_change = (step == "merge" and not progress.unresolved and answer.get("landing_id")
                 and answer.get("repeated") is False and reason in NO_CHANGE
                 and (outcome == "refused" or (outcome == "failed" and reason == "forge-read-failed")))
    # A later read can see different policy or a moving target while the
    # original request is still in flight. Keep polling until it settles.
    if uncertain and state != "merged" and not external_merge:
        if progress.state == "unresolved":
            return unknown(reason or ("pull_closed" if state == "closed" else "pull_still_open"))
        if not no_change and not (outcome == "refused" and reason in INTRINSIC):
            return unknown(reason or "unexpected_pull_state")
    # HTTP errors and unbound responses carry no broker policy evidence.
    if "landing_id" in answer and (
            answer.get("target_match", not real) is not True
            or answer.get("review_match", not real and grant.get("broker_review") != "required") is not True):
        return "operator_required", "failed", "policy_mismatch"
    if (real and step in ("status", "merge") and (outcome == "succeeded" or answer.get("state") == "merged")
            and (answer.get("checks_match") is not True or not answer.get("target_seen")
                 or (answer.get("state") == "merged" and not answer.get("merged_onto")))):
        return "operator_required", "failed", "policy_mismatch"
    if external_merge:
        return "merged_by_other", "failed", reason
    if reason == "merged-into-another-branch" and outcome == "failed" and answer.get("state") == "merged" and (
            answer.get("number") == progress.number and progress.number):
        return "merged_elsewhere", "failed", reason
    if outcome != "succeeded":
        if no_change:
            return "status", "unfinished", reason
        if step == "publish" and outcome == "refused" and reason == "unrecognized-reason":
            if progress.publish_uncertain or answer.get("repeated"):
                return unknown(reason)
            return "refused", outcome, reason
        # A first, bound candidate rejection establishes no effect. A status
        # refusal can never settle a previous ambiguous send.
        if outcome == "refused" and reason in INTRINSIC and progress.state != "unresolved":
            return "refused", outcome, reason
        if uncertain:
            return unknown(reason or "merge_unresolved")
        if outcome == "refused":
            return retry, "unfinished", reason
        return retry, outcome, reason
    if step != "publish" and not answer.get("number"):
        return unknown("pull_changed")
    if (answer.get("checks_match") is False
            or reason in ("target-moved-at-merge", "merge-base-unverified")
            or any(k in answer and answer[k] != current for k in ("target_seen", "merged_onto"))):
        return "operator_required", "failed", reason or "policy_mismatch"
    if state == "merged":
        if not answer.get("merge_commit"):
            return unknown("merge_commit_missing")
        if uncertain:
            return "merged", "succeeded", reason
        return "merged_by_other", "failed", "pull_already_merged"
    if state == "closed":
        return "closed", "failed", "pull_closed"
    if step == "publish":
        return "pull", "succeeded", None
    if state != "open":
        return unknown("unexpected_pull_state")
    if step == "pull":
        return "status", "succeeded", None
    checks = answer.get("checks")
    if checks != "success":
        code = {"pending": "checks_pending", "failed": "checks_failed"}.get(checks, "checks_missing")
        return "status", "unfinished", code
    review(grant, binding, approval)
    return "ready", "succeeded", None


def perform(platform, actor, job_id, repo, binding, data, port, progress, intent, approval):
    db = platform.db
    step = intent["step"]
    invoked = False
    answer = {}
    recovering = progress.state == "unresolved"
    try:
        with tempfile.TemporaryDirectory(prefix="sovite-land-") as root:
            path = Path(root) / "git"
            current = progress.current if recovering else prepare(path, repo, binding, data)
            if step == "merge":
                review(repo["landing"], binding, approval)
            with db.sessions.begin() as session:
                db.authority_lock(session)
                job = session.get(Job, job_id)
                require(authority(platform, session, job, binding["target"]) == repo
                        and job.artifact_sha256 == binding["artifact"], "authority_changed")
                db.audit(session, actor, "landing.invoke", job_id,
                         dict(binding=binding, step=step, intent=intent["sequence"], current=current, **attribution(intent)))
            invoked = True
            answer = port.execute(step, binding, path, current)
            state, outcome, reason = decide(
                progress, step, answer, repo["landing"], binding, approval, current, real=not repo["synthetic"])
    except Refusal as exc:
        # Port exceptions of this type guarantee no mutation (e.g. rejected local CAS).
        reason = str(exc)
        if recovering:
            state, outcome = "unresolved", "unknown"
        elif reason in INTRINSIC:
            state, outcome = "refused", "refused"
        else:
            state, outcome = ("status" if step == "merge" else step), "unfinished"
    except Exception:
        state = "unresolved" if recovering or (invoked and step == "merge") else step
        if state == "merge":
            state = "status"
        outcome, reason = "unknown", "landing_unavailable"
    with db.sessions.begin() as session:
        receipt(db, session, actor, job_id, intent, invoked, state, outcome, reason or (
            outcome if outcome != "succeeded" else None), answer=answer,
            number=answer.get("number"), checks=answer.get("checks"), landing_id=answer.get("landing_id"))
    return outcome, reason or outcome


def declaration(event):
    return {key: event[key] for key in ("resolved_by", "declared", "target_head", "confirmed")}


def confirm_merge(repo, binding, progress, target_head):
    """Corroboration never overrides a policy failure or grants merge authority."""
    local = binding["repository"].startswith("local:")
    try:
        with tempfile.TemporaryDirectory(prefix="sovite-resolve-") as root:
            path = Path(root) / "git"
            if local:
                mirror = mirror_view(repo, path)
                marker = "refs/sovite/merged/" + binding["attempt"]
                return (_git("rev-parse", "--verify", marker, cwd=mirror).decode().strip() == target_head
                        and _run_git("merge-base", "--is-ancestor", target_head,
                                     "refs/heads/main", cwd=mirror)[0] == 0), {}
            answer = make_port(repo).execute("status", binding, path, progress.current)
            state, _, _ = decide(progress, "status", answer, repo["landing"], binding, None,
                                 progress.current, real=not repo["synthetic"])
            return (state in ("merged", "merged_by_other") and answer.get("merge_commit") == target_head), answer
    except Exception:
        return False, {}


def finish_manually(platform, actor, job, events, progress, action, observed, target_head):
    db = platform.db
    binding = events[0]["binding"]
    repo = job.resolved["harness"]["repository"]
    grant = repo["landing"]
    resolving = action == "resolve"
    if resolving:
        require(progress.merge_sent and progress.state in ("unresolved", "operator_required"),
                "resolution_not_needed")
        require(observed in OBSERVATIONS and re.fullmatch("[0-9a-f]{40}", target_head or ""),
                "observation_required")
    elif progress.unresolved or (progress.state == "operator_required" and progress.merge_sent):
        raise Refusal("merge_unresolved", "unknown")
    verify = resolving and observed in ("merged", "merged_by_other")
    detail = dict(binding=binding, step=action, subject=job.caller, reviewer=grant["reviewer"],
                  required_checks=grant["required_checks"])
    with db.sessions.begin() as session:
        event = db.audit(session, actor, "landing.intent", job.id, detail)
        session.flush()
        intent = dict(detail, sequence=event.sequence)
        if verify and not binding["repository"].startswith("local:"):
            try:
                verify = authority(platform, session, job, binding["target"]) == repo
            except Refusal:
                verify = False
        if verify:
            db.audit(session, actor, "landing.invoke", job.id,
                     dict(detail, intent=event.sequence, operation="status"))
    confirmed, answer = False, {}
    if verify:
        confirmed, answer = confirm_merge(repo, binding, progress, target_head)
    rejected = verify and binding["repository"].startswith("local:") and not confirmed
    state = "operator_declared" if resolving else "abandoned"
    fields = dict(resolved_by=actor, declared=observed, target_head=target_head, confirmed=confirmed) if resolving else {}
    with db.sessions.begin() as session:
        if rejected:
            receipt(db, session, actor, job.id, intent, verify, progress.state, "refused", "target_unverified")
        else:
            receipt(db, session, actor, job.id, intent, verify, state,
                    "declared" if resolving else "succeeded", answer=answer, **fields)
    require(not rejected, "target_unverified")
    return {"state": state, "number": progress.number, **fields}


def operate(platform, actor, job, events, action, target, wait, approval, observed, target_head):
    db = platform.db
    binding = events[0]["binding"] if events else None
    progress = replay(events, binding)
    with db.sessions.begin() as session:
        interrupt(db, session, actor, job.id, progress)
    if progress.state == "operator_declared" and action != "review-input":
        return {"state": progress.state, "number": progress.number, **declaration(events[-1])}
    if action in ("abandon", "resolve"):
        require(events, "not_started")
        if progress.state in TERMINAL:
            return {"state": progress.state, "number": progress.number}
        return finish_manually(platform, actor, job, events, progress, action, observed, target_head)

    with db.sessions() as session:
        repo = authority(platform, session, job, target)
    try:
        data, actual = candidate(platform, job, repo)
    except (KeyError, TypeError, ValueError):
        raise Refusal("candidate_invalid") from None
    except PlatformError:
        raise Refusal("artifact_unavailable", "unfinished") from None
    require(not binding or binding == actual, "history_invalid")
    binding = actual
    if action == "review-input":
        return {"message": review_input(binding).decode()}
    port = make_port(repo)
    deadline = time.monotonic() + wait
    fresh = False
    while True:
        with db.sessions.begin() as session:
            # Replay the explicit CLI journal outside the global lock. A
            # concurrent append invalidates this decision, including exclusivity.
            observed_head = session.scalar(select(MetadataRow.value).where(MetadataRow.key == "audit_head"))
            events = history(session, job.id)
            progress = replay(events, binding)
            if progress.state == "refused":
                raise Refusal(events[-1]["reason_code"])
            if progress.state in OBSERVATIONS - {"merged"}:
                raise Refusal(events[-1]["reason_code"] or progress.state, "failed")
            if progress.state in TERMINAL:
                return {"state": progress.state, "number": progress.number}
            if progress.state == "operator_required":
                raise Refusal("operator_required", "failed")
            if not events:
                exclusive(session, job.id, binding)
            step = progress.state
            if step == "ready":
                step = "merge" if fresh else "status"
            if step == "unresolved":
                step = "status"
            detail = dict(binding=binding, step=step, reviewer=repo["landing"]["reviewer"],
                          required_checks=repo["landing"]["required_checks"], subject=job.caller)
            db.authority_lock(session)
            if session.scalar(select(MetadataRow.value).where(MetadataRow.key == "audit_head")) != observed_head:
                continue
            event = db.audit(session, actor, "landing.intent", job.id, detail)
            intent = dict(detail, sequence=event.sequence)
        outcome, reason = perform(platform, actor, job.id, repo, binding, data, port, progress, intent, approval)
        fresh = step == "status" and outcome == "succeeded"
        if outcome == "unfinished" and reason == "checks_pending" and time.monotonic() < deadline:
            time.sleep(min(5, max(0, deadline - time.monotonic())))
        elif outcome != "succeeded":
            raise Refusal(reason, outcome)


def landing(platform, receipt, action, target="main", *, wait=0, approval=None, observed=None, target_head=None):
    db = platform.db
    actor = pwd.getpwuid(os.getuid()).pw_name
    with db.sessions() as session:
        job = session.scalar(select(Job).where(Job.receipt == receipt))
    events = []
    try:
        require(db.verify_audit()["valid"], "history_invalid")
        require(job, "unknown_receipt")
        require(action in ("run", "abandon", "resolve", "status", "review-input"), "invalid_action")
        with nullcontext() if action == "status" else owner_lock(platform, job.id):
            with db.sessions() as session:
                events = history(session, job.id)
                denials = session.scalars(select(AuditEvent).where(
                    AuditEvent.target == job.id, AuditEvent.action == "landing.denied"
                ).order_by(AuditEvent.sequence)).all()
            if action == "status":
                state = "refused" if any(e.detail["reason_code"] in INTRINSIC for e in denials) else "not_started"
                if events:
                    progress = replay(events, events[0]["binding"])
                    state = progress.pending["step"] + "_in_progress" if progress.pending else progress.state
                    if progress.unresolved:
                        state = "unresolved"
                return {"state": state, **(declaration(events[-1]) if state == "operator_declared" else {}),
                        "history": events, "denials": [dict(actor=e.actor, **e.detail) for e in denials]}
            return operate(platform, actor, job, events, action, target, wait, approval, observed, target_head)
    except Refusal as exc:
        repo = job.resolved.get("harness", {}).get("repository", {}) if job else {}
        grant = repo.get("landing", {})
        binding = events[0]["binding"] if events else {}
        # A local authority failure must not downgrade an outstanding send.
        if events and exc.outcome in ("refused", "unfinished") and str(exc) != "history_invalid":
            progress = replay(events, binding)
            if progress.unresolved:
                exc.outcome = "unknown"
            elif progress.state == "operator_required":
                exc.outcome = "failed"
        head = binding.get("head")
        if not head and job and job.artifact_sha256:
            try:
                tip = results._read(platform, results._artifact(job))["candidate"]["tip_sha"]
                head = tip if re.fullmatch("[a-f0-9]{40}", tip) else None
            except (PlatformError, TypeError, KeyError):
                pass
        with db.sessions.begin() as session:
            db.audit(session, actor, "landing.denied", job.id if job else "unknown",
                     dict(subject=job.caller if job else actor, repository=grant.get("repository", repo.get("id")),
                          artifact=job.artifact_sha256 if job else None, head=head,
                          reviewer=grant.get("reviewer"), required_checks=grant.get("required_checks"),
                          reason_code=str(exc), outcome=exc.outcome))
        raise
