"""Owner landing port. Only the broker speaks to a forge."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
from typing import Protocol

import httpx

from .repository_sessions import _git, _git_env, _run_git, _safe_path


class Refusal(Exception):
    """Fixed public reason, never an upstream message."""

    def __init__(self, reason, outcome="refused"):
        super().__init__(reason)
        self.outcome = outcome


class LandingPort(Protocol):
    def execute(self, operation: str, binding: dict, path: Path, current: str) -> dict: ...


def objects(path, base, head):
    ids = _git("rev-list", "--objects", "--no-object-names", f"{base}..{head}", "--", cwd=path)
    items = []
    size = 0
    for oid in ids.decode().splitlines():
        kind = _git("cat-file", "-t", oid, cwd=path).decode().strip()
        data = _git("cat-file", kind, oid, cwd=path)
        size += len(data)
        if size > 6 * 1024 * 1024:
            raise Refusal("candidate_too_large")
        items.append(dict(type=kind, data=base64.b64encode(data).decode()))
    return items


def post(body):
    # Transport configuration belongs to the owner, never to the job or grant.
    env = os.environ
    origin = env["SOVITE_LANDER_ORIGIN"]
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?", origin):
        raise Refusal("invalid_lander_origin")
    context = ssl.create_default_context(cafile=env["SOVITE_LANDER_CA"])
    context.load_cert_chain(env["SOVITE_LANDER_CERT"], env["SOVITE_LANDER_KEY"])
    headers = {"Authorization": "Bearer " + env["SOVITE_LANDER_TOKEN"], "Content-Type": "application/json"}
    with httpx.Client(verify=context, trust_env=False, follow_redirects=False, timeout=120) as client:
        response = client.post(origin + "/v1/landings", content=body, headers=headers)
        try:
            document = response.json()
        except ValueError:
            document = {}
        return response.status_code, document if isinstance(document, dict) else {}


# Never persist arbitrary strings from the wire, even syntactically valid tokens.
# (classification, usual wire outcome) -> public reason codes
REASON_GROUPS = {
    ("candidate", "refused"): """
excluded-path-holds-link landing-history-too-long
base-not-recent rebase-needed path-excluded submodule-not-allowed candidate-not-linear
candidate-too-large commit-too-large name-too-long path-too-long tree-too-deep
too-many-entries too-many-changed-paths empty-directory names-collide ci-skip-marker
candidate-empty commit-not-acceptable tree-not-acceptable objects-not-acceptable objects-incomplete
""".split(),
    ("environment", "refused"): """
repository-unregistered landing-not-granted project-suspended landing-not-configured
context-no-longer-active branch-not-an-attempt-branch branch-is-target-or-default
branch-exists branch-protected landing-owned-by-another not-published head-sha-mismatch
pull-request-not-opened-here pull-request-changed review-missing provider-credential-refused
pull-request-missing pull-request-closed pull-request-target-mismatch push-rejected
pull-request-merged-elsewhere pull-request-not-open pull-request-draft
pull-request-not-mergeable checks-missing checks-not-successful forge-merge-refused
forge-refused provider-not-configured
delegation-capability-excluded delegation-target-excluded
""".split(),
    ("environment", "failed"): ["forge-read-failed", "forge-unreachable", "merged-into-another-branch"],
    ("environment", "succeeded"): ["target-moved-at-merge", "merge-base-unverified"],
    ("unknown", "unknown"): ["broker-fault", "forge-outcome-unknown", "merge-unverified"],
}
REASONS = {reason: category for (category, _), group in REASON_GROUPS.items() for reason in group}
CANDIDATE_ERRORS = {reason for reason, category in REASONS.items() if category == "candidate"}


class Broker:
    def __init__(self, checks=(), *, review_required=False):
        self.checks = checks
        self.review_required = review_required

    def execute(self, operation, binding, path, current):
        request = {key: binding[key] for key in ("repository", "branch", "head")}
        request["operation"] = operation
        payload = dict(request)
        if operation == "publish":
            payload.update(base=binding["base"], objects=objects(path, binding["base"], binding["head"]))
        body = json.dumps(payload, separators=(",", ":")).encode()
        if len(body) > 8 * 1024 * 1024:
            raise Refusal("candidate_too_large")
        code, result = post(body)
        errors = {400: "request-invalid", 401: "unauthenticated",
                  403: "request-denied", 409: "provider-not-configured"}
        if code in errors:
            return dict(outcome="refused", reason_code=errors[code])
        if code != 200 or any(result.get(k) != v for k, v in request.items()):
            return dict(outcome="unknown", reason_code="unbound-answer")
        outcome = result.get("outcome")
        if outcome not in ("succeeded", "refused", "failed", "unfinished", "unknown"):
            return dict(outcome="unknown", reason_code="invalid-outcome")
        reason = result.get("reason_code")
        unrecognized = reason is not None and (not isinstance(reason, str) or reason not in REASONS)
        if unrecognized:
            reason = "unrecognized-reason"
            if operation != "publish" or outcome != "refused":
                return dict(outcome="unknown", reason_code=reason)
        state, commit = result.get("state"), result.get("merge_commit")
        number = result.get("pull_request")
        if (state not in (None, "open", "closed", "merged")
                or (number is not None and (type(number) is not int or number < 1))
                or (commit is not None and (state != "merged" or not isinstance(commit, str)
                                            or not re.fullmatch("[0-9a-f]{40}", commit)))
                or (outcome == "refused" and state == "merged")
                or (outcome == "succeeded" and reason not in
                    (None, "target-moved-at-merge", "merge-base-unverified"))):
            return dict(outcome="unknown", reason_code="invalid-answer")
        answer = dict(outcome=outcome, reason_code=reason)
        identifier = result.get("landing_id")
        if not (isinstance(identifier, str) and re.fullmatch(r"lnd_[a-zA-Z0-9_-]{1,80}", identifier)
                and type(result.get("repeated")) is bool):
            return dict(outcome="unknown", reason_code="invalid-answer")
        answer.update(landing_id=hashlib.sha256(identifier.encode()).hexdigest(), repeated=result["repeated"])
        if "target" in result:
            answer["target_match"] = result["target"] == binding["target"]
        if "require_approving_review" in result:
            answer["review_match"] = result["require_approving_review"] is self.review_required
        if "required_checks" in result:
            checks = result["required_checks"]
            answer["checks_match"] = (isinstance(checks, list) and all(isinstance(c, str) for c in checks)
                                      and sorted(checks) == sorted(self.checks))
        for key in ("target_seen", "merged_onto"):
            if key in result:
                value = result[key]
                answer[key] = value if isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value) else None
        if number is not None:
            answer["number"] = number
        if state is not None:
            answer["state"] = state
        if result.get("checks") in ("success", "none-possible", "pending", "failed", "missing"):
            answer["checks"] = result["checks"]
        if commit is not None:
            answer["merge_commit"] = commit
        return answer


def check_ref(name):
    return "refs/sovite/checks/" + hashlib.sha256(name.encode()).hexdigest()


def mirror_view(repo, path):
    """Expose only the fixture objects and refs, never its config or hooks."""
    mirror = _safe_path(repo["mirror_root"], "mirror")
    if not (mirror / "HEAD").is_file() or not (mirror / "objects").is_dir():
        raise Refusal("mirror_unavailable")
    root = path.parent / "mirror.git"
    if not root.exists():
        root.mkdir()
        (root / "HEAD").write_text("ref: refs/heads/main\n")
        for name in ("objects", "refs", "packed-refs"):
            (root / name).symlink_to(mirror / name)
    return root


class Local:
    """Synthetic bare mirror. Ref transactions stand in for forge operations."""
    def __init__(self, repo):
        self.repo = repo
        self.checks = repo["landing"]["required_checks"]

    def read(self, ref):
        code, value = _run_git("rev-parse", "--verify", ref, cwd=self.root)
        return None if code else value.decode().strip()

    def transaction(self, *commands):
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "update-ref", "--no-deref", "--stdin"],
                       cwd=self.root, env=_git_env(), input=("\n".join(commands) + "\n").encode(),
                       capture_output=True, check=True, timeout=30)

    def execute(self, operation, binding, path, current):
        self.root = mirror_view(self.repo, path)
        head, attempt = binding["head"], binding["attempt"]
        branch = "refs/heads/" + binding["branch"]
        pull = "refs/sovite/pulls/" + attempt
        merged = "refs/sovite/merged/" + attempt
        number = int(hashlib.sha256(attempt.encode()).hexdigest()[:12], 16) + 1
        if operation == "publish" and not self.read(branch):
            _git("fetch", "--no-tags", "--no-write-fetch-head", str(path), head, cwd=self.root)
            self.transaction(f"create {branch} {head}")
        if self.read(branch) != head:
            raise Refusal("head_changed")
        if operation == "publish":
            return dict(outcome="succeeded")
        if operation == "pull" and not self.read(pull):
            self.transaction(f"verify {branch} {head}", f"create {pull} {head}")
        if self.read(pull) != head:
            raise Refusal("pull_changed")
        answer = dict(outcome="succeeded", number=number, state="open")
        previous = self.read(merged)
        if previous:
            return dict(answer, state="merged", merge_commit=previous)
        refs = [check_ref(name) for name in self.checks]
        passed = all(self.read(ref) == head for ref in refs)
        if operation == "status":
            return dict(answer, checks="success" if passed else "missing")
        if operation == "merge":
            if not passed:
                raise Refusal("checks_missing")
            tree = _git("merge-tree", "--write-tree", current, head, cwd=self.root).decode().strip()
            commit = _git("-c", "user.name=Sovite", "-c", "user.email=local@example.invalid",
                          "commit-tree", tree, "-p", current, "-p", head, "-m", attempt,
                          cwd=self.root).decode().strip()
            try:
                self.transaction(f"verify {branch} {head}", f"verify {pull} {head}",
                                 *(f"verify {ref} {head}" for ref in refs),
                                 f"update refs/heads/main {commit} {current}", f"create {merged} {commit}")
            except subprocess.CalledProcessError:
                # The atomic transaction was rejected. A lost acknowledgement
                # (timeout or interruption) instead requires a marker read.
                if self.read(merged):
                    raise
                raise Refusal("refs_changed") from None
            return dict(answer, state="merged", merge_commit=commit)
        return answer


def make_port(repo) -> LandingPort:
    if repo["landing"]["repository"].startswith("local:"):
        if repo.get("synthetic") is not True:
            raise Refusal("coordinator_synthetic_only")
        return Local(repo)
    grant = repo["landing"]
    return Broker(grant["required_checks"], review_required=grant.get("broker_review") == "required")
