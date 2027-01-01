"""Owner-only forge operations. No leases in the coordinator or landing journal."""
from __future__ import annotations

from datetime import datetime
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Protocol
from urllib.parse import urlencode


class Refusal(Exception):
    """Fixed public reason, never an upstream message."""


class Forge(Protocol):
    def fetch(self, path: Path, target: str) -> str: ...
    def push(self, path: Path, branch: str, head: str) -> None: ...
    def pull(self, branch: str, head: str, target: str, *, create: bool) -> int: ...
    def merged(self, number: int, head: str) -> bool: ...
    def verify(self, number: int, head: str, target: str, checks: list[str], reviewer: str) -> None: ...
    def merge(self, number: int, head: str) -> None: ...


def _environment():
    # Keep enrolled broker configuration. In particular no ambient Git helpers,
    # trace files, proxy, provider tokens or authentication fallbacks.
    allowed = {"HOME", "PATH", "XDG_CONFIG_HOME", "CRED_BROKER_IDENTITY_DIR",
               "CRED_BROKER_API_HOST", "CRED_BROKER_API_PORT", "CRED_BROKER_API_ADDRESS",
               "CRED_BROKER_CLIENT_CERTIFICATE", "CRED_BROKER_CLIENT_KEY",
               "CRED_BROKER_SERVER_CA", "CRED_BROKER_SESSION"}
    return {k: v for k, v in os.environ.items() if k in allowed}


def _run(command, *, data=b"", cwd=None, **extra):
    try:
        return subprocess.run(command, cwd=cwd, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env={**_environment(), **extra},
                              check=True, timeout=90).stdout
    except (OSError, subprocess.SubprocessError):
        raise Refusal("forge_unavailable") from None


def _exchange(host, path, method, payload, token_name):
    # This file also runs as a standalone, isolated stdlib child of credctl
    # exec. Only the child receives the lease. HTTPSConnection never redirects.
    headers = {"Accept": "application/json", "User-Agent": "sovite-landing"}
    token = os.environ.pop(token_name) if token_name else None
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload)
    connection = http.client.HTTPSConnection(host, timeout=30)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read(8 * 1024 * 1024)
        if response.status not in (200, 201, 204):
            return response.status, None
        if token and token.encode() in raw:
            raise ValueError
        return response.status, json.loads(raw) if raw else None
    finally:
        connection.close()


if __name__ == "__main__":
    try:
        print(json.dumps(_exchange(*json.load(sys.stdin))))
    except Exception:
        sys.exit(1)
    sys.exit(0)


class _Rest:
    token_name = "FJ_TOKEN"
    page_size = "limit"

    def __init__(self, grant):
        self.repository = grant["repository"]
        self.name = self.repository.split(":")[1]
        self.target = grant["target"]
        self.remote = f'{grant["origin"]}/{self.name}.git'
        self.host = grant["origin"].removeprefix("https://")
        self.prefix = f"/api/v1/repos/{self.name}"

    def _api(self, suffix, method="GET", body=None, capability="pr.manage", **query):
        path = self.prefix + suffix
        if query:
            path += "?" + urlencode(query)
        public = self.token_name == "GH_TOKEN" and method == "GET"
        command = [] if public else [
            "credctl", "exec", capability, "--repository", self.repository, "--"]
        command.extend([sys.executable, "-I", "-S", str(Path(__file__).resolve())])
        request = [self.host, path, method, body, None if public else self.token_name]
        try:
            status, result = json.loads(_run(command, data=json.dumps(request).encode()))
        except ValueError:
            raise Refusal("forge_unavailable") from None
        if public and status in (403, 404):
            raise Refusal("github_public_checks_required")
        if status not in (200, 201, 204):
            raise Refusal("forge_refused")
        return result

    def _list(self, suffix, **query):
        # Even if the server clamps the requested page size, do not miss a
        # subsequent rejection, closed PR, or dismissal.
        for page in range(1, 41):
            rows = self._api(suffix, page=page, **{self.page_size: 50}, **query)
            if rows == []:
                return
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise Refusal("forge_unavailable")
            yield from rows
        raise Refusal("forge_incomplete")

    @staticmethod
    def _git(path, *args):
        # Preserve the broker's identity lookup while keeping libcurl away
        # from a workstation .netrc that could bypass the helper.
        config = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        return _run([
            "git", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=",
            "-c", "credential.helper=!credctl git-credential --capability repo.write",
            "-c", "credential.useHttpPath=true", "-c", "http.followRedirects=false",
            "-c", "fetch.fsckObjects=true", *args,
        ], cwd=path, HOME=os.devnull, XDG_CONFIG_HOME=config,
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https")

    def fetch(self, path, target):
        self._git(path, "fetch", "--no-tags", self.remote, "refs/heads/" + target)
        return self._git(path, "rev-parse", "--verify", "FETCH_HEAD^{commit}").decode().strip()

    def push(self, path, branch, head):
        ref = "refs/heads/" + branch
        found = self._git(path, "ls-remote", "--refs", self.remote, ref)
        if not found:
            self._git(path, "push", self.remote, f"{head}:{ref}")
        elif found != f"{head}\t{ref}\n".encode():
            raise Refusal("branch_conflict")

    def pull(self, branch, head, target, *, create):
        self.branch = branch
        matches = [p for p in self._list("/pulls", state="all")
                   if p["head"]["ref"] == branch and
                   (p["head"].get("repo") or {}).get("full_name") == self.name]
        if len(matches) > 1:
            raise Refusal("pull_conflict")
        if not matches:
            if not create:
                raise Refusal("pull_missing")
            matches.append(self._api("/pulls", "POST", {
                "head": branch, "base": target, "title": f"Coordinator {branch}"}))
        number = matches[0]["number"]
        if type(number) is not int or number < 1:
            raise Refusal("pull_conflict")
        self._read(number, head)
        return number

    def _read(self, number, head):
        pr = self._api(f"/pulls/{number}")
        if (pr["number"] != number or pr["head"]["sha"] != head
                or pr["head"]["ref"] != self.branch
                or pr["head"]["repo"]["full_name"] != self.name
                or pr["base"]["repo"]["full_name"] != self.name
                or pr["base"]["ref"] != self.target):
            raise Refusal("pull_conflict")
        if pr["merged"] is not True and pr["state"] != "open":
            raise Refusal("pull_closed")
        return pr

    def merged(self, number, head):
        return self._read(number, head)["merged"] is True

    def _statuses(self, head):
        combined = self._api(f"/commits/{head}/status", **{self.page_size: 50})
        statuses = combined["statuses"] or []
        if combined["sha"] != head or len(statuses) != combined["total_count"]:
            raise Refusal("checks_missing")
        for status in statuses:
            yield status["context"], status.get("state", status.get("status"))

    def verify(self, number, head, target, checks, reviewer):
        pr = self._read(number, head)
        if pr["merged"] is not False or pr.get("draft") or target != self.target:
            raise Refusal("pull_conflict")
        if pr["mergeable"] is False:
            raise Refusal("rebase_needed")
        if pr["mergeable"] is not True:
            raise Refusal("checks_pending")
        statuses = list(self._statuses(head))
        for check in checks:
            states = [state for name, state in statuses if name == check]
            if not states:
                raise Refusal("checks_missing")
            if any(state not in ("pending", "success") for state in states):
                raise Refusal("checks_failed")
            if "pending" in states:
                raise Refusal("checks_pending")

        login = reviewer.casefold()
        reviews = [r for r in self._list(f"/pulls/{number}/reviews")
                   if r["user"]["login"].casefold() == login
                   and r["state"].upper() not in ("COMMENT", "COMMENTED", "PENDING")]
        latest = max(reviews, key=lambda r: (datetime.fromisoformat(r["submitted_at"]), int(r["id"])),
                     default=None)
        if (not latest or login == pr["user"]["login"].casefold()
                or latest["state"].upper() != "APPROVED" or latest["commit_id"] != head
                or latest.get("dismissed") or latest.get("stale")):
            raise Refusal("review_missing")


class Forgejo(_Rest):
    def merge(self, number, head):
        self._api(f"/pulls/{number}/merge", "POST",
                  {"Do": "merge", "head_commit_id": head, "delete_branch_after_merge": False},
                  capability="pr.merge")


class GitHub(_Rest):
    token_name = "GH_TOKEN"
    page_size = "per_page"

    def __init__(self, grant):
        super().__init__(grant)
        self.host = "api.github.com"
        self.prefix = f"/repos/{self.name}"

    def fetch(self, path, target):
        repo = self._api("")
        if repo.get("private") is not False or repo.get("visibility") != "public":
            raise Refusal("github_public_checks_required")
        return super().fetch(path, target)

    def _statuses(self, head):
        yield from super()._statuses(head)
        result = self._api(f"/commits/{head}/check-runs", per_page=100, filter="latest")
        if len(result["check_runs"]) != result["total_count"]:
            raise Refusal("checks_missing")
        for run in result["check_runs"]:
            if run["head_sha"] != head:
                raise Refusal("checks_missing")
            yield run["name"], run["conclusion"] if run["status"] == "completed" else "pending"

    def merge(self, number, head):
        result = self._api(f"/pulls/{number}/merge", "PUT",
                           {"merge_method": "merge", "sha": head}, capability="pr.merge")
        if result["merged"] is not True:
            raise Refusal("forge_refused")


def make_forge(grant: dict) -> Forge:
    repository, origin = grant["repository"], grant["origin"]
    if not re.fullmatch(r"(github|forgejo):[\w-][\w.-]*/[\w-][\w.-]*", repository, re.ASCII):
        raise Refusal("invalid_repository")
    if repository.startswith("github:") and origin == "https://github.com":
        return GitHub(grant)
    if (repository.startswith("forgejo:") and re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?", origin)
            and origin[8:].split(":")[0].lower().rstrip(".") != "github.com"):
        return Forgejo(grant)
    raise Refusal("invalid_origin")
