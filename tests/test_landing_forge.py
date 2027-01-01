"""REST wire contract and broker boundary, without any service calls."""
import json
import os
import subprocess
from urllib.parse import parse_qs, urlsplit

import pytest

from sovite import landing_forge as forge


HEAD = "a" * 40
BRANCH = "session/attempt"
NAME = "owner/repo"


def grant(provider):
    return {"repository": f"{provider}:{NAME}", "target": "main",
            "origin": "https://github.com" if provider == "github" else "https://forge.invalid"}


@pytest.fixture(params=["forgejo", "github"])
def wire(request, monkeypatch):
    provider = request.param
    gh = provider == "github"
    adapter = forge.make_forge(grant(provider))
    repo = {"full_name": NAME}
    pr = {"number": 7, "state": "open", "merged": False, "mergeable": True,
          "head": {"repo": repo, "ref": BRANCH, "sha": HEAD},
          "base": {"repo": repo, "ref": "main"}, "user": {"login": "bot"}}
    review = {"user": {"login": "peer"}, "state": "APPROVED", "commit_id": HEAD, "id": 20,
              "submitted_at": "2027-01-01T01:00:00Z"}
    status = {"context": "ci", "state" if gh else "status": "success"}
    responses = {
        "/pulls": [], "/pulls/7": pr, "/pulls/7/reviews": [review],
        f"/commits/{HEAD}/status": {"sha": HEAD, "statuses": [status], "total_count": 1},
        f"/commits/{HEAD}/check-runs": {"check_runs": [], "total_count": 0},
        "": {"private": False, "visibility": "public"},
    }
    mutations = []

    def run(command, *, data, **kwargs):
        host, path, method, body, token = json.loads(data)
        assert host == ("api.github.com" if gh else "forge.invalid")
        prefix = ("" if gh else "/api/v1") + "/repos/" + NAME
        assert path.startswith(prefix)
        url = urlsplit(path[len(prefix):])
        if gh and method == "GET":
            assert token is None and "credctl" not in command
        else:
            assert token == ("GH_TOKEN" if gh else "FJ_TOKEN")
            capability = "pr.merge" if url.path.endswith("/merge") else "pr.manage"
            assert command[:6] == ["credctl", "exec", capability, "--repository",
                                    grant(provider)["repository"], "--"]
        if method == "GET":
            page = parse_qs(url.query).get("page", ["1"])
            result = responses[url.path] if page == ["1"] else []
            return json.dumps([200, result])
        mutations.append(url.path)
        if url.path == "/pulls":
            assert method == "POST" and body["head"] == BRANCH and body["base"] == "main"
            responses["/pulls"].append(pr)
            return json.dumps([201, pr])
        assert url.path == "/pulls/7/merge"
        if gh:
            assert method == "PUT" and body == {"merge_method": "merge", "sha": HEAD}
        else:
            assert method == "POST" and body == {
                "Do": "merge", "head_commit_id": HEAD, "delete_branch_after_merge": False}
        pr.update(merged=True, state="closed")
        return json.dumps([200, {"merged": True}] if gh else [204, None])

    monkeypatch.setattr(forge, "_run", run)
    return adapter, responses, mutations


def test_reconcile_and_pinned_merge(wire):
    adapter, _, effects = wire
    for create in (True, True, False):
        assert adapter.pull(BRANCH, HEAD, "main", create=create) == 7
    assert not adapter.merged(7, HEAD)
    adapter.verify(7, HEAD, "main", ["ci"], "peer")
    adapter.merge(7, HEAD)
    assert adapter.merged(7, HEAD)
    assert adapter.pull(BRANCH, HEAD, "main", create=False) == 7
    assert effects == ["/pulls", "/pulls/7/merge"]


@pytest.mark.parametrize("change,reason", [
    ("base", "pull_conflict"), ("head", "pull_conflict"), ("fork", "pull_conflict"),
    ("closed", "pull_closed"), ("conflict", "rebase_needed"), ("self", "review_missing"),
    ("dismissed", "review_missing"), ("stale", "review_missing"), ("old", "review_missing"),
    ("rejected", "review_missing"), ("unlisted", "review_missing"),
    ("missing", "checks_missing"), ("pending", "checks_pending"), ("failed", "checks_failed"),
])
def test_live_preconditions(wire, change, reason):
    adapter, responses, effects = wire
    adapter.pull(BRANCH, HEAD, "main", create=True)
    pr = responses["/pulls/7"]
    reviews = responses["/pulls/7/reviews"]
    status = responses[f"/commits/{HEAD}/status"]["statuses"][0]
    if change == "base":
        pr["base"]["ref"] = "other"
    elif change == "head":
        pr["head"]["sha"] = "b" * 40
    elif change == "fork":
        pr["head"]["repo"] = {"full_name": "fork/repo"}
    elif change == "closed":
        pr["state"] = "closed"
    elif change == "conflict":
        pr["mergeable"] = False
    elif change == "self":
        pr["user"]["login"] = "Peer"
    elif change in ("dismissed", "stale"):
        reviews[0][change] = True
    elif change == "old":
        reviews[0]["commit_id"] = "b" * 40
    elif change == "rejected":
        reviews.insert(0, {**reviews[0], "state": "CHANGES_REQUESTED", "id": 19,
                           "submitted_at": "2027-01-01T01:10:00Z"})
    elif change == "unlisted":
        reviews[0]["user"]["login"] = "other"
    elif change == "missing":
        status["context"] = "other"
    else:
        status["state" if "state" in status else "status"] = change
    with pytest.raises(forge.Refusal, match=reason):
        adapter.verify(7, HEAD, "main", ["ci"], "peer")
    assert effects == ["/pulls"]


def test_incomplete_statuses_refused(wire):
    adapter, responses, _ = wire
    adapter.pull(BRANCH, HEAD, "main", create=True)
    responses[f"/commits/{HEAD}/status"]["total_count"] = 2
    with pytest.raises(forge.Refusal, match="checks_missing"):
        adapter.verify(7, HEAD, "main", ["ci"], "peer")


@pytest.mark.parametrize("wire", ["github"], indirect=True)
def test_public_github_check_runs(wire, tmp_path):
    adapter, responses, effects = wire
    responses[""]["private"] = True
    with pytest.raises(forge.Refusal, match="github_public_checks_required"):
        adapter.fetch(tmp_path, "main")
    assert not effects
    responses[""]["private"] = False
    run = {"head_sha": HEAD, "status": "completed", "name": "build", "conclusion": "success"}
    responses[f"/commits/{HEAD}/check-runs"].update(check_runs=[run], total_count=1)
    adapter.pull(BRANCH, HEAD, "main", create=True)
    adapter.verify(7, HEAD, "main", ["ci", "build"], "peer")
    run["conclusion"] = "failure"
    with pytest.raises(forge.Refusal, match="checks_failed"):
        adapter.verify(7, HEAD, "main", ["ci", "build"], "peer")


@pytest.mark.parametrize("provider,origin", [
    ("github", "https://other.invalid"), ("forgejo", "http://forge.invalid"),
    ("forgejo", "https://github.com"),
    ("forgejo", "https://user:pass@forge.invalid"), ("forgejo", "https://forge.invalid/foo"),
])
def test_origin(provider, origin):
    with pytest.raises(forge.Refusal, match="invalid_origin"):
        forge.make_forge({**grant(provider), "origin": origin})


def test_git_helper_scoped_and_nonforcing(monkeypatch, tmp_path):
    adapter = forge.make_forge(grant("forgejo"))
    commands = []
    existing = b""
    monkeypatch.setenv("GIT_TRACE_CURL", "1")
    monkeypatch.setenv("FJ_TOKEN", "ambient")

    def git(command, **kwargs):
        commands.append(command)
        env = kwargs["env"]
        assert "GIT_TRACE_CURL" not in env and "FJ_TOKEN" not in env
        assert env["HOME"] == os.devnull
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull and env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_ALLOW_PROTOCOL"] == "https"
        assert "credential.helper=!credctl git-credential --capability repo.write" in command
        assert "credential.useHttpPath=true" in command and "http.followRedirects=false" in command
        assert "core.hooksPath=/dev/null" in command
        if "rev-parse" not in command:
            assert "https://forge.invalid/owner/repo.git" in command
        value = HEAD.encode() if "rev-parse" in command else existing
        return subprocess.CompletedProcess(command, 0, stdout=value)

    monkeypatch.setattr(subprocess, "run", git)
    assert adapter.fetch(tmp_path, "main") == HEAD
    adapter.push(tmp_path, BRANCH, HEAD)
    existing = f"{HEAD}\trefs/heads/{BRANCH}\n".encode()
    adapter.push(tmp_path, BRANCH, HEAD)
    with pytest.raises(forge.Refusal, match="branch_conflict"):
        adapter.push(tmp_path, BRANCH, "b" * 40)
    push, = [c for c in commands if "push" in c]
    assert push[push.index("push"):] == ["push", adapter.remote, f"{HEAD}:refs/heads/{BRANCH}"]


def test_no_redirect_or_lease_disclosure(monkeypatch, capsys):
    requests = []

    class Connection:
        status = 302

        def __init__(self, host, timeout):
            assert host == "forge.invalid"

        def request(self, method, path, body, headers):
            requests.append(path)
            assert headers["Authorization"] == "Bearer sentinel"

        def getresponse(self):
            return self

        def read(self, limit):
            return b'{"detail":"sentinel"}'

        def close(self):
            pass

    monkeypatch.setattr(forge.http.client, "HTTPSConnection", Connection)
    monkeypatch.setenv("FJ_TOKEN", "sentinel")
    assert forge._exchange("forge.invalid", "/req", "GET", None, "FJ_TOKEN") == (302, None)
    assert "FJ_TOKEN" not in os.environ and requests == ["/req"]
    Connection.status = 200
    monkeypatch.setenv("FJ_TOKEN", "sentinel")
    with pytest.raises(ValueError):
        forge._exchange("forge.invalid", "/req", "GET", None, "FJ_TOKEN")
    assert "sentinel" not in str(capsys.readouterr())
