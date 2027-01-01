"""Contract checks use synthetic object stores and no transport credentials."""
import json

import pytest

from sovite import landing_forge as ports


BINDING = dict(repository="github:org/sample", branch="session/test-1", head="1" * 40)


@pytest.mark.parametrize("category,outcome,reason", [
    (category, outcome, reason)
    for (category, outcome), reasons in ports.REASON_GROUPS.items() for reason in reasons
])
def test_contract(monkeypatch, category, outcome, reason):
    def post(body):
        return 200, dict(json.loads(body), outcome=outcome, reason_code=reason, message="private",
                         landing_id="lnd_test", repeated=False)
    monkeypatch.setattr(ports, "post", post)
    answer = ports.Broker().execute("status", BINDING, None, None)
    assert (answer["outcome"], answer["reason_code"]) == (outcome, reason)
    assert ports.REASONS[reason] == category
    assert (reason in ports.CANDIDATE_ERRORS) == (category == "candidate")


@pytest.mark.parametrize("code,reason", [(400, "request-invalid"), (401, "unauthenticated"),
                                         (403, "request-denied"), (409, "provider-not-configured")])
def test_transport_refusals(monkeypatch, code, reason):
    monkeypatch.setattr(ports, "post", lambda _: (code, {}))
    answer = ports.Broker().execute("status", BINDING, None, None)
    assert (answer["outcome"], answer["reason_code"]) == ("refused", reason)


@pytest.mark.parametrize("field", ["operation", "branch", "head", "repository"])
def test_foreign_answer(monkeypatch, field):
    def post(body):
        return 200, dict(json.loads(body), outcome="succeeded", landing_id="lnd_test", repeated=False, **{field: "different"})
    monkeypatch.setattr(ports, "post", post)
    assert ports.Broker().execute("merge", BINDING, None, None)["outcome"] == "unknown"


@pytest.mark.parametrize("code", [500, 503])
def test_server_error_with_bound_body(monkeypatch, code):
    def post(body):
        return code, dict(json.loads(body), outcome="succeeded", landing_id="lnd_test", repeated=False,
                          state="merged", pull_request=12, merge_commit="1" * 40)

    monkeypatch.setattr(ports, "post", post)
    assert ports.Broker().execute("merge", BINDING, None, None) == dict(
        outcome="unknown", reason_code="unbound-answer")


@pytest.mark.parametrize("outcome", ["succeeded", "failed", "unfinished", "unknown", "refused"])
def test_unrecognized_publish_reason(monkeypatch, outcome):
    def post(body):
        return 200, dict(json.loads(body), outcome=outcome, landing_id="lnd_test", repeated=False,
                         reason_code="future-private")

    monkeypatch.setattr(ports, "objects", lambda *args: [])
    monkeypatch.setattr(ports, "post", post)
    answer = ports.Broker().execute("publish", dict(BINDING, base="0" * 40), None, None)
    assert answer["reason_code"] == "unrecognized-reason"
    if outcome == "refused":
        assert answer["outcome"] == "refused" and answer["landing_id"] and answer["repeated"] is False
    else:
        assert answer == dict(outcome="unknown", reason_code="unrecognized-reason")


def test_no_redirects(monkeypatch, tmp_path):
    import httpx
    import ssl

    for key in ("CA", "CERT", "KEY", "TOKEN"):
        monkeypatch.setenv("SOVITE_LANDER_" + key, "fixture")
    monkeypatch.setenv("SOVITE_LANDER_ORIGIN", "https://fixture.invalid")
    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", lambda *args: None)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    monkeypatch.setattr(ssl, "create_default_context", lambda **kwargs: context)
    requests = []

    def respond(request):
        assert request.extensions["timeout"]["read"] == 120
        requests.append(request)
        return httpx.Response(307, headers={"Location": "https://different.invalid"})

    client = httpx.Client

    def isolated(**kwargs):
        assert kwargs["trust_env"] is False
        return client(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(httpx, "Client", isolated)
    assert ports.post(b"{}") == (307, {})
    assert len(requests) == 1
    monkeypatch.setenv("SOVITE_LANDER_ORIGIN", "https://fixture.invalid/path")
    with pytest.raises(ports.Refusal, match="invalid_lander_origin"):
        ports.post(b"{}")


def test_synthetic_required():
    with pytest.raises(ports.Refusal, match="coordinator_synthetic_only"):
        ports.make_port(dict(landing=dict(repository="local:org/test", required_checks=["ci"]), synthetic=False,
                             mirror_root="/tmp"))


@pytest.fixture
def local(tmp_path):
    from test_coordinator_session import git
    root = tmp_path / "remote"
    root.mkdir()
    git(root, "init", "--bare", "-b", "main")
    import subprocess
    tree = subprocess.check_output(["git", "-C", str(root), "mktree"], input=b"").decode().strip()
    base = git(root, "commit-tree", tree, "-m", "base")
    head = git(root, "commit-tree", tree, "-p", base, "-m", "head")
    refs = dict(branch="refs/heads/session/test", pull="refs/sovite/pulls/test",
                check=ports.check_ref("ci"), target="refs/heads/main")
    for name, ref in refs.items():
        git(root, "update-ref", ref, base if name == "target" else head)
    repo = dict(synthetic=True, mirror_root=str(root),
                landing=dict(repository="local:org/test", required_checks=["ci"]))
    port = ports.make_port(repo)
    binding = dict(BINDING, branch="session/test", head=head, attempt="test", base=base)
    return port, refs, root, (binding, tmp_path / "git", base)


@pytest.mark.parametrize("ref,reason", [("branch", "head_changed"), ("pull", "pull_changed"),
                                        ("check", "checks_missing")])
def test_local_stale_refs(local, ref, reason):
    from test_coordinator_session import git
    port, refs, root, args = local
    git(root, "update-ref", refs[ref], args[-1])
    if ref == "check":
        assert port.execute("status", *args)["checks"] == "missing"
    with pytest.raises(ports.Refusal, match=reason):
        port.execute("merge", *args)


@pytest.mark.parametrize("ref", ["branch", "pull", "check", "target"])
def test_local_cas(local, monkeypatch, ref):
    from test_coordinator_session import git
    port, refs, root, args = local
    transaction = port.transaction

    def race(*commands):
        git(root, "update-ref", refs[ref], args[0]["head"] if ref == "target" else args[-1])
        transaction(*commands)

    monkeypatch.setattr(port, "transaction", race)
    with pytest.raises(ports.Refusal, match="refs_changed"):
        port.execute("merge", *args)
    assert port.read("refs/sovite/merged/test") is None
    assert git(root, "rev-parse", "main") == (args[0]["head"] if ref == "target" else args[-1])


@pytest.mark.parametrize("change", [
    dict(state="open"), dict(state="closed"), dict(pull_request=True),
    dict(reason_code="context-no-longer-active"), dict(outcome="refused", reason_code="path-excluded"),
    dict(merge_commit="token_like"), dict(reason_code="token_like"),
])
def test_contradictory_evidence(monkeypatch, change):
    def post(body):
        document = dict(json.loads(body), outcome="succeeded", landing_id="lnd_test", repeated=False,
                        state="merged", pull_request=12, merge_commit="1" * 40)
        return 200, dict(document, **change)
    monkeypatch.setattr(ports, "post", post)
    answer = ports.Broker().execute("status", BINDING, None, None)
    assert answer["outcome"] == "unknown" and "token_like" not in json.dumps(answer)


def test_object_limit(monkeypatch):
    def git(*args, **kwargs):
        if args[0] == "rev-list":
            return b"one\ntwo"
        if args[1] == "-t":
            return b"blob"
        return b"x" * (3 * 1024 * 1024 + 1)

    monkeypatch.setattr(ports, "_git", git)
    with pytest.raises(ports.Refusal, match="candidate_too_large"):
        ports.objects(None, "base", "head")


def test_body_limit(monkeypatch):
    monkeypatch.setattr(ports, "objects", lambda *args: [{"data": "x" * (8 * 1024 * 1024)}])
    monkeypatch.setattr(ports, "post", lambda body: pytest.fail("oversized request"))
    with pytest.raises(ports.Refusal, match="candidate_too_large"):
        ports.Broker().execute("publish", dict(BINDING, base="0" * 40), None, None)
