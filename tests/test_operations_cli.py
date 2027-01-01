"""The remote operator CLI uses exact owner operations with no local database authority."""
import json
import hashlib
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

from sovite import cli, operations_cli
from sovite.api import create_app
from sovite.control_client import ControlError
from test_hosting import control_transport
from test_operator_recipes import TOKEN, CALLER, binding, installed  # noqa: F401
from test_direct_c0 import direct, start_body  # noqa: F401
from test_route_policy_store import policy

ENV = {"SOVITE_CONTROL_URL": "https://control.example", "SOVITE_OPERATOR_TOKEN": TOKEN}


def args(*words):
    return cli._build_parser().parse_args(["ops", *words])


def document(tmp_path, value):
    path = tmp_path / "request.json"
    path.write_text(json.dumps(value))
    return str(path)


def invoke(api, *words, env=ENV):
    return operations_cli.execute(args(*words), env=env, transport=control_transport(api))


def test_recipe_and_route_owner_views_and_exact_occurrence(installed, tmp_path):
    platform, _, recipe = installed
    with TestClient(create_app(platform.settings, platform)) as api:
        assert invoke(api, "overview")["generation"] == platform.active()[1]
        state = invoke(api, "recipes")
        assert state == api.get("/api/operator-recipes", headers={"Authorization": "Bearer " + TOKEN}).json()
        assert invoke(api, "route-policies")["items"] == []
        route = policy("change-assessment", "incident-forensics")
        request = document(tmp_path, {"policy": route, "expected_revision": None})
        saved = invoke(api, "route-policy-save", "cli-primary", "--request", request)
        assert invoke(api, "route-policy", "cli-primary")["revision"] == saved["revision"]
        assert invoke(api, "route-policy-revision", "cli-primary", saved["revision"])["policy"] == route
        request = document(tmp_path, {"policy": policy("incident-forensics"), "expected_revision": None})
        with pytest.raises(ControlError, match="route_policy_revision_conflict"):
            invoke(api, "route-policy-save", "cli-primary", "--request", request)
        request = document(tmp_path, {"revision": saved["revision"], "observations": [], "expected_generation": platform.active()[1], "input_class": "C2"})
        preview = invoke(api, "route-policy-preview", "cli-primary", "--request", request)
        browser_preview = api.post("/api/route-policies/cli-primary/preview", headers={"Authorization": "Bearer " + TOKEN}, json={"revision": saved["revision"], "observations": [], "expected_generation": platform.active()[1], "input_class": "C2"}).json()
        assert preview.pop("evaluated_at") <= browser_preview.pop("evaluated_at")
        assert preview == browser_preview
        request = document(tmp_path, binding(platform, recipe, trigger="manual", trigger_id="cli-one"))
        first = invoke(api, "recipe-run", recipe["id"], "--request", request)
        again = invoke(api, "recipe-run", recipe["id"], "--request", request)
        assert first["id"] == again["id"]
        assert invoke(api, "job", first["id"])["id"] == first["id"]
        assert len(invoke(api, "jobs", "--limit", "1")["items"]) == 1
        assert invoke(api, "receipts")["items"][0]["job_id"] == first["id"]
        assert invoke(api, "audit")["verification"]["valid"]
        with pytest.raises(ControlError, match="HTTP 403.*forbidden"):
            invoke(api, "overview", env={**ENV, "SOVITE_OPERATOR_TOKEN": CALLER})


def test_direct_c0_cli_interoperates_with_existing_owner_session(direct, tmp_path):
    _, profile, _, api, _, _ = direct
    cap = invoke(api, "session-capability")["direct_c0"]
    assert cap["available"] is True
    request = document(tmp_path, start_body(profile, "cli-start"))
    first = invoke(api, "session-start", "--request", request)
    assert first["job_id"]
    row = invoke(api, "session", first["session_id"])
    assert row["id"] == first["session_id"]
    assert invoke(api, "session-start", "--request", request)["job_id"] == first["job_id"]
    request = document(tmp_path, {"expected_revision": row["revision"], "idempotency_key": "cli-attach", "operation": "attach"})
    attached = invoke(api, "session-transition", row["id"], "--request", request)
    assert attached["state"] == "active"
    request = document(tmp_path, {"expected_revision": attached["revision"], "idempotency_key": "cli-fixture"})
    receipt = invoke(api, "session-input", row["id"], "--request", request)
    request = document(tmp_path, {"expected_revision": attached["revision"], "idempotency_key": "cli-turn", "operation": "turn", "input_receipt": receipt})
    turned = invoke(api, "session-transition", row["id"], "--request", request)
    assert turned["state"] == "active"
    request = document(tmp_path, {"expected_revision": turned["revision"], "idempotency_key": "cli-close", "operation": "close"})
    assert invoke(api, "session-transition", row["id"], "--request", request)["state"] == "closed"


def test_entry_point_remote_only_and_exact_token(monkeypatch, capsys):
    seen = []

    def handler(request):
        seen.append(request)
        assert str(request.url) == "https://control.example/api/jobs?limit=2"
        assert request.headers["authorization"] == "Bearer " + TOKEN
        return httpx.Response(200, json={"items": []})

    def fail(*unused, **kwargs):
        pytest.fail("Remote operations must not load local runtime settings or database")

    monkeypatch.setattr(cli.Settings, "from_env", classmethod(fail))
    monkeypatch.setattr(cli, "Platform", fail)
    monkeypatch.setattr(cli, "Database", fail)
    monkeypatch.setenv("SOVITE_CONTROL_URL", ENV["SOVITE_CONTROL_URL"])
    monkeypatch.setenv("SOVITE_OPERATOR_TOKEN", TOKEN)
    monkeypatch.setenv("SOVITE_AUTHOR_TOKEN", "wrong-role-credential" * 2)
    monkeypatch.setattr(operations_cli, "_client", lambda **kw: httpx.Client(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(sys, "argv", ["sovite", "ops", "jobs", "--limit", "2"])
    cli.main()
    assert json.loads(capsys.readouterr().out) == {"items": []}
    assert len(seen) == 1


@pytest.mark.parametrize("words,env,match", [
    (("job", "../private"), ENV, "identifier"),
    (("jobs", "--limit", "501"), ENV, "Limit"),
    (("overview",), {**ENV, "SOVITE_CONTROL_URL": "http://control.example"}, "HTTPS"),
    (("overview",), {"SOVITE_CONTROL_URL": ENV["SOVITE_CONTROL_URL"], "SOVITE_AUTHOR_TOKEN": TOKEN}, "SOVITE_OPERATOR_TOKEN"),
])
def test_invalid_target_or_role_refused_before_network(words, env, match):
    with pytest.raises(ControlError, match=match):
        operations_cli.execute(args(*words), env=env, transport=httpx.MockTransport(lambda request: pytest.fail("unexpected request")))


@pytest.mark.parametrize("payload", [b'{"a":1,"a":2}', b'{"a":1e999}', b'[]'])
def test_invalid_request_refused_before_network(tmp_path, payload):
    path = tmp_path / "input.json"
    path.write_bytes(payload)
    with pytest.raises(ControlError, match="bounded JSON"):
        operations_cli.execute(args("session-start", "--request", str(path)), env=ENV,
                               transport=httpx.MockTransport(lambda request: pytest.fail("unexpected request")))


@pytest.mark.parametrize("failure", ["redirect", "malformed", "timeout", "refusal"])
def test_mutating_request_never_retried_or_redirected(tmp_path, failure):
    calls = []

    def handler(request):
        calls.append(request)
        if failure == "redirect":
            return httpx.Response(307, headers={"location": "https://foreign.example"})
        if failure == "malformed":
            return httpx.Response(200, content=b"wrong")
        if failure == "timeout":
            raise httpx.ReadTimeout("sensitive upstream exception", request=request)
        return httpx.Response(409, json={"detail": {"code": "stale_revision", "message": "sensitive owner detail"}})

    path = document(tmp_path, {"expected_revision": 1})
    with pytest.raises(ControlError) as error:
        operations_cli.execute(args("session-transition", "session-1", "--request", path), env=ENV,
                               transport=httpx.MockTransport(handler))
    assert len(calls) == 1
    assert "sensitive" not in str(error.value)
    if failure == "refusal":
        assert "stale_revision" in str(error.value)


def test_submit_posts_operator_job_and_reuses_idempotency_key():
    calls = []

    def handler(request):
        calls.append(request)
        assert request.method == "POST"
        assert request.url.path == "/api/jobs"
        assert request.headers["authorization"] == "Bearer " + TOKEN
        assert json.loads(request.content) == {"grant_id": "grant-a", "task": "do it", "input_class": "C2", "idempotency_key": "same-key"}
        return httpx.Response(201, json={"id": "job-1", "status": "queued"})

    transport = httpx.MockTransport(handler)
    first = operations_cli.execute(args("submit", "--grant", "grant-a", "--input", "do it", "--input-class", "C2", "--idempotency-key", "same-key"), env=ENV, transport=transport)
    again = operations_cli.execute(args("submit", "--grant", "grant-a", "--input", "do it", "--input-class", "C2", "--idempotency-key", "same-key"), env=ENV, transport=transport)
    assert first["id"] == again["id"] == "job-1"
    assert len(calls) == 2


def test_wait_timeout_and_failed_job_exit_codes():
    def queued(request):
        return httpx.Response(200, json={"id": "job-1", "status": "running"})

    timed_out = operations_cli.execute(args("wait", "job-1", "--timeout", "0"), env=ENV, transport=httpx.MockTransport(queued))
    assert timed_out["status"] == "running"
    assert operations_cli.wait_exit_code(timed_out) == 2

    failed = operations_cli.execute(
        args("wait", "job-1", "--timeout", "1"), env=ENV,
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"id": "job-1", "status": "failed", "error_code": "execution_failed"})),
    )
    assert operations_cli.wait_exit_code(failed) == 1


def test_result_verifies_recorded_sha256_and_refuses_mismatch():
    artifact = b'{"answer":"ok"}'
    digest = hashlib.sha256(artifact).hexdigest()

    def handler(request):
        if request.url.path == "/api/jobs/job-1":
            return httpx.Response(200, json={"id": "job-1", "status": "completed", "artifact_available": True, "artifact_sha256": digest})
        return httpx.Response(200, content=artifact, headers={"content-type": "application/json"})

    assert operations_cli.execute(args("result", "job-1"), env=ENV, transport=httpx.MockTransport(handler)) == artifact

    def mismatch(request):
        if request.url.path == "/api/jobs/job-1":
            return httpx.Response(200, json={"id": "job-1", "status": "completed", "artifact_available": True, "artifact_sha256": "0" * 64})
        return httpx.Response(200, content=artifact)

    with pytest.raises(ControlError, match="does not match"):
        operations_cli.execute(args("result", "job-1"), env=ENV, transport=httpx.MockTransport(mismatch))


def test_new_commands_require_operator_token_before_network():
    for words in (("submit", "--grant", "grant-a", "--input", "task", "--idempotency-key", "same-key"), ("wait", "job-1"), ("result", "job-1")):
        with pytest.raises(ControlError, match="SOVITE_OPERATOR_TOKEN"):
            operations_cli.execute(args(*words), env={"SOVITE_CONTROL_URL": ENV["SOVITE_CONTROL_URL"]},
                                   transport=httpx.MockTransport(lambda request: pytest.fail("unexpected request")))
