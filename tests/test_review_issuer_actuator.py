"""Synthetic, closed owner responses; no OAuth or Work service calls."""
from base64 import urlsafe_b64encode
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from sovite import review_issuer_actuator as issuer
from sovite.db import digest

NOW = 1798138500
OCC = "a" * 64
OWNER = "0" * 26
WORKSPACE = "1" * 26
GRANT = "2" * 26
RUN = "run_" + "3" * 26
INVOCATION = "inv_" + "4" * 26
ATTEMPT = "att_" + "5" * 26
LEASE = "lease_" + "6" * 26
ITEM_UUID = "00000000-0000-4000-8000-000000000001"


def iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


class Case:
    def __init__(self, path):
        self.now = NOW
        self.scope = {"schema_version": "review-issuer-scope/v1", "environment_id": "fixture", "resource": "https://example.invalid/mcp",
                      "client_id": issuer.CLIENT_ID, "owner_id": OWNER, "workspace_id": WORKSPACE, "repo_id": "repo-a",
                      "expires_at": NOW + 7200, "approved_calls": []}
        local = {"recipe_id": "security", "caller": "collector", "grant_id": "local-grant", "policy_id": "policy", "target_id": "target", "input_class": "C3"}
        self.cfg = {**{k: self.scope[k] for k in ("environment_id", "resource", "client_id", "owner_id", "workspace_id", "repo_id")},
                    "schema": issuer.CONFIG_SCHEMA, "oauth_issuer": "https://example.invalid/oauth", "grant_id": GRANT,
                    "principal_epoch": 7, "scope_binding_sha256": digest({k: v for k, v in self.scope.items() if k != "approved_calls"}),
                    "access_token_key_id": "as-2026-09", "access_token_key_sha256": "a" * 64, "ca_sha256": "b" * 64,
                    "local_review": local, "sprint_id": 9, "track_name": "platform", "priority": 4, "require_review": True,
                    "run_manifest": {"harness_id": "sovite-issuer", "harness_build": "fixture", "model_id": "issuer-no-model",
                                     "recipe_id": "security", "observed_profile": {"instruction_digest": "c" * 64, "skill_digests": []}},
                    "observation_max_age_seconds": 30, "max_lease_ttl_seconds": 600, "scope_owner_uid": 0, "observation_owner_uid": 0}
        intent = {"schema": "sovite.review-enrollment-intent/v1", "request": {**{k: local[k] for k in ("recipe_id", "caller", "input_class")},
                    "workspace_id": WORKSPACE, "repository_id": "repo-a", "occurrence_id": OCC, "generation": "generation-1", "task_digest": "d" * 64},
                  **{k: local[k] for k in ("grant_id", "policy_id", "target_id")}, "recipe_revision": "sha256:" + "a" * 64,
                  "target_enrollment_revision": "sha256:" + "b" * 64, "trigger": "manual", "schedule_slot": None,
                  "source_base": "0" * 40, "source_head": "1" * 40, "packet_digest": "sha256:" + "c" * 64,
                  "occurrence_digest": "d" * 64, "expires_at": iso(NOW + 3600), "dispatch_record_key": "dispatch_occ_" + "e" * 64,
                  "job_key": "f" * 64}
        self.item = {"intent": intent, "intent_digest": digest(intent), "state": "pending"}
        self.observation = {"schema": "sovite.review-enrollment-observation/v1", "observed_at": iso(NOW), "items": [self.item], "next": None}
        self.root = path / "issuer"
        self.root.mkdir(mode=0o700)
        self.journal = issuer.Journal(self.root, OCC)
        self.calls = []
        self.results = {
            "create_task": {"item_id": 37, "review_release_digest": digest({"aggregate_uuid": ITEM_UUID,
                "item_revision": self.basis_revision(), "acceptance_contract": {"verification_profile": "human-authorized",
                "review_protocol": "browser-outcome-v1"}, "context_refs": []})},
            "register_run": {"run_id": RUN, "correlation_status": "bound", "receipt": {
                "schema": "sprintctl-run-invocation-receipt/v1", "repo_id": "repo-a", "invocation_id": INVOCATION,
                "attempt_id": ATTEMPT, "owner_record_kind": "run", "owner_record_id": RUN,
                "owner_record_digest": "e" * 64, "owner_binding": issuer.owner_binding(self.cfg)}},
        }
        self.acquired = NOW
        self.fail_once = False
        self.owner = self.make_actuator()

    def make_actuator(self):
        return issuer.Actuator(self.cfg, OCC, self.journal, lambda: deepcopy(self.observation), lambda: deepcopy(self.scope), self.gateway, clock=lambda: self.now)

    def basis_revision(self):
        description = "Review intent sha256:" + self.item["intent_digest"]
        return "item:" + ITEM_UUID + "@description:v0@sha256:" + hashlib.sha256(description.encode()).hexdigest() + "@revise:0"

    def lease(self):
        return {"lease_id": LEASE, "item_id": 37, "run_id": RUN, "generation": 1,
                "principal_id": issuer.principal(self.cfg), "workspace_id": WORKSPACE, "state": "active",
                "ttl_seconds": 600, "heartbeat_interval_seconds": 120, "acquired_at": iso(self.acquired),
                "heartbeat_at": iso(self.now), "expires_at": iso(self.now + 600), "ended_at": None, "end_reason": None,
                "takeover_of": None, "superseded_by": None,
                "basis_item_revision": self.basis_revision(),
                "basis_release_digest": self.results["create_task"].get("review_release_digest"),
                "verification": {"profile": "human-authorized" if self.cfg["require_review"] else "checked",
                                 "required_checks": [], "requirements": ["human-authorization" if self.cfg["require_review"] else "checks"]}}

    def gateway(self, params):
        assert self.journal.read()["pending"]["params"] == params
        self.calls.append(deepcopy(params))
        if self.fail_once:
            self.fail_once = False
            raise TimeoutError("synthetic response lost")
        name = params["name"]
        if name in self.results:
            return deepcopy(self.results[name])
        if name == "claim_work":
            return {"repo_id": "repo-a", "lease": self.lease(), "resumed": False, "took_over": None,
                    "warnings": [{"code": "reclaim-observation-unavailable", "message": "recording reclaim facts requires work:read and work:evidence"}]}
        assert name == "heartbeat"
        return {"repo_id": "repo-a", "lease": self.lease()}

    def refresh(self, seconds=0):
        self.now += seconds
        self.observation["observed_at"] = iso(self.now)

    def approve(self, tool):
        plan = self.owner.call("plan")
        assert plan["approval"]["tool"] == tool
        self.scope["approved_calls"] = [plan["approval"]]
        return plan["approval"]

    def step(self, tool):
        self.approve(tool)
        return self.owner.call("step")

    def complete(self):
        for tool in issuer.STEPS:
            result = self.step(tool)
        return result


def test_exact_steps_restart_and_same_lease_heartbeat(tmp_path):
    case = Case(tmp_path)
    plan = case.approve("create_task")
    assert case.calls == [] and case.journal.read() is None
    response = case.owner.call("step")
    assert response["receipt"] is None and digest(case.calls[0]) == plan["params_sha256"]
    assert case.calls[0]["arguments"]["require_review"] is True
    assert case.item["intent_digest"] in case.calls[0]["arguments"]["description"]
    case.owner = case.make_actuator()
    case.step("register_run")
    assert case.calls[1]["arguments"]["model_id"] == "issuer-no-model"
    result = case.step("claim_work")["receipt"]
    assert result["run_receipt"] == case.results["register_run"]["receipt"]
    assert result["lease"]["lease_id"] == LEASE and result["dispatch_authorized"] is False
    assert result["owner_live_recheck_required"] is True
    assert case.owner.call("step")["state"] == "lease_observed" and len(case.calls) == 3
    case.refresh(120)
    case.step("heartbeat")
    assert case.calls[3]["arguments"] == {"lease_id": LEASE, "run_id": RUN}
    assert case.journal.read()["heartbeat"]["result"]["lease"]["generation"] == 1
    assert case.journal.read()["heartbeat"]["count"] == 1
    assert len({call["arguments"]["idempotency_key"] for call in case.calls[:3]}) == 3
    assert (case.journal.path.stat().st_mode & 0o777) == 0o600
    case.item["state"] = "admitted"
    case.refresh(120)
    with pytest.raises(issuer.Refused, match="owner_intent_not_pending"):
        case.owner.call("step")
    assert len(case.calls) == 4


def test_ambiguous_request_requires_explicit_same_key_reconciliation(tmp_path):
    case = Case(tmp_path)
    planned = case.approve("create_task")
    case.fail_once = True
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("step")
    stored = case.journal.read()["pending"]
    assert stored["params_sha256"] == planned["params_sha256"]
    case.owner = case.make_actuator()
    with pytest.raises(issuer.Refused, match="reconciliation_required"):
        case.owner.call("step")
    assert len(case.calls) == 1
    case.scope["approved_calls"] = []
    with pytest.raises(issuer.Refused, match="approval_required"):
        case.owner.call("reconcile")
    assert len(case.calls) == 1 and case.journal.read()["pending"] == stored
    case.approve("create_task")
    case.owner.call("reconcile")
    assert case.calls[0] == case.calls[1] and case.journal.read()["pending"] is None
    assert case.journal.read()["steps"]["create_task"]["reconciled"] is True
    assert case.owner.call("plan")["approval"]["tool"] == "register_run"


@pytest.mark.parametrize("mutation", ["legacy", "unbound", "foreign_repo", "foreign_grant", "foreign_epoch", "foreign_run"])
def test_run_receipt_failure_never_claims(tmp_path, mutation):
    case = Case(tmp_path)
    case.step("create_task")
    value = case.results["register_run"]
    if mutation == "legacy":
        case.results["register_run"] = {"run_id": RUN}
    elif mutation == "unbound":
        value.update(correlation_status="legacy-unbound", receipt=None)
    elif mutation == "foreign_repo":
        value["receipt"]["repo_id"] = "repo-b"
    elif mutation == "foreign_grant":
        value["receipt"]["owner_binding"]["grant_id"] = OWNER
    elif mutation == "foreign_epoch":
        value["receipt"]["owner_binding"]["principal_epoch"] += 1
    else:
        value["receipt"]["owner_record_id"] = "run_" + OWNER
    case.approve("register_run")
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("step")
    assert set(case.journal.read()["steps"]) == {"create_task"}
    with pytest.raises(issuer.Refused, match="reconciliation_required"):
        case.owner.call("step")
    assert [call["name"] for call in case.calls] == ["create_task", "register_run"]


def test_missing_or_withdrawn_approval_never_calls_owner(tmp_path):
    case = Case(tmp_path)
    with pytest.raises(issuer.Refused, match="approval_required"):
        case.owner.call("step")
    assert case.calls == [] and case.journal.read() is None
    case.approve("create_task")
    reads = 0
    def scope_reader():
        nonlocal reads
        reads += 1
        value = deepcopy(case.scope)
        if reads > 1:
            value["approved_calls"] = []
        return value
    case.owner.scope_reader = scope_reader
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("step")
    assert case.calls == [] and case.journal.read()["pending"]["params"]["name"] == "create_task"


@pytest.mark.parametrize("mutation", ["observation_stale", "intent_expired", "intent_changed", "scope_changed", "foreign_repo", "scope_expired"])
def test_stale_changed_and_foreign_authority_fail_before_effect(tmp_path, mutation):
    case = Case(tmp_path)
    case.step("create_task")
    case.approve("register_run")
    if mutation == "observation_stale":
        case.now += 31
    elif mutation == "intent_expired":
        case.refresh(3601)
    elif mutation == "intent_changed":
        case.item["intent"]["packet_digest"] = "sha256:" + "0" * 64
    elif mutation == "scope_changed":
        case.scope["workspace_id"] = OWNER
    elif mutation == "foreign_repo":
        case.item["intent"]["request"]["repository_id"] = "repo-b"
    else:
        case.scope["expires_at"] = case.now
    case.item["intent_digest"] = digest(case.item["intent"])
    with pytest.raises(issuer.Refused):
        case.owner.call("step")
    assert len(case.calls) == 1 and case.journal.read()["pending"] is None


@pytest.mark.parametrize("mutation", ["generation", "lease_id", "principal_id", "state", "run_id", "basis_release_digest", "basis_item_revision"])
def test_heartbeat_cannot_change_known_lease(tmp_path, mutation):
    case = Case(tmp_path)
    case.complete()
    case.refresh(120)
    proper = case.lease()
    proper[mutation] = 2 if mutation == "generation" else "unexpected"
    case.results["heartbeat"] = {"repo_id": "repo-a", "lease": proper}
    case.approve("heartbeat")
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("step")
    assert case.journal.read()["heartbeat"] is None and case.journal.read()["pending"] is not None
    assert len(case.calls) == 4


def test_known_expired_lease_is_never_reclaimed(tmp_path):
    case = Case(tmp_path)
    case.complete()
    case.refresh(601)
    with pytest.raises(issuer.Refused, match="owner_lease_not_current"):
        case.owner.call("step")
    assert len(case.calls) == 3


def signed(key, header, claims):
    def encode(value):
        return urlsafe_b64encode(issuer._canonical(value)).decode().rstrip("=")
    body = encode(header) + "." + encode(claims)
    return body + "." + urlsafe_b64encode(key.sign(body.encode())).decode().rstrip("=")


@pytest.mark.parametrize("mutation", [None, "scope", "grant_id", "sub", "workspace_id", "principal_epoch", "aud", "iss", "exp", "kid", "signature"])
def test_exact_full_issuer_jwt(tmp_path, mutation):
    cfg = Case(tmp_path).cfg
    key = Ed25519PrivateKey.generate()
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": cfg["access_token_key_id"]}
    claims = {"iss": cfg["oauth_issuer"], "aud": cfg["resource"], "sub": OWNER, "client_id": issuer.CLIENT_ID,
              "workspace_id": WORKSPACE, "grant_id": GRANT, "scope": " ".join(sorted(issuer.SCOPES)), "principal_epoch": 7,
              "iat": NOW - 1, "nbf": NOW - 1, "exp": NOW + 30, "jti": OWNER}
    if mutation == "scope":
        claims[mutation] = "vuoro:work.claim"
    elif mutation == "kid":
        header[mutation] = "unknown"
    elif mutation == "exp":
        claims[mutation] = NOW
    elif mutation == "principal_epoch":
        claims[mutation] = 8
    elif mutation not in (None, "signature"):
        claims[mutation] = "foreign"
    token = signed(Ed25519PrivateKey.generate() if mutation == "signature" else key, header, claims)
    if mutation is None:
        assert issuer.verify_token(cfg, token, key.public_key(), NOW) == token
    else:
        with pytest.raises(issuer.Refused, match="issuer_access_token_unavailable"):
            issuer.verify_token(cfg, token, key.public_key(), NOW)


def test_strict_rpc_closed_result_and_duplicate_key(tmp_path):
    case = Case(tmp_path)
    value = {"jsonrpc": "2.0", "id": "request", "result": {"resultType": "complete", "isError": False,
             "structuredContent": case.results["create_task"]}}
    assert issuer.rpc_result(json.dumps(value).encode(), "request") == case.results["create_task"]
    for key, invalid in (("isError", True), ("resultType", "task")):
        amended = deepcopy(value)
        amended["result"][key] = invalid
        with pytest.raises(issuer.Refused):
            issuer.rpc_result(json.dumps(amended).encode(), "request")
    with pytest.raises(ValueError):
        issuer.rpc_result(b'{"jsonrpc":"2.0","id":"request","id":"other","result":{}}', "request")


def test_pinned_tls_and_transport_refuses_redirect_and_bad_jwt(tmp_path, monkeypatch):
    from datetime import timedelta
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    import hashlib
    import ssl
    import asyncio
    import httpx
    case = Case(tmp_path)
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "synthetic issuer CA")])
    stamp = datetime.fromtimestamp(NOW, timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(1).not_valid_before(stamp - timedelta(days=1)).not_valid_after(stamp + timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, None))
    pem = ca.public_bytes(serialization.Encoding.PEM)
    case.cfg["ca_sha256"] = hashlib.sha256(pem).hexdigest()
    claims = {"iss": case.cfg["oauth_issuer"], "aud": case.cfg["resource"], "sub": OWNER, "client_id": issuer.CLIENT_ID,
              "workspace_id": WORKSPACE, "grant_id": GRANT, "scope": " ".join(sorted(issuer.SCOPES)), "principal_epoch": 7,
              "iat": NOW - 1, "nbf": NOW - 1, "exp": NOW + 60, "jti": OWNER}
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": case.cfg["access_token_key_id"]}
    monkeypatch.setattr(issuer.time, "time", lambda: NOW)
    requests = []
    response_mode = "ok"
    original = httpx.AsyncClient
    class Trickle(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"{"
            await asyncio.sleep(10)
            yield b"}"
    def reply(request):
        requests.append(request)
        content = json.loads(request.content)
        assert request.url == httpx.URL(case.cfg["resource"])
        assert request.headers["mcp-method"] == "tools/call" and request.headers["mcp-name"] == "create_task"
        assert "cookie" not in request.headers and "origin" not in request.headers
        if response_mode == "redirect":
            return httpx.Response(307, headers={"Location": "https://foreign.invalid"})
        if response_mode == "trickle":
            return httpx.Response(200, headers={"Content-Type": "application/json"}, stream=Trickle())
        if response_mode == "resolution":
            body = {"error": {"code": "resolution-required", "message": "synthetic private diagnostic"}}
            return httpx.Response(409, headers={"Content-Type": "application/json"}, stream=httpx.ByteStream(json.dumps(body).encode()))
        body = {"jsonrpc": "2.0", "id": content["id"], "result": {"resultType": "complete", "isError": False,
                "structuredContent": case.results["create_task"]}}
        return httpx.Response(200, headers={"Content-Type": "application/json"}, stream=httpx.ByteStream(json.dumps(body).encode()))
    def client(**kwargs):
        tls = kwargs["verify"]
        assert isinstance(tls, ssl.SSLContext) and tls.check_hostname and tls.verify_mode == ssl.CERT_REQUIRED
        assert tls.minimum_version >= ssl.TLSVersion.TLSv1_2 and tls.cert_store_stats()["x509_ca"] == 1
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return original(transport=httpx.MockTransport(reply), **kwargs)
    monkeypatch.setattr(issuer.httpx, "AsyncClient", client)
    with pytest.raises(issuer.Refused, match="issuer_trust_pin_mismatch"):
        issuer.Gateway(case.cfg, key.public_key(), pem + b"\n", lambda: "")
    transport = issuer.Gateway(case.cfg, key.public_key(), pem, lambda: signed(key, header, claims))
    params = issuer.parameters(case.cfg, case.item, {}, "create_task")
    assert transport(params) == case.results["create_task"]
    response_mode = "redirect"
    with pytest.raises(issuer.Refused, match="owner_response_unproven"):
        transport(params)
    assert len(requests) == 2
    response_mode = "resolution"
    with pytest.raises(issuer.Refused, match="^gateway_resolution_required$"):
        transport(params)
    assert len(requests) == 3
    with pytest.raises(issuer.Refused):
        transport({"name": "report_outcome", "repo_id": "repo-a", "arguments": {}})
    assert len(requests) == 3
    claims["scope"] = "vuoro:work.claim"
    with pytest.raises(issuer.Refused, match="issuer_access_token_unavailable"):
        transport(params)
    assert len(requests) == 3
    claims["scope"] = " ".join(sorted(issuer.SCOPES))
    response_mode = "trickle"
    timeout = asyncio.timeout
    monkeypatch.setattr(issuer.asyncio, "timeout", lambda _: timeout(0.01))
    with pytest.raises(issuer.Refused, match="owner_response_unproven"):
        transport(params)
    assert len(requests) == 4


def test_owner_transferred_file_permissions_and_symlinks(tmp_path):
    import os
    path = tmp_path / "scope"
    path.write_text("public digest only")
    path.chmod(0o600)
    assert issuer.read_file(path, os.geteuid()) == b"public digest only"
    path.chmod(0o666)
    with pytest.raises(issuer.Refused):
        issuer.read_file(path, os.geteuid())
    path.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(OSError):
        issuer.read_file(link, os.geteuid())


def test_corrupt_pending_journal_fails_before_network(tmp_path):
    case = Case(tmp_path)
    case.approve("create_task")
    case.fail_once = True
    with pytest.raises(issuer.Refused):
        case.owner.call("step")
    record = case.journal.read()
    record["pending"]["params"]["arguments"]["idempotency_key"] = "changed-operation-key"
    record["pending"]["params_sha256"] = digest(record["pending"]["params"])
    case.journal.write(record)
    case.owner = case.make_actuator()
    with pytest.raises(issuer.Refused, match="journal_unavailable"):
        case.owner.call("reconcile")
    assert len(case.calls) == 1


def test_register_unresolved_gateway_retries_same_key_only(tmp_path):
    case = Case(tmp_path)
    case.step("create_task")
    case.approve("register_run")
    case.fail_once = True
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("step")
    original = case.journal.read()["pending"]
    case.owner = case.make_actuator()
    case.fail_once = True  # Cloud resolution-required/in-progress is uncertainty here.
    case.approve("register_run")
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("reconcile")
    assert case.calls[1] == case.calls[2] and case.journal.read()["pending"] == original
    assert set(case.journal.read()["steps"]) == {"create_task"}
    case.approve("register_run")
    case.owner.call("reconcile")
    assert case.calls[1] == case.calls[3]
    assert case.owner.call("plan")["approval"]["tool"] == "claim_work"


@pytest.mark.parametrize("kind", ["takeover", "unknown_warning", "foreign_lease"])
def test_claim_other_owner_or_unexpected_reclaim_held(tmp_path, kind):
    case = Case(tmp_path)
    case.step("create_task")
    case.step("register_run")
    claim = {"repo_id": "repo-a", "lease": case.lease(), "resumed": False, "took_over": None}
    if kind == "takeover":
        claim["took_over"] = "lease_" + OWNER
    elif kind == "unknown_warning":
        claim["warnings"] = [{"code": "unknown", "message": "unexpected"}]
    else:
        claim["lease"]["principal_id"] = "foreign"
    case.results["claim_work"] = claim
    case.approve("claim_work")
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("step")
    assert set(case.journal.read()["steps"]) == {"create_task", "register_run"}
    assert len(case.calls) == 3


def test_unreviewed_task_accepts_only_null_release_and_checked_bar(tmp_path):
    case = Case(tmp_path)
    case.cfg["require_review"] = False
    case.results["create_task"].pop("review_release_digest")
    case.owner = case.make_actuator()
    receipt = case.complete()["receipt"]
    assert receipt["lease"]["basis_release_digest"] is None
    assert receipt["lease"]["verification"] == {"profile": "checked", "requirements": ["checks"], "required_checks": []}
    case.refresh(120)
    case.step("heartbeat")
    assert case.journal.read()["heartbeat"]["result"]["lease"]["basis_item_revision"] == receipt["lease"]["basis_item_revision"]


@pytest.mark.parametrize("review,mutation", [(True, "foreign_release"), (True, "missing_release"),
    (True, "integer_revision"), (True, "malformed_revision"), (True, "description_changed"), (True, "aggregate_changed"),
    (True, "edited_revision"), (True, "revise_decision"), (True, "verification_missing_requirements"),
    (True, "verification_wrong_bar"), (True, "verification_type"), (False, "foreign_release"), (False, "verification_wrong_bar")])
def test_claim_requires_exact_task_release_and_fresh_basis(tmp_path, review, mutation):
    case = Case(tmp_path)
    if not review:
        case.cfg["require_review"] = False
        case.results["create_task"].pop("review_release_digest")
        case.owner = case.make_actuator()
    case.step("create_task")
    case.step("register_run")
    claim = {"repo_id": "repo-a", "lease": case.lease(), "resumed": False, "took_over": None}
    valid = deepcopy(claim)
    lease = claim["lease"]
    if mutation == "foreign_release":
        lease["basis_release_digest"] = "0" * 64
    elif mutation == "missing_release":
        lease["basis_release_digest"] = None
    elif mutation == "integer_revision":
        lease["basis_item_revision"] = 1
    elif mutation == "malformed_revision":
        lease["basis_item_revision"] = "item:foreign"
    elif mutation == "description_changed":
        lease["basis_item_revision"] = lease["basis_item_revision"].split("@sha256:")[0] + "@sha256:" + "0" * 64 + "@revise:0"
    elif mutation == "aggregate_changed":
        lease["basis_item_revision"] = lease["basis_item_revision"].replace(ITEM_UUID, "00000000-0000-4000-8000-000000000002")
    elif mutation == "edited_revision":
        lease["basis_item_revision"] = lease["basis_item_revision"].replace("@description:v0@", "@description:v1@")
    elif mutation == "revise_decision":
        lease["basis_item_revision"] = lease["basis_item_revision"].replace("@revise:0", "@revise:1")
    elif mutation == "verification_missing_requirements":
        lease["verification"].pop("requirements")
    elif mutation == "verification_type":
        lease["verification"] = []
    else:
        lease["verification"] = ({"profile": "checked", "requirements": ["checks"], "required_checks": []} if review else
                                 {"profile": "human-authorized", "requirements": ["human-authorization"], "required_checks": []})
    case.results["claim_work"] = claim
    case.approve("claim_work")
    with pytest.raises(issuer.Refused, match="pending_reconciliation"):
        case.owner.call("step")
    pending = case.journal.read()["pending"]
    assert pending["last_refusal"] == "owner_lease_basis_mismatch"
    assert set(case.journal.read()["steps"]) == {"create_task", "register_run"}
    with pytest.raises(issuer.Refused, match="reconciliation_required"):
        case.owner.call("step")
    assert len(case.calls) == 3
    valid["resumed"] = True
    case.results["claim_work"] = valid
    case.approve("claim_work")
    receipt = case.owner.call("reconcile")["receipt"]
    assert case.calls[2] == case.calls[3] and case.journal.read()["pending"] is None
    assert receipt["lease"] == valid["lease"]
    assert case.journal.read()["steps"]["claim_work"]["result"]["resumed"] is True
