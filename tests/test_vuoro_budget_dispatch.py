"""Loopback TLS adjunct transport; all keys and enrollments are synthetic fixtures."""
from base64 import urlsafe_b64encode
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import threading
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from sovite.db import digest
from sovite.dispatch_admission import _run_identity
from sovite.dispatch_coordinator import DispatchRefused, DispatchUncertain, OwnerOccurrenceProof, OwnerRunProof, proof_digest
from sovite.owner_route_evidence import route_evidence_scope
from sovite.vuoro_budget_dispatch import BudgetDispatchScope, CloudCommitmentBudgetContext
from sovite.vuoro_commitment_budget import VuoroCommitmentBudget
from test_operator_peer_identity import certificate
from test_operator_recipes import installed  # noqa: F401
from test_vuoro_commitment_budget import context as direct_context

SCOPE = BudgetDispatchScope("fixture-enrollment", "fixture-env:fixture-subject:0", "0" * 26, "owner-repo", "123",
    "run_" + "0" * 26, "att_" + "0" * 26, "inv_" + "0" * 26, "oauth-client", "oauth-grant",
    "lease_" + "0" * 26, 1, "bud_" + "a" * 32)
RESERVE_KEY = "dispatch_reserve_12345678"
MARK_KEY = "dispatch_mark_12345678"
RESERVATION = "res_" + "b" * 32


def owner_proof(scope=SCOPE):
    return OwnerOccurrenceProof("occurrence-1", scope.run_id, scope.attempt_id, scope.invocation_id,
        int(scope.work_item_id), scope.lease_id, "owner-fence", "sha256:" + "a" * 64, "local-caller",
        scope.workspace_id, scope.repo_id, "b" * 64, "C1", False, True, True, scope.digest())


def run_proof(proof):
    return OwnerRunProof(proof.run_id, proof.attempt_id, proof.invocation_id, proof.work_item_id, proof.lease_id,
        "job-1", proof.fence, proof.generation, proof.principal_id, proof.workspace_id, proof.repository_id,
        True, True, proof.occurrence_id, "c" * 32, proof.task_digest, proof.budget_dispatch_scope_digest)


def evidence(proof):
    return SimpleNamespace(provider="provider-1", hold_amount="1.25", grant_id="installed-grant", generation=proof.generation)


def token(private, resource, **overrides):
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": "as-fixture"}
    claims = {"iss": "https://auth.example.invalid", "aud": resource, "sub": "fixture-subject", "principal_epoch": 0,
              "workspace_id": SCOPE.workspace_id, "client_id": SCOPE.client_id, "grant_id": SCOPE.grant_id,
              "scope": "vuoro:work.claim", "iat": now - 1, "nbf": now - 1, "exp": now + 60, "jti": "fixture-jti"}
    claims.update(overrides)

    def encode(raw):
        return urlsafe_b64encode(raw).rstrip(b"=").decode()

    message = ".".join(encode(json.dumps(value).encode()) for value in (header, claims))
    return message + "." + encode(private.sign(message.encode()))


class Resolver:
    def __init__(self, value):
        self.value = value
        self.keys = []

    def resolve(self, proof, *, operation_key, evidence=None, reservation_id=None):
        self.keys.append((operation_key, reservation_id))
        return self.value


@pytest.fixture
def cloud(tmp_path, monkeypatch):
    cert, key = certificate(tmp_path, "budget-cloud")
    wrong, _ = certificate(tmp_path, "wrong-cloud")
    private = Ed25519PrivateKey.generate()
    state = SimpleNamespace(calls=[], mode="valid", phase="held", cancel=False, private=private, wrong_ca=wrong.read_text())
    # Ensure proxy and environment CA settings cannot alter the installed trust.
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("SSL_CERT_FILE", str(wrong))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            doc = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            env = doc["invocation"]
            state.calls.append((self.path, dict(self.headers), doc))
            operation = env["operation"]
            status, rejection = 200, None
            result = {"reservation_id": RESERVATION}
            if operation.endswith("mark-dispatched-v1"):
                state.phase = "dispatched"
                result = {"phase": "dispatched", "replayed": False}
            if operation.endswith("operation-receipt-v1"):
                result = {"state": "confirmed", "operation": env["arguments"]["operation"],
                          "reservation_id": RESERVATION, "current_phase": state.phase, "cancel_requested": state.cancel}
            if state.mode == "lost":
                self.close_connection = True
                return
            if state.mode == "redirect":
                self.send_response(307)
                self.send_header("Location", "https://127.0.0.1:1/other")
                self.end_headers()
                return
            if state.mode == "refused":
                status, rejection = 409, {"code": "insufficient-headroom", "message": "fixture"}
            if state.mode == "unknown":
                status, rejection = 404, {"code": "not-found", "message": "fixture"}
            data = {"schema_version": "invocation-result/v1", "request_id": env["request_id"], "operation": operation,
                    "catalog_revision": "fixture-catalog", "status": "rejected" if rejection else "accepted",
                    "result": None if rejection else result, "error": rejection}
            if state.mode == "wrong-request":
                data["request_id"] = "foreign"
            if state.mode == "wrong-catalog":
                data["catalog_revision"] = "foreign"
            if state.mode == "wrong-operation":
                data["operation"] = "other"
            if state.mode == "generic-denial":
                status, data = 409, {"error": {"code": "insufficient-headroom"}}
            raw = json.dumps(data).encode()
            if state.mode == "duplicate":
                raw = b'{"status":"accepted",' + raw[1:]
            if state.mode == "oversize":
                raw = b"x" * 32769
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(cert, key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
    thread.start()
    resource = f"https://127.0.0.1:{server.server_port}/private/mcp"
    state.context = CloudCommitmentBudgetContext(SCOPE, "local-caller", "installed-grant", "owner-fence", "provider-1",
        "messages-api", resource, "fixture-env", "https://auth.example.invalid", private.public_key(), "as-fixture",
        "scoped-oauth-ref", lambda _: token(private, resource), cert.read_text(), "fixture-catalog")
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_exact_adjunct_reserve_mark_and_receipts_over_tls(cloud):
    p = owner_proof()
    resolver = Resolver(cloud.context)
    adapter = VuoroCommitmentBudget(resolver)
    assert adapter.reserve(proof=p, key=RESERVE_KEY, evidence=evidence(p)) == RESERVATION
    assert adapter.mark_dispatched(proof=run_proof(p), key=MARK_KEY, reservation_id=RESERVATION)
    assert len(cloud.calls) == 4
    for path, headers, body in cloud.calls:
        env = body["invocation"]
        assert path == "/private/mcp/budget-dispatch/v1"
        assert headers["X-Request-ID"] == env["request_id"] and not headers.get("Cookie")
        assert headers["Authorization"].startswith("Bearer ") and body["scope"] == SCOPE.document()
        assert headers["Accept-Encoding"] == "identity"
        assert body["schema_version"] == "budget-dispatch-request/v1"
        assert env["catalog_revision"] == "fixture-catalog" and env["repo_id"] == SCOPE.repo_id
    invocations = [body["invocation"] for _, _, body in cloud.calls]
    assert invocations[0]["idempotency_key"] == invocations[1]["arguments"]["operation_key"] == RESERVE_KEY
    assert invocations[2]["idempotency_key"] == invocations[3]["arguments"]["operation_key"] == MARK_KEY
    assert all("idempotency_key" not in invocations[i] for i in (1, 3))
    assert resolver.keys == [(RESERVE_KEY, None), (RESERVE_KEY, RESERVATION), (MARK_KEY, RESERVATION), (MARK_KEY, RESERVATION)]


@pytest.mark.parametrize("field,value", [("lease_generation", 2), ("invocation_id", "inv_" + "1" * 26),
    ("grant_id", "foreign-oauth-grant"), ("principal_id", "other:principal:0"), ("budget_id", "bud_" + "c" * 32),
    ("client_id", "other-client"), ("enrollment_id", "other-enrollment"), ("repo_id", "owner/repo")])
def test_scope_change_refused_before_network(cloud, field, value):
    context = replace(cloud.context, scope=replace(SCOPE, **{field: value}))
    adapter = VuoroCommitmentBudget(Resolver(context))
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=owner_proof(), key=RESERVE_KEY)
    assert not cloud.calls


@pytest.mark.parametrize("field,value", [("aud", "https://foreign.invalid/mcp"), ("grant_id", "other"),
    ("client_id", "other"), ("sub", "other"), ("principal_epoch", 1), ("scope", "vuoro:work.read"), ("exp", 1)])
def test_bearer_bound_to_exact_scope_and_resource(cloud, field, value):
    context = replace(cloud.context, credential_resolver=lambda _: token(cloud.private, cloud.context.resource, **{field: value}))
    with pytest.raises(DispatchUncertain):
        VuoroCommitmentBudget(Resolver(context)).reconcile_reserve(proof=owner_proof(), key=RESERVE_KEY)
    assert not cloud.calls


def test_wrong_tls_signing_key_and_raw_token_fail_closed(cloud):
    for context in (replace(cloud.context, ca_pem=cloud.wrong_ca),
                    replace(cloud.context, access_token_key=Ed25519PrivateKey.generate().public_key()),
                    replace(cloud.context, credential_resolver=lambda _: "raw-owner-token"),
                    replace(cloud.context, resource=cloud.context.resource + "/../other")):
        with pytest.raises(DispatchUncertain):
            VuoroCommitmentBudget(Resolver(context)).reconcile_reserve(proof=owner_proof(), key=RESERVE_KEY)
    assert not cloud.calls


@pytest.mark.parametrize("mode", ["redirect", "wrong-request", "wrong-operation", "wrong-catalog", "generic-denial", "duplicate", "oversize"])
def test_ambiguous_responses_never_authorize_fallback(cloud, mode):
    p = owner_proof()
    cloud.mode = mode
    with pytest.raises(DispatchUncertain):
        VuoroCommitmentBudget(Resolver(cloud.context)).reserve(proof=p, key=RESERVE_KEY, evidence=evidence(p))
    assert len(cloud.calls) == 1


def test_lost_write_reconciles_only_original_receipt_and_cancel_is_fenced(cloud):
    adapter = VuoroCommitmentBudget(Resolver(cloud.context))
    p = owner_proof()
    cloud.mode = "lost"
    with pytest.raises(DispatchUncertain):
        adapter.reserve(proof=p, key=RESERVE_KEY, evidence=evidence(p))
    cloud.mode = "valid"
    assert adapter.reconcile_reserve(proof=p, key=RESERVE_KEY) == RESERVATION
    assert [body["invocation"]["operation"] for _, _, body in cloud.calls] == [
        "budget.reservation.reserve-v1", "budget.reservation.operation-receipt-v1"]
    assert cloud.calls[-1][2]["invocation"]["arguments"]["operation_key"] == RESERVE_KEY
    cloud.cancel = True
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=p, key=RESERVE_KEY)
    cloud.cancel = False
    cloud.phase = "finished"
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_reserve(proof=p, key=RESERVE_KEY)


def test_lost_mark_reconciles_only_mark_receipt(cloud):
    p = run_proof(owner_proof())
    adapter = VuoroCommitmentBudget(Resolver(cloud.context))
    cloud.mode = "lost"
    with pytest.raises(DispatchUncertain):
        adapter.mark_dispatched(proof=p, key=MARK_KEY, reservation_id=RESERVATION)
    cloud.mode = "valid"
    assert adapter.reconcile_dispatched(proof=p, key=MARK_KEY, reservation_id=RESERVATION)
    assert [body["invocation"]["operation"] for _, _, body in cloud.calls] == [
        "budget.reservation.mark-dispatched-v1", "budget.reservation.operation-receipt-v1"]
    assert cloud.calls[-1][2]["invocation"]["arguments"]["operation_key"] == MARK_KEY
    cloud.cancel = True
    with pytest.raises(DispatchUncertain):
        adapter.reconcile_dispatched(proof=p, key=MARK_KEY, reservation_id=RESERVATION)


def test_exact_owner_refusal_unknown_and_no_direct_fallback(cloud):
    p = owner_proof()
    cloud.mode = "refused"
    adapter = VuoroCommitmentBudget(Resolver(cloud.context))
    with pytest.raises(DispatchRefused):
        adapter.reserve(proof=p, key=RESERVE_KEY, evidence=evidence(p))
    cloud.mode = "unknown"
    assert adapter.reconcile_reserve(proof=p, key=RESERVE_KEY) is None
    with pytest.raises(DispatchUncertain):
        VuoroCommitmentBudget(Resolver(direct_context(p))).reconcile_reserve(proof=p, key=RESERVE_KEY)
    with pytest.raises(DispatchUncertain):
        VuoroCommitmentBudget(Resolver(cloud.context)).reconcile_reserve(proof=replace(p, budget_dispatch_scope_digest=None), key=RESERVE_KEY)
    assert len(cloud.calls) == 2


def test_proof_digests_preserve_existing_lineage_and_bind_cloud_scope():
    p = owner_proof()
    legacy = replace(p, budget_dispatch_scope_digest=None)
    legacy_record = asdict(legacy)
    del legacy_record["budget_dispatch_scope_digest"]
    assert proof_digest(legacy) == digest(legacy_record)
    assert proof_digest(p) != proof_digest(legacy)
    assert _run_identity(p) == _run_identity(run_proof(p)) != _run_identity(legacy)
    assert route_evidence_scope(p, p.input_class) == route_evidence_scope(run_proof(p), p.input_class)
    assert route_evidence_scope(p, p.input_class) != route_evidence_scope(legacy, p.input_class)


def test_admitted_scope_cannot_change_when_current_run_is_claimed(installed):
    from test_dispatch_coordinator import TASK, _multi, _run_proof, _specific

    _, coordinator, owner, _ = _multi(installed, _specific())
    owner.occurrence = replace(owner.occurrence, budget_dispatch_scope_digest=SCOPE.digest())
    job = coordinator.admit(owner.occurrence, TASK)
    proof = _run_proof(coordinator, owner, job)
    current = replace(proof, budget_dispatch_scope_digest=SCOPE.digest())
    owner.run = replace(current, budget_dispatch_scope_digest="d" * 64)
    with pytest.raises(DispatchUncertain):
        coordinator.dispatch(job.id, owner.run)
    assert not coordinator.budget.mark_calls and coordinator.worker.calls == 0
    owner.run = current
    assert coordinator.dispatch(job.id, current)["status"] == "completed"
    assert len(coordinator.budget.mark_calls) == coordinator.worker.calls == 1
