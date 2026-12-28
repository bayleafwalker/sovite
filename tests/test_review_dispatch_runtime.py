"""Private review normal API startup, signed route snapshot and scoped TLS owners."""
from dataclasses import asdict, replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
from threading import Thread
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from sovite.api import create_app
from sovite.adapters import AdapterRunner, require_authorization
from sovite.db import Job
from sovite.dispatch_admission import _key
from sovite.dispatch_coordinator import DispatchUncertain
from sovite.owner_route_evidence import RouteEvidenceEnrollment
from sovite.review_dispatch import ReviewAdmission
from sovite.review_dispatch_runtime import compose_review_runtime
from sovite.qualification import runtime_settings_fingerprint
from sovite.vuoro_work_proof import WorkProofEnrollment, work_fence
from test_operator_recipes import installed  # noqa: F401
from test_operator_peer_identity import certificate
from test_owner_route_evidence import signed
from test_review_dispatch import fixture, PATH, headers, CALLER, POLICY
from test_vuoro_budget_dispatch import SCOPE, RESERVATION, token
from test_vuoro_work_proof import facts


def pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def write(path, value):
    path.write_text(json.dumps(value) if type(value) is dict else value)
    path.chmod(0o600)


@pytest.mark.parametrize("mode", ["success", "wrong-key", "withdrawn-snapshot", "withdrawn-enrollment", "withdrawn-live-snapshot", "empty-projection"])
def test_private_review_composition_real_tls_fixture(installed, tmp_path, mode, monkeypatch, capsys):
    platform, recipe, body, occurrence, task, issuer, _, coordinator, _ = fixture(installed)
    scope = replace(SCOPE, repo_id="repository-1", work_item_id="72")
    fence = work_fence(principal_id=scope.principal_id, workspace_id=scope.workspace_id, repository_id=scope.repo_id,
        item_id=int(scope.work_item_id), run_id=scope.run_id, lease_id=scope.lease_id, generation=scope.lease_generation)
    proof = replace(issuer.occurrence, workspace_id=scope.workspace_id, repository_id=scope.repo_id,
        run_id=scope.run_id, attempt_id=scope.attempt_id, invocation_id=scope.invocation_id,
        lease_id=scope.lease_id, fence=fence, budget_dispatch_scope_digest=scope.digest())
    work = WorkProofEnrollment(recipe["id"], proof, scope.principal_id, scope.client_id, scope.grant_id, 0,
                               scope.lease_generation, "a" * 64)
    issuer.occurrence = proof
    key = _key(proof, ReviewAdmission(occurrence, task, recipe["grant_id"], POLICY))
    cert, cert_key = certificate(tmp_path, "review-runtime")
    auth_key, route_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    runtime_file, token_file, snapshot_file = (tmp_path / name for name in ("runtime.json", "access-token", "route.json"))
    platform.settings = replace(platform.settings, installation_id="review-runtime-fixture",
                                review_dispatch_runtime_config=str(runtime_file))
    values = coordinator.evidence.values
    route = RouteEvidenceEnrollment("synthetic-attestor", route_key.public_key(), proof.principal_id,
        scope.workspace_id, scope.repo_id, (recipe["grant_id"],), 600)
    snapshot = signed((platform, coordinator, issuer, route_key, route, values, None),
                      proof=proof, values=[values[recipe["grant_id"]]])
    write(snapshot_file, snapshot)
    calls = []
    phase = "absent"
    keys = {}
    access = None

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            nonlocal phase
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            document = json.loads(raw)
            assert self.headers["Authorization"] == "Bearer " + access
            assert document["scope"] == scope.document()
            if self.path.endswith("/work-proof"):
                current = time.time()
                run, receipt, lease = facts(work, current)
                result = {"schema_version":"budget-dispatch-work-proof/v1", "scope_digest":scope.digest(),
                    "request_id":document["request_id"], "body_sha256":sha256(raw).hexdigest(), "nonce":document["nonce"],
                    "checked_at":current, "expires_at":current+4, "run":run,"receipt":receipt,"lease":lease}
                calls.append("proof")
            else:
                envelope = document["invocation"]
                operation = envelope["operation"]
                args = envelope["arguments"]
                assert envelope["repo_id"] == scope.repo_id
                calls.append(operation)
                if operation.endswith("reserve-v1"):
                    assert phase == "absent"
                    phase = "held"
                    keys["reserve"] = envelope["idempotency_key"]
                    value = {"reservation_id": RESERVATION}
                elif operation.endswith("mark-dispatched-v1"):
                    assert phase == "held"
                    phase = "dispatched"
                    keys["mark-dispatched"] = envelope["idempotency_key"]
                    value = {"phase":"dispatched","replayed":False}
                else:
                    assert args["operation_key"] == keys[args["operation"]]
                    value = {"state":"confirmed","operation":args["operation"], "reservation_id":RESERVATION,
                             "current_phase":phase,"cancel_requested":False}
                result = {"schema_version":"invocation-result/v1", "request_id":envelope["request_id"],
                    "operation":operation, "catalog_revision":"fixture-catalog", "status":"accepted", "result":value,"error":None}
            output = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(output)))
            self.end_headers()
            self.wfile.write(output)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, cert_key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
    thread.start()
    try:
        resource = f"https://127.0.0.1:{server.server_port}/private/mcp"
        access = token(auth_key, resource)
        write(token_file, access)
        config = {"schema":"sovite.private-review-runtime/v1", "policy_id":POLICY,
            "enrollment":{"recipe_id":recipe["id"],"caller":proof.principal_id,"workspace_id":scope.workspace_id,"repository_id":scope.repo_id},
            "route_evidence":{"issuer_id":route.issuer_id,"public_key_pem":pem(route_key),"grant_ids":list(route.grant_ids),"max_ttl_seconds":600},
            "occurrences":[{"occurrence":asdict(proof), "work":{"remote_principal_id":work.remote_principal_id,
                "remote_client_id":work.remote_client_id,"remote_grant_id":work.remote_grant_id,"principal_epoch":0,
                "lease_generation":work.lease_generation,"run_receipt_digest":work.run_receipt_digest},
                "budget_scope":scope.document(),"budget":{"grant_id":recipe["grant_id"],"provider":"private-provider",
                    "route":"messages-api","resource":resource,"environment":"fixture-env","oauth_issuer":"https://auth.example.invalid",
                    "access_token_key_pem":pem(auth_key),"access_token_key_id":"as-fixture","access_token_path":str(token_file),
                    "ca_pem":cert.read_text(), "catalog_revision":"fixture-catalog"},
                "record_key":key if mode != "wrong-key" else "dispatch_occ_" + "f"*64,"policy_route_id":"enrolled-review-grant",
                "evidence_path":str(snapshot_file)}]}
        write(runtime_file, {**config, "occurrences": []} if mode == "empty-projection" else config)
        runtime = compose_review_runtime(platform.settings, platform)
        with TestClient(create_app(platform.settings, platform)) as client:
            if mode == "empty-projection":
                from sovite.review_enrollment_intents import read_intents
                response = client.post(PATH, headers=headers(CALLER), json=body)
                assert response.status_code == 503
                observation = read_intents(runtime.owner)
                assert [item["state"] for item in observation["items"]] == ["pending"]
                from sovite import cli
                from sovite.settings import Settings
                audit_before = platform.db.verify_audit()
                with monkeypatch.context() as context:
                    context.setattr(Settings, "from_env", lambda *args, **kwargs: platform.settings)
                    context.setattr(cli.sys, "argv", ["sovite", "review-enrollment-intents", "--occurrence-id", proof.occurrence_id])
                    cli.main()
                exported = json.loads(capsys.readouterr().out)
                assert exported["items"] == observation["items"]
                assert platform.db.verify_audit() == audit_before
                assert not calls and phase == "absent"
                replacement = runtime_file.with_suffix(".next")
                write(replacement, config)
                replacement.replace(runtime_file)
                runtime = compose_review_runtime(platform.settings, platform)
            accepted = client.post(PATH, headers=headers(CALLER), json=body)
            if mode == "wrong-key":
                assert accepted.status_code == 503 and phase == "absent"
                assert all(call == "proof" for call in calls)
                return
            assert accepted.status_code == 201, accepted.text
            assert phase == "held"
            if mode == "withdrawn-enrollment":
                config["occurrences"][0]["policy_route_id"] = "changed-route"
                replacement = runtime_file.with_suffix(".next")
                write(replacement, config)
                replacement.replace(runtime_file)
                with pytest.raises(DispatchUncertain):
                    runtime.worker.run_occurrence(runtime.owner, proof)
                assert phase == "held"
                # A retired or withdrawn Work scope cannot change the prior collector receipt.
                assert client.post(PATH, headers=headers(CALLER), json=body).json()["receipt"] == accepted.json()["receipt"]
                return
            if mode == "withdrawn-snapshot":
                write(snapshot_file, signed((platform, coordinator, issuer, route_key, route, values, None),
                                           proof=proof, revision=2, values=[]))
                with pytest.raises(DispatchUncertain):
                    runtime.worker.run_occurrence(runtime.owner, proof)
                with platform.db.sessions() as session:
                    assert session.scalar(select(Job)).status == "queued"
                assert phase == "held"
                return
            if mode == "withdrawn-live-snapshot":
                class WithdrawingRunner(AdapterRunner):
                    async def run(self, *args, **kwargs):
                        write(snapshot_file, signed((platform, coordinator, issuer, route_key, route, values, None),
                            proof=proof, revision=2, values=[]))
                        require_authorization(self.authorization_check)
                        raise AssertionError("Revoked route reached provider entry")
                runtime.worker.runner_factory = WithdrawingRunner
            result = runtime.worker.run_occurrence(runtime.owner, proof)
            assert result["status"] == ("blocked" if mode == "withdrawn-live-snapshot" else "completed")
            assert phase == "dispatched"
            assert calls.count("budget.reservation.reserve-v1") == 1
            assert calls.count("budget.reservation.mark-dispatched-v1") == 1
            assert calls.count("budget.reservation.operation-receipt-v1") == 2
            with platform.db.sessions() as session:
                job = session.scalar(select(Job))
                assert job.attempts == 1
                if mode == "withdrawn-live-snapshot":
                    assert job.error_code == "execution_uncertain" and job.artifact_sha256 is None
                else:
                    assert job.artifact_sha256
            assert runtime.worker.run_occurrence(runtime.owner, proof) is None
            assert platform.db.verify_audit()["valid"]
        runtime_file.chmod(0o644)
        with pytest.raises(ValueError):
            compose_review_runtime(platform.settings, platform)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_private_review_runtime_placement_is_qualification_bound(tmp_path):
    from sovite.settings import Settings
    default = Settings()
    enabled = replace(default, review_dispatch_runtime_config=str(tmp_path / "owner.json"))
    assert runtime_settings_fingerprint(enabled) != runtime_settings_fingerprint(default)
    assert runtime_settings_fingerprint(enabled) != runtime_settings_fingerprint(
        replace(enabled, review_dispatch_runtime_config=str(tmp_path / "other.json")))
    with pytest.raises(ValueError):
        replace(enabled, hosting_envelope_path="/tmp/hosted.json")
