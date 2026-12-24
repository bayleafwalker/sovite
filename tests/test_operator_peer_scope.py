"""Private remote Job owner reads use exact TLS and actual execution authority."""
from copy import deepcopy
import asyncio
import hashlib
import json
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient
import httpx
import pytest
import yaml

from sovite.api import create_app
from sovite.db import Job, WorkerExecutionLease
from sovite.model_peer import OWNER_ASSURANCE, witness_binding
from sovite.model_peer_scope import (CLIENT_SCHEMA, OWNER_SCHEMA, PATH, REPLY_SCHEMA, JobScopeOwner,
                                     RemoteScopeAuthorizer, ScopeEnrollment, _request)
from sovite.model_peer_witness import (AUTH_SCHEMA, CLIENT_SCHEMA as WITNESS_CLIENT_SCHEMA, Enrollment,
                                       WitnessOwner, WitnessUnavailable, checksum, create_witness_app, static_scope)
from sovite.qualification import OPERATOR_CHECKS, initialize_keys, issue_qualification, runtime_settings_fingerprint
from sovite.service import Platform
from sovite.settings import Settings
from sovite.worker import Worker
from test_migrations import database  # noqa: F401
from test_operator_peer_identity import peer, TOKEN, certificate  # noqa: F401
from test_operator_peer_witness import host, enrollment, tls_server, CLIENT_ID, SIGNER_ID, WITNESS_TOKEN  # noqa: F401

SCOPE_TOKEN = "synthetic-independent-job-scope-token-00000000"
OWNER_ID = "synthetic-job-owner"


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def scope_document(binding, workload, **changes):
    return {"client_id": CLIENT_ID, "workload_id": workload, "token_sha256": token_hash(SCOPE_TOKEN),
            "relay_token_sha256": token_hash(TOKEN), "witness_token_sha256": token_hash(WITNESS_TOKEN),
            "scopes": [static_scope(binding)], **changes}


def remote(origin, cert, workload, **changes):
    return RemoteScopeAuthorizer(**{"origin": origin, "ca_pem": cert.read_bytes(), "owner_id": OWNER_ID,
                                   "client_id": CLIENT_ID, "workload_id": workload, "token": SCOPE_TOKEN,
                                   "relay_token_sha256": token_hash(TOKEN), **changes})


def owner_document(binding, workload, **changes):
    return {"schema_version": OWNER_SCHEMA, "owner_id": OWNER_ID,
            "enrollments": [scope_document(binding, workload, **changes)]}


def test_scope_config_is_explicit_private_and_dedicated(host, tmp_path, monkeypatch):
    _, _, _, binding, _, _ = host
    settings = Settings(database_url=f"sqlite:///{tmp_path}/scope.db", artifact_path=str(tmp_path / "artifacts"),
                        operator_token="synthetic-test-operator-token-000000", require_qualification=True)
    platform = Platform(settings)
    absent = create_app(settings, platform)
    assert all(getattr(route, "path", None) != PATH for route in absent.routes)
    with pytest.raises(ValueError):
        Settings(hosting_envelope_path="/fixture/hosted", operator_peer_scope_config_path="/fixture/scope")
    with pytest.raises(WitnessUnavailable):
        ScopeEnrollment.from_document(scope_document(binding, "worker", token_sha256=token_hash(TOKEN)))
    with pytest.raises(WitnessUnavailable):
        ScopeEnrollment.from_document(scope_document(binding, "worker", token_sha256=token_hash(WITNESS_TOKEN)))
    with pytest.raises(WitnessUnavailable):
        JobScopeOwner(platform=platform, owner_id=OWNER_ID, enrollments=(
            ScopeEnrollment.from_document(scope_document(binding, "worker", token_sha256=token_hash(settings.operator_token))),))
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(owner_document(binding, "worker")))
    monkeypatch.setenv("SOVITE_OPERATOR_PEER_SCOPE_CONFIG", str(path))
    assert Settings.from_env(require_auth=False).operator_peer_scope_config_path == str(path)
    assert Settings.from_env(require_auth=False, auth_role="worker").operator_peer_scope_config_path is None
    platform.db.engine.dispose()


def test_real_tls_scoped_job_owner_and_worker_witness_chain(host, peer, database, tmp_path, monkeypatch):
    _, _, observer, binding, _, doc = host
    bundle_path = tmp_path / "bundle.yaml"
    bundle_path.write_text(yaml.safe_dump(doc))
    scope_path = tmp_path / "job-scope.json"
    settings = Settings(database_url=database.engine.url.render_as_string(hide_password=False), database_schema=database.schema,
                        bundle_path=str(bundle_path), artifact_path=str(tmp_path / "scope-artifacts"),
                        operator_token="synthetic-test-operator-token-000000", caller_tokens={"operations": "synthetic-test-caller-token-000000"},
                        require_qualification=True, qualification_private_key=str(tmp_path / "qualification.key"),
                        qualification_public_keys=[str(tmp_path / "qualification.pem")],
                        operator_peer_scope_config_path=str(scope_path))
    scope_path.write_text(json.dumps(owner_document(binding, settings.execution_workload_identity)))
    platform = Platform(settings)
    platform.db.migrate()
    platform.initialize()
    initialize_keys(settings)
    generation = platform.active()[1]
    evidence = {"generation": generation, "profile": "local", "scope": "Synthetic qualification mechanism fixture only",
                "runtime_binding": runtime_settings_fingerprint(settings), "evidence_kind": "deployment",
                "checks": [{"name": name, "status": "passed"} for name in sorted(OPERATOR_CHECKS)]}
    issue_qualification(platform.db, settings, generation, "local", evidence)
    enrolled = enrollment(binding, settings.execution_workload_identity)
    app = create_app(settings, platform)
    try:
        with TestClient(app) as plain:
            request = _request(CLIENT_ID, enrolled.workload_id, binding, "a" * 64)
            assert plain.post(PATH, json=request, headers={"Authorization": "Bearer " + SCOPE_TOKEN}).status_code == 403
        with tls_server(app, tmp_path, "job-owner") as (origin, cert):
            scope_token_file = tmp_path / "job-scope-token"
            scope_token_file.write_text(SCOPE_TOKEN)
            scope_token_file.chmod(0o600)
            scope_client_file = tmp_path / "job-scope-client.json"
            scope_client_file.write_text(json.dumps({"schema_version": CLIENT_SCHEMA, "origin": origin, "owner_id": OWNER_ID,
                                                     "client_id": CLIENT_ID, "workload_id": enrolled.workload_id,
                                                     "token_file": str(scope_token_file), "ca_file": str(cert),
                                                     "relay_token_sha256": token_hash(TOKEN)}))
            authorizer = RemoteScopeAuthorizer.from_file(str(scope_client_file))
            assert authorizer.resolve(enrolled, binding) is None
            signing_key = Ed25519PrivateKey.generate()
            owner = WitnessOwner(owner_id=SIGNER_ID, signing_key=signing_key, enrollments=(enrolled,), authorizer=authorizer, observer=observer)
            with tls_server(create_witness_app(owner), tmp_path, "signed-witness") as (witness_origin, witness_cert):
                token_file, key_file, config_file = (tmp_path / name for name in ("witness-token", "witness-public.pem", "witness-config.json"))
                token_file.write_text(WITNESS_TOKEN)
                token_file.chmod(0o600)
                key_file.write_bytes(signing_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
                config_file.write_text(json.dumps({"schema_version": WITNESS_CLIENT_SCHEMA, "origin": witness_origin,
                                                  "client_id": CLIENT_ID, "owner_id": SIGNER_ID, "token_file": str(token_file),
                                                  "ca_file": str(witness_cert), "signing_public_key_file": str(key_file)}))
                monkeypatch.setenv("SOVITE_OPERATOR_PEER_WITNESS_CONFIG", str(config_file))
                job = platform.submit("change-assessment", "synthetic private input", "operations", "scope-witness-job", input_class="C2")
                assert asyncio.run(Worker(platform).run_once())
                row = platform.get_job(job.id)
                assert row.status == "completed", row.error_code
                artifact = json.loads(platform.store.get(row.artifact_key, row.artifact_sha256))
                assert artifact["model_identity"]["status"] == OWNER_ASSURANCE
                assert artifact["model_identity"]["owner_runtime_witness"]["owner_id"] == SIGNER_ID
                assert peer.calls == ["catalog", "chat"]
            job = platform.submit("change-assessment", "synthetic private input", "operations", "scope-claim", input_class="C2")
            claimed = Worker(platform).claim()
            assert claimed.id == job.id
            target = next(item for item in claimed.resolved["destinations"] if item["id"] == claimed.resolved["model"]["destination"])
            exact = witness_binding(claimed.resolved, target, claimed.id, claimed.execution_fence, binding["tls_anchor_sha256"])
            def durable_state():
                with platform.db.sessions() as session:
                    job_row = session.get(Job, claimed.id)
                    lease_row = session.get(WorkerExecutionLease, claimed.id)
                    return tuple(deepcopy({column.name: getattr(row, column.name) for column in row.__table__.columns})
                                 for row in (job_row, lease_row))

            state = durable_state()
            authorization = authorizer.resolve(enrolled, exact)
            assert authorization["binding_digest"] == checksum(exact)
            assert authorization["client_id"] == CLIENT_ID
            assert authorization["schema_version"] == AUTH_SCHEMA
            assert authorization["observed_at"] <= time.time() < authorization["expires_at"]
            assert authorizer.resolve(enrolled, exact | {"fence_sha256": "sha256:" + "0" * 64}) is None
            assert authorizer.resolve(enrollment(binding, "foreign-workload"), exact) is None
            assert authorizer.resolve(Enrollment(CLIENT_ID, enrolled.workload_id, token_hash(SCOPE_TOKEN), enrolled.scopes), exact) is None
            assert remote(origin, cert, enrolled.workload_id, owner_id="other-owner").resolve(enrolled, exact) is None
            assert remote(origin, cert, enrolled.workload_id, token=WITNESS_TOKEN).resolve(enrolled, exact) is None
            foreign_cert, _ = certificate(tmp_path, "foreign-ca")
            assert remote(origin, foreign_cert, enrolled.workload_id).resolve(enrolled, exact) is None
            request = _request(CLIENT_ID, enrolled.workload_id, exact, "b" * 64)
            with httpx.Client(verify=authorizer.context, trust_env=False, follow_redirects=False) as client:
                url = origin + PATH
                headers = {"Authorization": "Bearer " + SCOPE_TOKEN}
                response = client.post(url, json=request, headers=headers)
                assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
                assert set(response.json()) == {"schema_version", "owner_id", "client_id", "workload_id", "nonce", "request_digest", "authorization"}
                # Explicitly exercise server-side admission independent of the client.
                invalid = [request | {"client_id": "foreign-client"}, request | {"workload_id": "foreign-workload"},
                           request | {"nonce": "bad"}, request | {"task": "must-not-enter"},
                           request | {"binding": exact | {"grant_id": "foreign-grant"}},
                           request | {"binding": exact | {"fence_sha256": "sha256:" + "0" * 64}},
                           request | {"binding": exact | {"generation": "sha256:" + "0" * 64}},
                           request | {"binding": exact | {"input_class": "C0"}}]
                for invalid_body in invalid:
                    response = client.post(url, json=invalid_body, headers=headers)
                    assert response.status_code == 403 and response.json() == {"code": "job_scope_unavailable"}
                for wrong_token in (TOKEN, WITNESS_TOKEN, settings.operator_token, settings.caller_tokens["operations"]):
                    assert client.post(url, json=request, headers={"Authorization": "Bearer " + wrong_token}).status_code == 403
                assert client.post(url + "?extra=1", json=request, headers=headers).status_code == 403
                assert client.post(url, headers=headers | {"Content-Type": "application/json"}, content=b'{"nonce":"a","nonce":"b"}').status_code == 403
                assert client.get(origin + "/api/jobs", headers=headers).status_code in (401, 403)
            assert durable_state() == state
            with platform.db.sessions.begin() as session:
                session.get(Job, claimed.id).lease_until = time.time() - 1
                session.get(WorkerExecutionLease, claimed.id).lease_until = time.time() - 1
            assert authorizer.resolve(enrolled, exact) is None
            with platform.db.sessions.begin() as session:
                session.get(Job, claimed.id).lease_until = state[0]["lease_until"]
                session.get(WorkerExecutionLease, claimed.id).lease_until = state[1]["lease_until"]
            assert authorizer.resolve(enrolled, exact) is not None
            platform.inhibit(claimed.grant_id, "fixture revokes authority")
            assert authorizer.resolve(enrolled, exact) is None
            assert peer.calls == ["catalog", "chat"]
    finally:
        platform.db.engine.dispose()


@pytest.mark.parametrize("change", ["nonce", "digest", "client", "workload", "expired", "old", "binding", "extra", "redirect"])
def test_remote_refuses_unbound_stale_or_redirected_tls_observation(host, tmp_path, change):
    _, _, _, binding, _, _ = host
    enrolled = enrollment(binding)
    app = FastAPI()
    redirected = []

    @app.post(PATH)
    async def observation(request: Request):
        body = await request.json()
        if change == "redirect":
            return RedirectResponse("/unexpected", status_code=307)
        now = time.time()
        authorization = {"schema_version": AUTH_SCHEMA, "client_id": CLIENT_ID,
                          "binding_digest": checksum(binding), "observed_at": now, "expires_at": now + 30}
        reply = {"schema_version": REPLY_SCHEMA, "client_id": CLIENT_ID, "workload_id": enrolled.workload_id,
                 "owner_id": OWNER_ID, "nonce": body["nonce"], "request_digest": checksum(body), "authorization": authorization}
        if change == "nonce":
            reply["nonce"] = "0" * 64
        elif change == "digest":
            reply["request_digest"] = "sha256:" + "0" * 64
        elif change == "client":
            reply["client_id"] = "other-client"
        elif change == "workload":
            reply["workload_id"] = "other-workload"
        elif change == "expired":
            authorization.update(observed_at=now - 20, expires_at=now - 1)
        elif change == "old":
            authorization.update(observed_at=now - 20, expires_at=now + 10)
        elif change == "binding":
            authorization["binding_digest"] = "sha256:" + "0" * 64
        else:
            reply["job"] = {"task": "unexpected"}
        return reply

    @app.post("/unexpected")
    def unexpected():
        redirected.append(True)
        return {"unexpected": True}

    with tls_server(app, tmp_path, "scope-tamper") as (origin, cert):
        assert remote(origin, cert, enrolled.workload_id).resolve(enrolled, binding) is None
        assert not redirected
