"""Real loopback TLS and independently injected synthetic owner observations."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import asyncio
import hashlib
import ipaddress
import json
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest
import yaml

from sovite import policy
from sovite.adapters import AdapterRunner, RuntimeFailure
from sovite.db import Job
from sovite.model_peer import OWNER_ASSURANCE, PEER_ASSURANCE, WITNESS_SCHEMA
from sovite.qualification import OPERATOR_CHECKS, initialize_keys, issue_qualification, runtime_settings_fingerprint
from sovite.service import Platform
from sovite.settings import Settings
from sovite.worker import Worker
from test_migrations import database  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "synthetic-model-peer-token-000000000000"
ARTIFACT = "a" * 64
FENCE = "b" * 32
PIN = "sha256:" + ARTIFACT


def certificate(root, name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = root / f"{name}.pem", root / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


class PeerState:
    def __init__(self):
        self.catalog = {"object": "list", "data": [{"id": "worker-fast", "object": "model", "artifact_sha256": ARTIFACT,
                                                    "identity_assurance": PEER_ASSURANCE, "engine": "synthetic-fixture"}]}
        self.headers = [("X-Model-Artifact-Sha256", ARTIFACT), ("X-Model-Identity-Assurance", PEER_ASSURANCE)]
        self.response_model = "worker-fast"
        self.calls = []
        self.tool_first = False
        self.drift_second = False
        self.prompt_count = 0
        self.chat_payloads = []
        self.user_agents = []


@pytest.fixture
def peer(tmp_path, monkeypatch):
    state = PeerState()
    cert, key = certificate(tmp_path, "peer")
    wrong, _ = certificate(tmp_path, "wrong")
    monkeypatch.setenv("SOVITE_MODEL_TRUST_DIR", str(tmp_path))
    monkeypatch.setenv("PEER_TEST_TOKEN", TOKEN)
    # The actual httpx path must ignore ambient proxy and CA configuration.
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("SSL_CERT_FILE", str(wrong))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, body, headers=()):
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path != "/v1/models" or self.headers.get("Authorization") != "Bearer " + TOKEN:
                self.send_error(403)
                return
            state.calls.append("catalog")
            state.user_agents.append(self.headers.get("User-Agent"))
            self.reply(state.catalog)

        def do_POST(self):
            if self.path != "/v1/chat/completions" or self.headers.get("Authorization") != "Bearer " + TOKEN:
                self.send_error(403)
                return
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert payload["model"] == "worker-fast" and payload["stream"] is False
            state.calls.append("chat")
            state.chat_payloads.append(payload)
            state.user_agents.append(self.headers.get("User-Agent"))
            state.prompt_count += 1
            message = {"role": "assistant", "content": "synthetic verified answer"}
            if state.tool_first and state.prompt_count == 1:
                message = {"role": "assistant", "content": "", "tool_calls": [{"id": "call-1", "type": "function",
                    "function": {"name": "probe", "arguments": json.dumps({"operation": "read", "arguments": {}})}}]}
            headers = state.headers if not (state.drift_second and state.prompt_count == 2) else [("X-Model-Artifact-Sha256", "d" * 64), ("X-Model-Identity-Assurance", PEER_ASSURANCE)]
            self.reply({"model": state.response_model, "choices": [{"message": message, "finish_reason": "stop"}]}, headers)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
    thread.start()
    state.endpoint = f"https://127.0.0.1:{server.server_port}/v1"
    state.pin_sha256 = "sha256:" + hashlib.sha256(cert.read_bytes()).hexdigest()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def bundle(peer, *, enforced=False, tool=False):
    doc, _ = policy.load_bundle(ROOT / "config/platform.local.yaml")
    doc["mode"] = "enforced" if enforced else "development"
    doc["models"][0].update(adapter="openai-compatible", model="worker-fast", endpoint=peer.endpoint,
                            identity_protocol="operator-peer", digest=PIN, wire_api="chat", tls_trust="peer", api_key_env="PEER_TEST_TOKEN")
    doc["harnesses"][0].update(kind="tool-agent", digest="sha256:" + "e" * 64)
    if tool:
        doc["tools"] = [{"id": "probe", "kind": "http-json", "endpoint": "http://localhost:9000/probe",
                         "input_class": "C2", "output_class": "C2", "destination": "private-runtime",
                         "allowed_operations": ["read"], "read_only": True}]
        doc["agents"][1]["tools"] = ["probe"]
    return policy.validate_bundle(doc)


def recipe(peer, **kwargs):
    return policy.authorize_job(bundle(peer, **kwargs), "change-assessment", "operations", "C2")


class WitnessResolver:
    def __init__(self, change=None, *, phase=None):
        self.change = change
        self.phase = phase
        self.calls = []

    async def resolve(self, binding):
        self.calls.append(deepcopy(binding))
        now = time.time()
        result = {"schema_version": WITNESS_SCHEMA, "binding": deepcopy(binding), "assurance": OWNER_ASSURANCE,
                  "owner_id": "fixture-owner", "runtime_id": "fixture-runtime", "runtime_epoch": "epoch-1",
                  "runtime_image_digest": "sha256:" + "b" * 64, "runtime_config_digest": "sha256:" + "c" * 64,
                  "artifact_sha256": ARTIFACT, "read_only_model_mount": True, "observed_at": now - 1,
                  "expires_at": now + 30, "evidence_sha256": "sha256:" + "d" * 64}
        if self.change is not None and (self.phase is None or len(self.calls) == self.phase):
            self.change(result)
        return result


def runner(witness=None):
    result = AdapterRunner(operator_peer_witness_resolver=witness)
    result.authorization_check = lambda: True
    return result


def invoke(peer, *, enforced=False, resolver=None, **changes):
    current = recipe(peer, enforced=enforced)
    current["model"].update(changes)
    return asyncio.run(runner(resolver).run(current, "synthetic protected prompt", "job-fixture", fence=FENCE))


def test_real_pinned_tls_development_claim_and_exact_model(peer):
    result = invoke(peer)
    assert result["answer"] == "synthetic verified answer"
    assert result["model_identity"] == {"status": PEER_ASSURANCE, "model": "worker-fast", "digest": PIN,
                                        "peer_assurance": PEER_ASSURANCE, "immutable_weights_verified": False,
                                        "tls_anchor_sha256": peer.pin_sha256, "verified_requests": 1}
    assert peer.calls == ["catalog", "chat"]
    assert TOKEN not in str(result)


@pytest.mark.parametrize("bad", ["duplicate", "duplicate-json", "absent", "wrong-digest", "missing-digest", "wrong-assurance"])
def test_catalog_mismatch_refuses_before_prompt(peer, bad):
    entry = peer.catalog["data"][0]
    if bad == "duplicate":
        peer.catalog["data"].append(deepcopy(entry))
    elif bad == "duplicate-json":
        peer.catalog = b'{"object":"list","data":[{"id":"other","id":"worker-fast","object":"model"}]}'
    elif bad == "absent":
        entry["id"] = "worker-fast:latest"
    elif bad == "wrong-digest":
        entry["artifact_sha256"] = "f" * 64
    elif bad == "missing-digest":
        del entry["artifact_sha256"]
    else:
        entry["identity_assurance"] = OWNER_ASSURANCE
    with pytest.raises(RuntimeFailure) as error:
        invoke(peer)
    assert error.value.code in {"model_identity_mismatch", "model_identity_missing", "model_protocol_error"}
    assert peer.calls == ["catalog"]


@pytest.mark.parametrize("bad", ["digest", "missing", "assurance", "duplicate", "alias"])
def test_response_identity_drift_is_refused_before_answer(peer, bad):
    if bad == "digest":
        peer.headers[0] = ("X-Model-Artifact-Sha256", "b" * 64)
    elif bad == "missing":
        peer.headers.pop(0)
    elif bad == "assurance":
        peer.headers[1] = ("X-Model-Identity-Assurance", OWNER_ASSURANCE)
    elif bad == "duplicate":
        peer.headers.append(peer.headers[0])
    else:
        peer.response_model = "worker-fast:latest"
    with pytest.raises(RuntimeFailure, match="model_identity_mismatch"):
        invoke(peer)
    assert peer.calls == ["catalog", "chat"]


def test_wrong_ca_and_exact_origin_are_refused(peer):
    with pytest.raises(RuntimeFailure, match="upstream_unavailable"):
        invoke(peer, tls_trust="wrong")
    assert peer.calls == []
    with pytest.raises(RuntimeFailure, match="model_identity_protocol_unsupported"):
        invoke(peer, identity_endpoint="https://other.invalid/v1/models")
    assert peer.calls == []


def test_enforced_requires_independent_witness_and_rechecks_after_response(peer):
    with pytest.raises(RuntimeFailure, match="model_identity_unpinned"):
        invoke(peer, enforced=True)
    assert peer.calls == []
    witness = WitnessResolver()
    result = invoke(peer, enforced=True, resolver=witness)
    assert result["model_identity"]["status"] == OWNER_ASSURANCE
    assert result["model_identity"]["peer_assurance"] == PEER_ASSURANCE
    assert result["model_identity"]["artifact_digest_attested"] is True
    assert result["model_identity"]["immutable_weights_verified"] is False
    assert len(witness.calls) == 2 and witness.calls[0] == witness.calls[1]
    assert witness.calls[0]["input_class"] == witness.calls[0]["context_class"] == "C2"
    assert witness.calls[0]["tls_anchor_sha256"] == peer.pin_sha256
    assert witness.calls[0]["fence_sha256"] == "sha256:" + hashlib.sha256(FENCE.encode()).hexdigest()
    assert peer.calls == ["catalog", "chat"] and TOKEN not in str(result)


@pytest.mark.parametrize("mutation", [
    lambda w: w["binding"].update(job_id="foreign"),
    lambda w: w["binding"].update(input_class="C0"),
    lambda w: w["binding"].update(tls_anchor_sha256="sha256:" + "f" * 64),
    lambda w: w.update(artifact_sha256="f" * 64),
    lambda w: w.update(assurance=PEER_ASSURANCE),
    lambda w: w.update(read_only_model_mount=False),
    lambda w: w.update(observed_at=time.time()-1000, expires_at=time.time()-3),
    lambda w: w.update(observed_at=time.time()+10, expires_at=time.time()+30),
    lambda w: w.update(expires_at=10**1000),
])
def test_bad_runtime_witness_refuses_before_prompt(peer, mutation):
    with pytest.raises(RuntimeFailure, match="model_identity_mismatch"):
        invoke(peer, enforced=True, resolver=WitnessResolver(mutation))
    assert peer.calls == ["catalog"]


@pytest.mark.parametrize("mutation", [lambda w: w.update(runtime_epoch="epoch-2"),
                                      lambda w: w.update(expires_at=time.time()-1)])
def test_post_response_runtime_drift_or_expiry_refuses_release(peer, mutation):
    witness = WitnessResolver(mutation, phase=2)
    with pytest.raises(RuntimeFailure, match="model_identity_mismatch"):
        invoke(peer, enforced=True, resolver=witness)
    assert peer.calls == ["catalog", "chat"] and len(witness.calls) == 2


@pytest.mark.parametrize("peer_protocol", [True, False])
def test_tool_turn_keeps_stable_prefix_and_caller_label(peer, peer_protocol):
    peer.tool_first = True

    class ToolRunner(AdapterRunner):
        async def execute_tool(self, tool, call, invocation_id):
            return {"fixture": True}

    current = recipe(peer, tool=True)
    if not peer_protocol:
        # Exercise only the generic chat adapter on this synthetic TLS fixture.
        current["model"].pop("identity_protocol")
    result = asyncio.run(ToolRunner().tool_agent(current, "synthetic prompt", "synthetic-job"))
    assert result["steps"] == 2
    assert peer.calls == (["catalog", "chat"] * 2 if peer_protocol else ["chat"] * 2)
    first, second = peer.chat_payloads
    assert second["messages"][:len(first["messages"])] == first["messages"]
    assert second["messages"][-2]["role"] == "assistant"
    assert second["messages"][-1]["role"] == "tool"
    assert second["tools"] == first["tools"]
    assert peer.user_agents == ["sovite-platform/tool-agent"] * len(peer.calls)


def test_every_tool_turn_is_checked_before_protected_tool_use_and_release(peer):
    peer.tool_first = True
    peer.drift_second = True
    seen = []
    class ToolRunner(AdapterRunner):
        async def execute_tool(self, tool, call, invocation_id):
            seen.append(tool["id"])
            return {"fixture": True}
    with pytest.raises(RuntimeFailure, match="model_identity_mismatch"):
        asyncio.run(ToolRunner().run(recipe(peer, tool=True), "private prompt", "job-fixture"))
    assert seen == ["probe"] and peer.calls == ["catalog", "chat", "catalog", "chat"]
    peer.calls.clear()
    peer.prompt_count = 0
    peer.headers = [("X-Model-Artifact-Sha256", "d" * 64), ("X-Model-Identity-Assurance", PEER_ASSURANCE)]
    seen.clear()
    with pytest.raises(RuntimeFailure, match="model_identity_mismatch"):
        asyncio.run(ToolRunner().run(recipe(peer, tool=True), "private prompt", "job-fixture"))
    assert not seen and peer.calls == ["catalog", "chat"]


def test_runtime_epoch_change_between_tool_turns_refuses_second_prompt(peer):
    peer.tool_first = True
    witness = WitnessResolver(lambda w: w.update(runtime_epoch="epoch-2"), phase=3)
    seen = []
    class ToolRunner(AdapterRunner):
        async def execute_tool(self, tool, call, invocation_id):
            seen.append(tool["id"])
            return {"fixture": True}
    active = ToolRunner(operator_peer_witness_resolver=witness)
    active.authorization_check = lambda: True
    with pytest.raises(RuntimeFailure, match="model_identity_mismatch"):
        asyncio.run(active.run(recipe(peer, enforced=True, tool=True), "private prompt", "job-fixture", fence=FENCE))
    assert seen == ["probe"] and peer.calls == ["catalog", "chat", "catalog"]


def test_exact_grant_class_and_no_secret_diagnostics(peer, caplog):
    with pytest.raises(policy.PolicyError):
        policy.authorize_job(bundle(peer), "change-assessment", "operations", "C3")
    peer.response_model = "wrong-alias"
    with pytest.raises(RuntimeFailure, match="model_identity_mismatch"):
        invoke(peer)
    assert "synthetic protected prompt" not in caplog.text and TOKEN not in caplog.text


@pytest.mark.parametrize("mutate", [
    lambda b: b["models"][0].update(endpoint="http://127.0.0.1:8021/v1"),
    lambda b: b["models"][0].update(endpoint=b["models"][0]["endpoint"]+"/chat/completions"),
    lambda b: b["models"][0].update(identity_endpoint="https://localhost:8021/v1/models"),
    lambda b: b["models"][0].pop("digest"),
    lambda b: b["models"][0].pop("tls_trust"),
    lambda b: b["models"][0].pop("api_key_env"),
    lambda b: b["destinations"][0].update(boundary="public"),
    lambda b: b["destinations"][0].update(allowed_hosts=["localhost"]),
    lambda b: b["destinations"][0].update(clearance="C1"),
    lambda b: b["harnesses"][0].update(kind="native-codex"),
    lambda b: b["models"][0].update(wire_api="responses"),
])
def test_policy_refuses_wrong_protocol_origin_private_boundary_or_context(peer, mutate):
    doc = bundle(peer)
    mutate(doc)
    with pytest.raises(policy.PolicyError):
        policy.validate_bundle(doc)


def test_enforced_v1alpha2_explicit_private_peer_and_no_rented_escape(peer):
    doc = bundle(peer, enforced=True)
    doc.update(apiVersion="sovite.platform/v1alpha2", restricted_class="C3", connector_roles=[])
    for destination in doc["destinations"]:
        destination.update(trust_tier="operator-owned", retention={
            "prompt_logging": False, "response_logging": False, "persistent_context": False,
            "in_memory_cache": {"scope": "job", "max_seconds": 300, "clear_on_cancel": True, "clear_on_session_close": True}})
    doc["models"][0]["enabled"] = True
    for grant in doc["grants"]:
        grant["availability_wait_seconds"] = 900
    validated = policy.validate_bundle(doc)
    current = policy.authorize_job(validated, "change-assessment", "operations", "C2")
    witness = WitnessResolver()
    result = asyncio.run(runner(witness).run(current, "synthetic private input", "v2-job", fence=FENCE))
    assert result["model_identity"]["status"] == OWNER_ASSURANCE
    for trust in ("rented", "provider"):
        invalid = deepcopy(doc)
        invalid["destinations"][0]["trust_tier"] = trust
        with pytest.raises(policy.PolicyError, match="operator-peer requires exact private"):
            policy.validate_bundle(invalid)


def test_signed_qualification_does_not_replace_owner_runtime_witness_on_real_worker(peer, tmp_path, database):
    doc = bundle(peer, enforced=True)
    path = tmp_path / "bundle.yaml"
    path.write_text(yaml.safe_dump(doc))
    settings = Settings(database_url=database.engine.url.render_as_string(hide_password=False), database_schema=database.schema,
                        bundle_path=str(path), artifact_path=str(tmp_path / "artifacts"),
                        operator_token="synthetic-test-operator-token-000000", caller_tokens={"operations": "synthetic-test-caller-token-000000"},
                        require_qualification=True, qualification_private_key=str(tmp_path / "signed.key"),
                        qualification_public_keys=[str(tmp_path / "signed.pem")])
    platform = Platform(settings)
    platform.db.migrate()
    platform.initialize()
    initialize_keys(settings)
    generation = platform.active()[1]
    evidence = {"generation": generation, "profile": "local", "scope": "Synthetic qualification fixture only",
                "runtime_binding": runtime_settings_fingerprint(settings), "evidence_kind": "deployment",
                "checks": [{"name": name, "status": "passed"} for name in sorted(OPERATOR_CHECKS)]}
    issue_qualification(platform.db, settings, generation, "local", evidence)
    try:
        job = platform.submit("change-assessment", "synthetic private input", "operations", "no-witness", input_class="C2")
        assert asyncio.run(Worker(platform).run_once())
        refused = platform.get_job(job.id)
        assert refused.status in {"failed", "blocked"} and refused.error_code == "model_identity_unpinned"
        assert not refused.artifact_key and peer.calls == []
        witness = WitnessResolver()
        job = platform.submit("change-assessment", "synthetic private input", "operations", "has-witness", input_class="C2")
        assert asyncio.run(Worker(platform, runner(witness)).run_once())
        row = platform.get_job(job.id)
        assert row.status == "completed", row.error_code
        artifact = json.loads(platform.store.get(row.artifact_key, row.artifact_sha256))
        assert artifact["model_identity"]["status"] == OWNER_ASSURANCE
        assert witness.calls[0]["job_id"] == job.id and witness.calls[0]["generation"] == generation
        assert witness.calls[0]["fence_sha256"] != "sha256:" + hashlib.sha256(FENCE.encode()).hexdigest()
        assert peer.calls == ["catalog", "chat"] and platform.db.verify_audit()["valid"]
    finally:
        platform.db.engine.dispose()


@pytest.mark.parametrize("corruption", ["digest", "downgrade", "destination"])
def test_owner_refuses_persisted_route_change_before_peer_contact(peer, tmp_path, corruption, database):
    doc = bundle(peer)
    path = tmp_path / "bundle.yaml"
    path.write_text(yaml.safe_dump(doc))
    settings = Settings(database_url=database.engine.url.render_as_string(hide_password=False), database_schema=database.schema,
                        bundle_path=str(path), artifact_path=str(tmp_path / "artifacts"),
                        operator_token="synthetic-test-operator-token-000000", caller_tokens={"operations": "synthetic-test-caller-token-000000"},
                        require_qualification=False)
    platform = Platform(settings)
    platform.db.migrate()
    platform.initialize()
    try:
        job = platform.submit("change-assessment", "synthetic private input", "operations", "damaged", input_class="C2")
        with platform.db.sessions.begin() as session:
            row = session.get(Job, job.id)
            damaged = deepcopy(row.resolved)
            if corruption == "digest":
                damaged["model"]["digest"] = "sha256:" + "f" * 64
            elif corruption == "downgrade":
                damaged["model"].pop("identity_protocol")
                damaged["model"].pop("digest")
            else:
                damaged["destinations"][0]["clearance"] = "C0"
            row.resolved = damaged
        worker = Worker(platform)
        assert worker.claim() is None
        row = platform.get_job(job.id)
        assert row.status == "blocked" and row.error_code == "authorization_revoked"
        assert not peer.calls
    finally:
        platform.db.engine.dispose()
