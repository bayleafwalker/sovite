"""Independent signed witness transport, real owner scope and filesystem checks."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import asyncio
import hashlib
import json
import os
import socket
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
import httpx
import pytest
import uvicorn
import yaml

from sovite import policy
from sovite.db import WorkerExecutionLease
from sovite.model_peer import OWNER_ASSURANCE, witness_binding
from sovite.model_peer_host import HostModelObserver, HostProfile
from sovite.model_peer_witness import (AUTH_SCHEMA, CLIENT_SCHEMA, PATH, Enrollment, SignedWitnessResolver,
    SoviteJobScopeAuthorizer, WitnessOwner, WitnessUnavailable, checksum, create_witness_app, static_scope, _request)
from sovite.qualification import OPERATOR_CHECKS, initialize_keys, issue_qualification, runtime_settings_fingerprint
from sovite.service import Platform
from sovite.settings import Settings
from sovite.worker import Worker
from test_operator_peer_identity import peer, bundle, certificate, FENCE, TOKEN  # noqa: F401
from test_migrations import database  # noqa: F401

WITNESS_TOKEN = "synthetic-independent-witness-token-0000000000"
SIGNER_ID = "independent-owner-fixture"
CLIENT_ID = "worker-fixture"
SHA = "sha256:" + "b" * 64
CONTAINER = "c" * 64


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class Probe:
    def __init__(self, profile, cmd, identity_check=True):
        p = self.profile = profile
        self.engine_args = cmd.split(p.image_ref + " ", 1)[1].split()
        self.router_state = {"invocation": "router-epoch", "pid": 11, "start_ticks": "1", "exe": p.router_executable,
                             "argv": [p.router_executable, "--config", p.router_config, "--listen", "127.0.0.1:8020"]}
        self.relay_state = {"invocation": "relay-epoch", "pid": 12, "start_ticks": "2", "exe": p.relay_executable,
                            "argv": [p.relay_executable, "-I", p.relay_script]}
        self.env = {"MODEL_PEER_UPSTREAM_HOST": "127.0.0.1", "MODEL_PEER_UPSTREAM_PORT": "8020", "MODEL_PEER_HOST": "0.0.0.0",
                    "MODEL_PEER_PORT": p.peer_endpoint.split(":")[-1].split("/")[0], "MODEL_PEER_MODELS": p.alias,
                    "CREDENTIALS_DIRECTORY": str(Path(p.relay_certificate).parent)}
        self.routes = {"running": [{"model": p.alias, "state": "ready", "cmd": cmd, "proxy": "http://localhost:18081"}]}
        self.container_row = {"Id": CONTAINER, "Image": p.image_digest, "Name": "/" + p.container_name,
                              "State": {"Status": "running", "Running": True, "Paused": False, "Restarting": False,
                                        "StartedAt": "2026-01-01T00:00:00Z", "Pid": 13},
                              "Config": {"Image": p.image_ref, "Cmd": self.engine_args}, "Path": p.engine_executable,
                              "Args": self.engine_args, "Mounts": [{"Type": "bind", "Source": p.model_root, "Destination": "/models", "RW": False}],
                              "NetworkSettings": {"Ports": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18081"}]}}}
        self.process_state = {"pid": 13, "start_ticks": "3", "exe": "/docker/merged" + p.engine_executable,
                              "argv": [p.engine_executable, *self.engine_args]}
        self.image_row = {"Id": p.image_digest, "RepoDigests": [p.image_ref]}
        self.mapped = identity_check
        self.engine_digest = p.engine_executable_sha256
        self.count = 0
        self.change = None

    def service(self, name):
        if name == self.profile.router_unit:
            self.count += 1
            if self.count == 2 and self.change:
                self.change()
            return deepcopy(self.router_state)
        return deepcopy(self.relay_state)

    def relay_environment(self, pid):
        return deepcopy(self.env)

    def running(self, origin):
        return deepcopy(self.routes)

    def container(self, name):
        return deepcopy(self.container_row)

    def image(self, image_id):
        return deepcopy(self.image_row)

    def process(self, pid):
        return deepcopy(self.process_state)

    def executable_digest(self, pid):
        return self.engine_digest

    def mapped_model(self, pid, identity):
        return self.mapped

    def boot_id(self):
        return "fixture-host-boot"


@pytest.fixture
def host(peer, tmp_path):
    root = tmp_path / "gguf"
    root.mkdir()
    model = root / "fixture.gguf"
    model.write_bytes(b"synthetic-model-bytes-identity-only")
    artifact = hashlib.sha256(model.read_bytes()).hexdigest()
    credentials = tmp_path / "creds"
    credentials.mkdir()
    cert = credentials / "tls.crt"
    cert.write_bytes((tmp_path / "peer.pem").read_bytes())
    script = tmp_path / "relay.py"
    script.write_text("# synthetic relay fixture\n")
    config = tmp_path / "router.yaml"
    image_ref = "example.invalid/fixture@" + SHA
    macro_cmd = "docker run --name lswap-worker-fast -p 127.0.0.1:${PORT}:8080 -v ${gguf_dir}:/models:ro ${image} -m /models/fixture.gguf --alias worker-fast --port 8080"
    config.write_text(yaml.safe_dump({"macros": {"gguf_dir": str(root), "image": image_ref}, "models": {"worker-fast": {"cmd": macro_cmd}}}))
    cmd = macro_cmd.replace("${PORT}", "18081").replace("${gguf_dir}", str(root)).replace("${image}", image_ref)
    profile = HostProfile(alias="worker-fast", container_name="lswap-worker-fast", image_ref=image_ref, image_digest=SHA,
                          engine_executable="/app/llama-server", engine_executable_sha256=SHA,
                          model_root=str(root), model_filename=model.name, artifact_size=model.stat().st_size, artifact_sha256=artifact,
                          peer_endpoint=peer.endpoint, peer_tls_anchor_sha256=digest(cert.read_bytes()),
                          router_unit="llama-swap.service", router_executable="/fixture/llama-swap", router_config=str(config),
                          router_config_sha256=digest(config.read_bytes()), router_origin="http://127.0.0.1:8020",
                          relay_unit="llama-swap-model-peer.service", relay_executable="/fixture/python", relay_script=str(script),
                          relay_script_sha256=digest(script.read_bytes()), relay_listen_host="0.0.0.0", relay_certificate=str(cert))
    probe = Probe(profile, cmd)
    doc = bundle(peer, enforced=True)
    doc["models"][0]["digest"] = "sha256:" + artifact
    # Model peer responses agree with the synthetic physical artifact.
    peer.catalog["data"][0]["artifact_sha256"] = artifact
    peer.headers[0] = ("X-Model-Artifact-Sha256", artifact)
    recipe = policy.authorize_job(policy.validate_bundle(doc), "change-assessment", "operations", "C2")
    destination = next(d for d in recipe["destinations"] if d["id"] == recipe["model"]["destination"])
    binding = witness_binding(recipe, destination, "fixture-job", FENCE, profile.peer_tls_anchor_sha256)
    return profile, probe, HostModelObserver(profile, probe), binding, model, doc


@pytest.fixture
def split_host(host):
    profile, previous, _, binding, model, _ = host
    primary = model.with_name("fixture-00001-of-00002.gguf")
    model.rename(primary)
    companion = primary.with_name("fixture-00002-of-00002.gguf")
    companion.write_bytes(b"synthetic companion identity only")
    companion_pin = {"filename": companion.name, "size": companion.stat().st_size,
                     "sha256": hashlib.sha256(companion.read_bytes()).hexdigest()}
    config = Path(profile.router_config)
    config.write_text(config.read_text().replace(model.name, primary.name))
    cmd = previous.routes["running"][0]["cmd"].replace(model.name, primary.name)
    profile = replace(profile, model_filename=primary.name, router_config_sha256=digest(config.read_bytes()),
                      companion_artifacts=[companion_pin])
    probe = Probe(profile, cmd)
    return profile, probe, binding, primary, companion, companion_pin


def test_split_witness_checks_all_files_and_commits_roster(split_host):
    profile, probe, binding, primary, companion, companion_pin = split_host
    mappings = []
    def mapped(pid, identity):
        mappings.append(identity[:2])
        return True
    probe.mapped_model = mapped
    result = HostModelObserver(profile, probe).observe(binding)
    expected = [(path.stat().st_dev, path.stat().st_ino) for path in (primary, companion)]
    assert mappings == expected * 2
    assert result["artifact_sha256"] == profile.artifact_sha256
    companion.write_bytes(b"new separately qualified companion bytes")
    new_pin = {**companion_pin, "size": companion.stat().st_size, "sha256": hashlib.sha256(companion.read_bytes()).hexdigest()}
    changed_profile = replace(profile, companion_artifacts=[new_pin])
    changed = HostModelObserver(changed_profile, probe).observe(binding)
    assert changed["runtime_config_digest"] != result["runtime_config_digest"]
    assert changed["runtime_epoch"] != result["runtime_epoch"]


@pytest.mark.parametrize("mutation", ["missing", "incorrect-hash", "unmapped", "replaced-during-observation", "hardlink"])
def test_split_witness_refuses_incomplete_or_unstable_companion(split_host, mutation):
    profile, probe, binding, primary, companion, _ = split_host
    if mutation == "missing":
        companion.unlink()
    elif mutation == "incorrect-hash":
        companion.write_bytes(b"x" * companion.stat().st_size)
    elif mutation == "unmapped":
        probe.mapped_model = lambda pid, identity: identity[:2] == (primary.stat().st_dev, primary.stat().st_ino)
    elif mutation == "replaced-during-observation":
        def swap():
            replacement = companion.with_suffix(".replacement")
            replacement.write_bytes(companion.read_bytes())
            replacement.replace(companion)
        probe.change = swap
    else:
        os.link(companion, companion.with_suffix(".link"))
    with pytest.raises(WitnessUnavailable):
        HostModelObserver(profile, probe).observe(binding)


def test_split_profile_requires_exact_complete_roster(split_host):
    profile, _, _, _, _, pin = split_host
    invalid = [None, [], [pin, pin], [{**pin, "filename": "other-00002-of-00002.gguf"}],
               [{**pin, "sha256": "x" * 64}], [{**pin, "size": 0}]]
    for companions in invalid:
        with pytest.raises(WitnessUnavailable):
            replace(profile, companion_artifacts=companions)
    with pytest.raises(WitnessUnavailable):
        replace(profile, model_filename="fixture-00002-of-00002.gguf")
    with pytest.raises(WitnessUnavailable):
        replace(profile, model_filename="fixture.gguf")


def test_host_observer_actual_file_hash_with_closed_runtime_fixture(host):
    profile, probe, observer, binding, _, _ = host
    result = observer.observe(binding)
    assert result["runtime_id"] == CONTAINER and result["runtime_image_digest"] == profile.image_digest
    assert result["artifact_sha256"] == profile.artifact_sha256 and result["read_only_model_mount"] is True
    assert probe.count == 2
    second = observer.observe(binding)
    assert result["runtime_epoch"] == second["runtime_epoch"]
    assert result["runtime_config_digest"] == second["runtime_config_digest"]
    assert result["evidence_sha256"] != second["evidence_sha256"]


@pytest.mark.parametrize("mutation", [
    lambda p: p.routes["running"].clear(),
    lambda p: p.routes["running"][0].update(state="starting"),
    lambda p: p.routes["running"].append(deepcopy(p.routes["running"][0])),
    lambda p: p.routes["running"][0].update(proxy="http://localhost:18082"),
    lambda p: p.routes["running"][0].update(cmd=p.routes["running"][0]["cmd"].replace("--alias worker-fast", "--alias other")),
    lambda p: p.container_row["Mounts"][0].update(RW=True),
    lambda p: p.container_row["Mounts"].append({"Destination": "/models/fixture.gguf", "RW": False}),
    lambda p: p.container_row["State"].update(Running=False),
    lambda p: p.container_row["Config"].update(Image="other-image"),
    lambda p: p.image_row.update(RepoDigests=["other-image"]),
    lambda p: p.process_state.update(argv=["other"]),
    lambda p: setattr(p, "engine_digest", "sha256:" + "e" * 64),
    lambda p: setattr(p, "mapped", False),
    lambda p: p.env.update(MODEL_PEER_UPSTREAM_PORT="8022"),
])
def test_host_observer_rejects_bad_runtime_mapping(host, mutation):
    _, probe, observer, binding, _, _ = host
    mutation(probe)
    with pytest.raises(WitnessUnavailable):
        observer.observe(binding)


@pytest.mark.parametrize("change", ["epoch", "replace", "symlink", "hash"])
def test_host_observer_rejects_changed_epoch_or_model_path(host, change):
    _, probe, observer, binding, path, _ = host
    if change == "epoch":
        probe.change = lambda: probe.container_row.update(Id="d" * 64)
    elif change == "replace":
        def replace():
            other = path.with_suffix(".tmp")
            other.write_bytes(path.read_bytes())
            os.replace(other, path)
        probe.change = replace
    elif change == "symlink":
        other = path.with_suffix(".original")
        path.rename(other)
        path.symlink_to(other)
    else:
        path.write_bytes(b"X" * path.stat().st_size)
    with pytest.raises(WitnessUnavailable):
        observer.observe(binding)


class FixtureAuthorization:
    def __init__(self):
        self.calls = 0
        self.deny_after = False

    def resolve(self, enrollment, binding):
        self.calls += 1
        if self.deny_after and self.calls > 1:
            return None
        now = time.time()
        return {"schema_version": AUTH_SCHEMA, "client_id": enrollment.client_id,
                "binding_digest": checksum(binding), "observed_at": now, "expires_at": now + 30}


def enrollment(binding, workload="fixture-worker"):
    return Enrollment(CLIENT_ID, workload, hashlib.sha256(WITNESS_TOKEN.encode()).hexdigest(), (static_scope(binding),))


@contextmanager
def tls_server(app, tmp_path, name="witness-tls"):
    cert, key = certificate(tmp_path, name)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"https://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app, ssl_certfile=str(cert), ssl_keyfile=str(key), access_log=False, log_level="warning"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(.025)
            assert server.started
            yield origin, cert
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


def resolver(origin, cert, key, *, token=WITNESS_TOKEN, owner_id=SIGNER_ID):
    return SignedWitnessResolver(origin=origin, client_id=CLIENT_ID, owner_id=owner_id, token=token,
                                 ca_pem=cert.read_bytes(), public_key=key.public_key())


def test_real_tls_signed_nonce_and_enrollment_with_fresh_observation(host, tmp_path):
    profile, probe, observer, binding, _, _ = host
    authorization = FixtureAuthorization()
    key = Ed25519PrivateKey.generate()
    owner = WitnessOwner(owner_id=SIGNER_ID, signing_key=key, enrollments=(enrollment(binding),), authorizer=authorization, observer=observer)
    with tls_server(create_witness_app(owner), tmp_path) as (origin, cert):
        client = resolver(origin, cert, key)
        witness = asyncio.run(client.resolve(binding))
        assert witness["assurance"] == OWNER_ASSURANCE and witness["owner_id"] == SIGNER_ID
        assert witness["artifact_sha256"] == profile.artifact_sha256 and witness["binding"] == binding
        assert authorization.calls == 2 and probe.count == 2
        for bad in (resolver(origin, cert, Ed25519PrivateKey.generate()), resolver(origin, cert, key, token=TOKEN),
                    resolver(origin, cert, key, owner_id="other-owner")):
            with pytest.raises(WitnessUnavailable):
                asyncio.run(bad.resolve(binding))
        wrong_cert, _ = certificate(tmp_path, "witness-wrong-ca")
        with pytest.raises(WitnessUnavailable):
            asyncio.run(resolver(origin, wrong_cert, key).resolve(binding))
        with pytest.raises(WitnessUnavailable):
            asyncio.run(client.resolve(binding | {"input_class": "C0"}))
    assert WITNESS_TOKEN not in str(witness)


def test_signed_split_witness_preserves_v1_wire_and_refuses_changed_companion(split_host, tmp_path):
    profile, probe, binding, _, companion, _ = split_host
    observer = HostModelObserver(profile, probe)
    observed = observer.observe(binding)
    key = Ed25519PrivateKey.generate()
    owner = WitnessOwner(owner_id=SIGNER_ID, signing_key=key, enrollments=(enrollment(binding),),
                         authorizer=FixtureAuthorization(), observer=observer)
    with tls_server(create_witness_app(owner), tmp_path) as (origin, cert):
        client = resolver(origin, cert, key)
        witness = asyncio.run(client.resolve(binding))
        assert witness["artifact_sha256"] == profile.artifact_sha256
        assert witness["runtime_config_digest"] == observed["runtime_config_digest"]
        assert witness["runtime_epoch"] == observed["runtime_epoch"]
        companion.write_bytes(b"x" * companion.stat().st_size)
        with pytest.raises(WitnessUnavailable):
            asyncio.run(client.resolve(binding))


def test_signed_old_nonce_and_tampered_witness_refused(host, tmp_path):
    _, _, observer, binding, _, _ = host
    key = Ed25519PrivateKey.generate()
    owner = WitnessOwner(owner_id=SIGNER_ID, signing_key=key, enrollments=(enrollment(binding),), authorizer=FixtureAuthorization(), observer=observer)
    old = owner.observe(_request(CLIENT_ID, binding, "a" * 64), WITNESS_TOKEN)
    app = FastAPI()
    @app.post(PATH)
    def replay():
        return old
    with tls_server(app, tmp_path) as (origin, cert):
        with pytest.raises(WitnessUnavailable):
            asyncio.run(resolver(origin, cert, key).resolve(binding))
    old["witness"]["artifact_sha256"] = "e" * 64
    with tls_server(app, tmp_path, "tampered-tls") as (origin, cert):
        with pytest.raises(WitnessUnavailable):
            asyncio.run(resolver(origin, cert, key).resolve(binding))


def test_owner_denies_after_currentness_loss_and_rejects_plain_http(host):
    from fastapi.testclient import TestClient
    _, _, observer, binding, _, _ = host
    authorization = FixtureAuthorization()
    authorization.deny_after = True
    owner = WitnessOwner(owner_id=SIGNER_ID, signing_key=Ed25519PrivateKey.generate(), enrollments=(enrollment(binding),), authorizer=authorization, observer=observer)
    request = _request(CLIENT_ID, binding, "a" * 64)
    with pytest.raises(WitnessUnavailable):
        owner.observe(request, WITNESS_TOKEN)
    assert authorization.calls == 2
    with TestClient(create_witness_app(owner)) as client:
        response = client.post(PATH, headers={"Authorization": "Bearer " + WITNESS_TOKEN}, json=request)
        assert response.status_code == 403
        assert authorization.calls == 2
    with TestClient(create_witness_app(owner), base_url="https://testserver") as client:
        response = client.post(PATH, headers={"Authorization": "Bearer " + WITNESS_TOKEN, "Content-Type": "application/json"}, content=b'{"nonce":"a","nonce":"b"}')
        assert response.status_code == 403 and authorization.calls == 2


def test_actual_worker_uses_opt_in_signed_witness_and_real_job_scope(host, peer, database, tmp_path, monkeypatch):
    _, _, observer, binding, _, doc = host
    path = tmp_path / "bundle.yaml"
    path.write_text(yaml.safe_dump(doc))
    settings = Settings(database_url=database.engine.url.render_as_string(hide_password=False), database_schema=database.schema,
                        bundle_path=str(path), artifact_path=str(tmp_path / "artifacts"),
                        operator_token="synthetic-test-operator-token-000000", caller_tokens={"operations": "synthetic-test-caller-token-000000"},
                        require_qualification=True, qualification_private_key=str(tmp_path / "qualification.key"),
                        qualification_public_keys=[str(tmp_path / "qualification.pem")])
    platform = Platform(settings)
    platform.db.migrate()
    platform.initialize()
    initialize_keys(settings)
    generation = platform.active()[1]
    evidence = {"generation": generation, "profile": "local", "scope": "Synthetic qualification mechanism fixture only",
                "runtime_binding": runtime_settings_fingerprint(settings), "evidence_kind": "deployment",
                "checks": [{"name": name, "status": "passed"} for name in sorted(OPERATOR_CHECKS)]}
    issue_qualification(platform.db, settings, generation, "local", evidence)
    key = Ed25519PrivateKey.generate()
    scope = SoviteJobScopeAuthorizer(platform)
    enrolled = enrollment(binding, settings.execution_workload_identity)
    owner = WitnessOwner(owner_id=SIGNER_ID, signing_key=key, enrollments=(enrolled,), authorizer=scope, observer=observer)
    try:
        # A claimed current Job can be proven; an arbitrary nonce or fake fence
        # does not manufacture Job authority. Release the fixture through the
        # ordinary Worker below, using the separately authenticated witness.
        assert scope.resolve(enrolled, binding) is None
        with tls_server(create_witness_app(owner), tmp_path) as (origin, cert):
            token_file, key_file, config_file = (tmp_path / name for name in ("witness-token", "witness-public.pem", "witness-config.json"))
            token_file.write_text(WITNESS_TOKEN)
            token_file.chmod(0o600)
            key_file.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            config_file.write_text(json.dumps({"schema_version": CLIENT_SCHEMA, "origin": origin, "client_id": CLIENT_ID, "owner_id": SIGNER_ID,
                                               "token_file": str(token_file), "ca_file": str(cert), "signing_public_key_file": str(key_file)}))
            monkeypatch.setenv("SOVITE_OPERATOR_PEER_WITNESS_CONFIG", str(config_file))
            token_file.write_text(TOKEN)
            refused = platform.submit("change-assessment", "synthetic private input", "operations", "shared-witness-token", input_class="C2")
            assert asyncio.run(Worker(platform).run_once())
            assert platform.get_job(refused.id).error_code == "model_identity_unpinned" and not peer.calls
            token_file.write_text(WITNESS_TOKEN)
            job = platform.submit("change-assessment", "synthetic private input", "operations", "witness-job", input_class="C2")
            assert asyncio.run(Worker(platform).run_once())
            row = platform.get_job(job.id)
            assert row.status == "completed", row.error_code
            artifact = json.loads(platform.store.get(row.artifact_key, row.artifact_sha256))
            assert artifact["model_identity"]["status"] == OWNER_ASSURANCE
            assert artifact["model_identity"]["owner_runtime_witness"]["owner_id"] == SIGNER_ID
            assert peer.calls == ["catalog", "chat"]
            job = platform.submit("change-assessment", "synthetic private input", "operations", "scope-revocation", input_class="C2")
            claimed = Worker(platform).claim()
            assert claimed.id == job.id
            target = next(item for item in claimed.resolved["destinations"] if item["id"] == claimed.resolved["model"]["destination"])
            exact = witness_binding(claimed.resolved, target, claimed.id, claimed.execution_fence, binding["tls_anchor_sha256"])
            assert scope.resolve(enrolled, exact) is not None
            assert scope.resolve(enrolled, exact | {"fence_sha256": "sha256:" + "0" * 64}) is None
            assert scope.resolve(enrollment(binding, "different-worker"), exact) is None
            platform.inhibit(claimed.grant_id, "fixture revokes authority")
            assert scope.resolve(enrolled, exact) is None
            assert peer.calls == ["catalog", "chat"]
    finally:
        platform.db.engine.dispose()


def test_actual_unix_host_privilege_boundary(host, tmp_path):
    from sovite.model_peer_host_ipc import UnixHostObserver, serve_connection
    _, _, observer, binding, _, _ = host
    path = str(tmp_path / "host.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(path)
        listener.listen()
        for allowed, expected in ((os.getuid(), os.getuid()), (os.getuid() + 1, os.getuid()), (os.getuid(), os.getuid() + 1)):
            def serve():
                peer, _ = listener.accept()
                serve_connection(peer, observer, allowed)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                client = UnixHostObserver(path, expected)
                if allowed == expected == os.getuid():
                    result = client.observe(binding)
                    assert result["artifact_sha256"] == binding["artifact_sha256"]
                else:
                    with pytest.raises(WitnessUnavailable):
                        client.observe(binding)
            finally:
                thread.join(timeout=3)
            assert not thread.is_alive()


def test_matching_nonce_signed_stale_runtime_witness_is_refused(host, tmp_path):
    from sovite.model_peer_witness import _signed
    from fastapi import Request
    _, _, observer, binding, _, _ = host
    key = Ed25519PrivateKey.generate()
    owner = WitnessOwner(owner_id=SIGNER_ID, signing_key=key, enrollments=(enrollment(binding),), authorizer=FixtureAuthorization(), observer=observer)
    app = FastAPI()
    @app.post(PATH)
    async def stale(request: Request):
        reply = owner.observe(await request.json(), WITNESS_TOKEN)
        reply.pop("signature")
        reply["witness"]["observed_at"] = time.time() - 150
        reply["witness"]["expires_at"] = time.time() - 10
        return {**reply, "signature": key.sign(_signed(reply)).hex()}
    with tls_server(app, tmp_path, "stale-tls") as (origin, cert):
        with pytest.raises(WitnessUnavailable):
            asyncio.run(resolver(origin, cert, key).resolve(binding))


def test_actual_linux_process_mapping_requires_same_inode_and_read_only():
    import subprocess
    import sys
    import tempfile
    from sovite.model_peer_host import LocalHostProbe, file_identity, open_regular

    # Btrfs uses different device numbers for stat and /proc/maps. Test the
    # unprivileged exact-object proof on tmpfs where those devices agree.
    directory = tempfile.TemporaryDirectory(dir="/dev/shm", prefix="sovite-model-map-")
    model = Path(directory.name) / "sample.gguf"
    model.write_bytes(b"synthetic-model-mapping" * 1024)
    other = Path(directory.name) / "other.gguf"
    other.write_bytes(model.read_bytes())
    probe = LocalHostProbe()
    fd = open_regular(str(model))
    second = open_regular(str(other))
    try:
        identity, other_identity = file_identity(fd), file_identity(second)
        script = "import mmap,sys; f=open(sys.argv[1],sys.argv[2]); m=mmap.mmap(f.fileno(),0,access=int(sys.argv[3])); print('ready',flush=True); sys.stdin.read()"
        for mode, access in (("rb", "1"), ("r+b", "2")):
            child = subprocess.Popen([sys.executable, "-c", script, str(model), mode, access],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            try:
                assert child.stdout.readline().strip() == "ready"
                assert probe.process(child.pid)["pid"] == child.pid
                if mode == "rb":
                    assert probe.mapped_model(child.pid, identity)
                    with pytest.raises(WitnessUnavailable):
                        probe.mapped_model(child.pid, other_identity)
                    with open(f"/proc/{child.pid}/exe", "rb") as exe:
                        assert probe.executable_digest(child.pid) == "sha256:" + hashlib.file_digest(exe, "sha256").hexdigest()
                else:
                    with pytest.raises(WitnessUnavailable):
                        probe.mapped_model(child.pid, identity)
            finally:
                child.stdin.close()
                child.wait(timeout=5)
    finally:
        os.close(fd)
        os.close(second)
        directory.cleanup()
