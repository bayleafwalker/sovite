"""Standalone witness listener composition with real TLS and exact source gate."""
from contextlib import contextmanager
from dataclasses import replace
import asyncio
import hashlib
import shutil
import socket
import ssl
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
import httpx
import pytest
import uvicorn

from sovite.model_peer_host import HostModelObserver
from sovite.model_peer_scope import PATH as SCOPE_PATH, REPLY_SCHEMA as SCOPE_REPLY
from sovite.model_peer_witness import AUTH_SCHEMA, PATH, WitnessUnavailable, checksum, static_scope
from sovite.model_peer_witness_owner import CONFIG_SCHEMA, server_config
from test_operator_peer_identity import peer, certificate, TOKEN  # noqa: F401
from test_operator_peer_witness import host, tls_server, resolver, CLIENT_ID, SIGNER_ID, WITNESS_TOKEN  # noqa: F401

SCOPE_TOKEN = "synthetic-independent-owner-scope-token-00000000"
OWNER_ID = "synthetic-job-owner"
WORKLOAD = "fixture-worker"


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


@pytest.fixture
def owner_inputs(host, tmp_path):
    profile, _, observer, binding, _, _ = host
    credentials = tmp_path / "witness-creds"
    credentials.mkdir()
    cert, key = certificate(tmp_path, "witness-listener")
    shutil.copyfile(cert, credentials / "tls.crt")
    shutil.copyfile(key, credentials / "tls.key")
    shutil.copyfile(profile.relay_certificate, credentials / "relay-tls.crt")
    shutil.copyfile(cert, credentials / "job-owner-ca.pem")
    signing = Ed25519PrivateKey.generate()
    (credentials / "owner-signing.key").write_bytes(signing.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (credentials / "job-scope-token").write_text(SCOPE_TOKEN)
    config = {"schema_version": CONFIG_SCHEMA, "owner_id": SIGNER_ID,
              "listen_host": "127.0.0.1", "listen_port": 8443, "allowed_client_cidr": "127.0.0.1/32",
              "host_socket": str(tmp_path / "host.sock"),
              "enrollment": {"client_id": CLIENT_ID, "workload_id": WORKLOAD,
                             "token_sha256": token_hash(WITNESS_TOKEN), "scopes": [static_scope(binding)]},
              "job_owner": {"origin": "https://127.0.0.1:9443", "owner_id": OWNER_ID,
                            "relay_token_sha256": token_hash(TOKEN)}}
    return config, credentials, signing, observer, binding


@contextmanager
def running_server(config):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"https://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(.025)
            assert server.started
            yield origin
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


def test_exact_relay_kernel_and_invocation_paths_are_independently_pinned(host):
    profile, probe, _, binding, _, _ = host
    new_profile = replace(profile, relay_kernel_executable=profile.relay_executable + ".kernel")
    probe.relay_state["exe"] = new_profile.relay_kernel_executable
    observer = HostModelObserver(new_profile, probe)
    assert observer.observe(binding)["artifact_sha256"] == profile.artifact_sha256
    probe.relay_state["argv"][0] = new_profile.relay_kernel_executable
    with pytest.raises(WitnessUnavailable):
        observer.observe(binding)
    probe.relay_state["argv"][0] = profile.relay_executable
    probe.relay_state["exe"] = profile.relay_executable
    with pytest.raises(WitnessUnavailable):
        observer.observe(binding)


def test_launched_owner_uses_real_tls_scope_and_exact_source(owner_inputs, tmp_path, monkeypatch):
    config, credentials, signing, observer, binding = owner_inputs
    scope_app = FastAPI()
    reads = []

    @scope_app.post(SCOPE_PATH)
    async def current(request: Request):
        assert request.headers["authorization"] == "Bearer " + SCOPE_TOKEN
        body = await request.json()
        assert body["binding"] == binding and body["client_id"] == CLIENT_ID and body["workload_id"] == WORKLOAD
        reads.append(body["nonce"])
        now = time.time()
        return {"schema_version": SCOPE_REPLY, "owner_id": OWNER_ID, "client_id": CLIENT_ID, "workload_id": WORKLOAD,
                "nonce": body["nonce"], "request_digest": checksum(body),
                "authorization": {"schema_version": AUTH_SCHEMA, "client_id": CLIENT_ID,
                                  "binding_digest": checksum(binding), "observed_at": now, "expires_at": now + 60}}

    def fixture_observer(path, expected_uid):
        assert path == config["host_socket"] and expected_uid == 0
        return observer

    monkeypatch.setattr("sovite.model_peer_witness_owner.UnixHostObserver", fixture_observer)
    with tls_server(scope_app, tmp_path, "job-owner-tls") as (scope_origin, scope_cert):
        config["job_owner"]["origin"] = scope_origin
        shutil.copyfile(scope_cert, credentials / "job-owner-ca.pem")
        server = server_config(config, credentials)
        assert not server.proxy_headers and server.ssl.minimum_version == ssl.TLSVersion.TLSv1_3
        with running_server(server) as origin:
            client = resolver(origin, credentials / "tls.crt", signing)
            witness = asyncio.run(client.resolve(binding))
            assert witness["owner_id"] == SIGNER_ID and witness["binding"] == binding
            assert len(reads) == 2 and reads[0] != reads[1]
            # The actual peer address wins even when the caller spoofs headers.
            transport = httpx.HTTPTransport(verify=client.context, local_address="127.0.0.2")
            with httpx.Client(transport=transport, trust_env=False) as wrong_source:
                reply = wrong_source.post(origin + PATH, json={}, headers={"X-Forwarded-For": "127.0.0.1",
                                         "Authorization": "Bearer " + WITNESS_TOKEN})
                assert reply.status_code == 403 and reply.json() == {"code": "witness_unavailable"}
            assert len(reads) == 2
            old_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            old_tls.load_verify_locations(cafile=str(credentials / "tls.crt"))
            old_tls.maximum_version = ssl.TLSVersion.TLSv1_2
            with httpx.Client(verify=old_tls, trust_env=False) as client_tls12:
                with pytest.raises(httpx.TransportError):
                    client_tls12.post(origin + PATH, json={})


@pytest.mark.parametrize("drift", ["scope-token", "relay-cert", "relay-pin", "cidr", "tls-san", "extra"])
def test_launcher_refuses_shared_or_out_of_scope_configuration(owner_inputs, drift):
    config, credentials, _, _, _ = owner_inputs
    if drift == "scope-token":
        (credentials / "job-scope-token").write_text(WITNESS_TOKEN)
    elif drift == "relay-cert":
        shutil.copyfile(credentials / "tls.crt", credentials / "relay-tls.crt")
    elif drift == "relay-pin":
        config["enrollment"]["scopes"][0]["tls_anchor_sha256"] = "sha256:" + "0" * 64
    elif drift == "cidr":
        config["allowed_client_cidr"] = "127.0.0.0/24"
    elif drift == "tls-san":
        config["listen_host"] = "127.0.0.2"
    else:
        config["unexpected"] = True
    with pytest.raises(WitnessUnavailable):
        server_config(config, credentials)
