"""Standalone unprivileged private witness listener for systemd deployment."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import ssl
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Request
from fastapi.responses import JSONResponse
import uvicorn

from .model_peer_host_ipc import UnixHostObserver
from .model_peer_scope import RemoteScopeAuthorizer
from .model_peer_witness import (Enrollment, MAX_DOCUMENT, WitnessOwner, _read, _reference,
                                 _token_hash, create_witness_app, decode, require)

CONFIG_SCHEMA = "sovite.operator-peer-witness-owner-launcher/v1"


def _address(value):
    require(type(value) is str)
    address = ipaddress.IPv4Address(value)
    require(str(address) == value and address.is_private and not address.is_unspecified and not address.is_multicast)
    return address


def _public_key(value):
    return value.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def server_config(config, credentials: Path):
    """Compose the closed owner service using systemd's credential directory."""
    require(type(config) is dict and set(config) == {"schema_version", "owner_id", "listen_host", "listen_port",
                                                    "allowed_client_cidr", "host_socket", "enrollment", "job_owner"}
            and config["schema_version"] == CONFIG_SCHEMA and _reference(config["owner_id"]))
    listen_host = _address(config["listen_host"])
    port = config["listen_port"]
    require(type(port) is int and 1024 <= port <= 65535)
    cidr = config["allowed_client_cidr"]
    require(type(cidr) is str and cidr.endswith("/32"))
    client_ip = str(_address(cidr.removesuffix("/32")))
    entry, job_owner = config["enrollment"], config["job_owner"]
    require(type(entry) is dict and set(entry) == {"client_id", "workload_id", "token_sha256", "scopes"}
            and type(entry["scopes"]) is list and type(job_owner) is dict
            and set(job_owner) == {"origin", "owner_id", "relay_token_sha256"})
    enrollment = Enrollment(entry["client_id"], entry["workload_id"], entry["token_sha256"], tuple(entry["scopes"]))
    require(credentials.is_absolute())
    def credential(name, maximum):
        return _read(str(credentials / name), maximum)
    token = credential("job-scope-token", 1024).decode("ascii").strip()
    require(len({_token_hash(token), enrollment.token_sha256, job_owner["relay_token_sha256"]}) == 3)
    signing_key = serialization.load_pem_private_key(credential("owner-signing.key", 8192), password=None)
    require(isinstance(signing_key, Ed25519PrivateKey))
    tls_certificate = x509.load_pem_x509_certificate(credential("tls.crt", 256 * 1024))
    relay_certificate_bytes = credential("relay-tls.crt", 256 * 1024)
    relay_certificate = x509.load_pem_x509_certificate(relay_certificate_bytes)
    require(listen_host in tls_certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress))
    require(len({_public_key(signing_key.public_key()), _public_key(tls_certificate.public_key()),
                 _public_key(relay_certificate.public_key())}) == 3)
    relay_pin = "sha256:" + hashlib.sha256(relay_certificate_bytes).hexdigest()
    require(all(scope["tls_anchor_sha256"] == relay_pin for scope in enrollment.scopes))
    authorizer = RemoteScopeAuthorizer(origin=job_owner["origin"], owner_id=job_owner["owner_id"],
                                       client_id=enrollment.client_id, workload_id=enrollment.workload_id,
                                       token=token, ca_pem=credential("job-owner-ca.pem", 256 * 1024),
                                       relay_token_sha256=job_owner["relay_token_sha256"])
    observer = UnixHostObserver(config["host_socket"], expected_uid=0)
    owner = WitnessOwner(owner_id=config["owner_id"], signing_key=signing_key, enrollments=(enrollment,),
                         authorizer=authorizer, observer=observer)
    app = create_witness_app(owner)

    @app.middleware("http")
    async def exact_source(request: Request, call_next):
        if request.client is None or request.client.host != client_ip:
            return JSONResponse({"code": "witness_unavailable"}, 403, headers={"Cache-Control": "no-store"})
        return await call_next(request)

    server = uvicorn.Config(app, host=str(listen_host), port=port,
                            ssl_certfile=str(credentials / "tls.crt"), ssl_keyfile=str(credentials / "tls.key"),
                            proxy_headers=False, access_log=False, server_header=False, log_level="warning",
                            limit_concurrency=8, timeout_keep_alive=5, timeout_graceful_shutdown=130)
    server.load()
    require(server.ssl is not None)
    server.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    return server


def main():
    try:
        require(len(sys.argv) == 2 and os.geteuid() != 0)
        config = decode(_read(sys.argv[1], MAX_DOCUMENT))
        server = server_config(config, Path(os.environ["CREDENTIALS_DIRECTORY"]))
    except Exception:
        raise SystemExit("operator peer witness listener configuration unavailable") from None
    uvicorn.Server(server).run()


if __name__ == "__main__":
    main()
