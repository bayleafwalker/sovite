"""Private operator-peer model identity claims and independent runtime witnesses.

The workstation relay publishes configured identity. Enforced execution also
requires an independently authenticated owner observation; the relay cannot
attest its own configuration or the bytes used by its upstream model engine.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Protocol
from urllib.parse import urlsplit

from .flow import destination_boundary

PROTOCOL = "operator-peer"
PEER_ASSURANCE = "operator-configured"
OWNER_ASSURANCE = "owner-attested-runtime"
WITNESS_SCHEMA = "sovite.operator-peer-witness/v1"
WITNESS_SECONDS = 120
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}")


class PeerIdentityError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class OperatorPeerWitnessResolver(Protocol):
    """Trusted independent owner adapter, never a request-supplied claim.

    Resolve from authenticated owner observations of the running engine,
    exact read-only artifact bytes, alias/relay binding and monotonic runtime
    epoch. A relay catalog/header or Git declaration alone cannot implement
    this capability. Return None if the exact current binding is unavailable.
    """
    async def resolve(self, binding: dict) -> dict | None: ...


def _reference(value):
    return type(value) is str and REFERENCE.fullmatch(value) is not None


def _digest(value):
    return type(value) is str and DIGEST.fullmatch(value) is not None


def _model_id(value):
    return (type(value) is str and 0 < len(value) <= 512 and value.isprintable()
            and value == value.strip())


def peer_urls(model: dict, destination: dict) -> tuple[str, str]:
    """Require literal HTTPS /v1 and its same-origin fixed catalog/chat routes."""
    try:
        endpoint = model["endpoint"]
        parsed = urlsplit(endpoint)
        host, port = parsed.hostname, parsed.port
        if not host or port == 0:
            raise ValueError
        if ":" in host:
            # Canonical bracketed IPv6; scoped zone identifiers are not hosts
            # whose DNS identity can be enrolled in this protocol.
            if "%" in host or str(ipaddress.IPv6Address(host)) != host:
                raise ValueError
            authority = f"[{host}]"
        else:
            if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
                raise ValueError
            authority = host
        if port is not None:
            authority += f":{port}"
        if (endpoint != f"https://{authority}/v1" or model.get("adapter") != "openai-compatible"
                or model.get("wire_api") != "chat" or model.get("identity_protocol") != PROTOCOL
                or not _model_id(model.get("model")) or not _digest(model.get("digest"))
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", model.get("tls_trust", ""))
                or not re.fullmatch(r"[A-Z][A-Z0-9_]{1,95}", model.get("api_key_env", ""))
                or "connection" in model or "identity" in model
                or model.get("identity_endpoint", endpoint + "/models") != endpoint + "/models"):
            raise ValueError
        if (destination.get("id") != model.get("destination")
                or destination.get("kind") not in {"local", "private"}
                or destination_boundary(destination) != "private"
                or destination.get("trust_tier", "operator-owned") != "operator-owned"
                or type(destination.get("allowed_hosts")) is not list
                or host not in destination["allowed_hosts"]):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise PeerIdentityError("model_identity_protocol_unsupported") from None
    return endpoint + "/models", endpoint + "/chat/completions"


def catalog_identity(model: dict, publication: dict) -> dict:
    data = publication.get("data") if type(publication) is dict else None
    if (type(data) is not list or len(data) > 256 or publication.get("object") != "list"
            or any(type(row) is not dict or not _model_id(row.get("id")) or row.get("object") != "model" for row in data)):
        raise PeerIdentityError("model_protocol_error")
    by_id = {row["id"]: row for row in data}
    if len(by_id) != len(data):
        raise PeerIdentityError("model_identity_mismatch")
    row = by_id.get(model["model"])
    if row is None:
        raise PeerIdentityError("model_identity_missing")
    if (row.get("artifact_sha256") != model["digest"].removeprefix("sha256:")
            or row.get("identity_assurance") != PEER_ASSURANCE):
        raise PeerIdentityError("model_identity_mismatch")
    return {"status": PEER_ASSURANCE, "model": model["model"], "digest": model["digest"],
            "peer_assurance": PEER_ASSURANCE, "immutable_weights_verified": False}


def witness_binding(recipe: dict, destination: dict, job_id: str, fence: str | None, pin: str) -> dict:
    """The trusted resolver receives the exact owner-authorized worker scope."""
    try:
        model, grant = recipe["model"], recipe["grant"]
        binding = {"job_id": job_id, "generation": recipe["generation"], "grant_id": grant["id"],
                   "input_class": recipe["input_class"], "grant_input_class": grant["input_class"],
                   "context_class": grant["output_class"], "compute_id": recipe["compute"]["id"],
                   "destination_id": destination["id"], "destination_clearance": destination["clearance"],
                   "model_id": model["id"], "model": model["model"], "endpoint": model["endpoint"],
                   "artifact_sha256": model["digest"].removeprefix("sha256:"), "tls_anchor_sha256": pin}
        ids = ("job_id", "grant_id", "input_class", "grant_input_class", "context_class", "compute_id",
               "destination_id", "destination_clearance", "model_id")
        if (not all(_reference(binding[key]) for key in ids) or len(job_id) > 64
                or not _digest(binding["generation"]) or not _digest(pin)
                or type(fence) is not str or re.fullmatch(r"[a-f0-9]{32}", fence) is None):
            raise ValueError
        return {**binding, "fence_sha256": "sha256:" + hashlib.sha256(fence.encode()).hexdigest()}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise PeerIdentityError("model_identity_unpinned") from None


def witness_identity(binding: dict, witness, now: float) -> dict:
    if witness is None:
        raise PeerIdentityError("model_identity_unpinned")
    fields = {"schema_version", "binding", "assurance", "owner_id", "runtime_id", "runtime_epoch",
              "runtime_image_digest", "runtime_config_digest", "artifact_sha256", "read_only_model_mount",
              "observed_at", "expires_at", "evidence_sha256"}
    if (type(witness) is not dict or set(witness) != fields or witness["schema_version"] != WITNESS_SCHEMA
            or witness["binding"] != binding or witness["assurance"] != OWNER_ASSURANCE
            or not all(_reference(witness[k]) for k in ("owner_id", "runtime_id", "runtime_epoch"))
            or not all(_digest(witness[k]) for k in ("runtime_image_digest", "runtime_config_digest", "evidence_sha256"))
            or witness["artifact_sha256"] != binding["artifact_sha256"] or witness["read_only_model_mount"] is not True
            or any(type(witness[k]) not in (int, float) or not 0 < witness[k] <= 253402300799 for k in ("observed_at", "expires_at"))
            or not witness["observed_at"] <= now < witness["expires_at"]
            or not 0 < witness["expires_at"] - witness["observed_at"] <= WITNESS_SECONDS):
        raise PeerIdentityError("model_identity_mismatch")
    return {k: witness[k] for k in fields - {"schema_version", "binding", "assurance", "artifact_sha256", "read_only_model_mount"}}


def same_runtime(first: dict, second: dict) -> bool:
    return all(first[key] == second[key] for key in ("owner_id", "runtime_id", "runtime_epoch", "runtime_image_digest", "runtime_config_digest"))
