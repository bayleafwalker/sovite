"""Independent, bounded producer of complete owner route evidence snapshots."""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, fields
import json
import os
from pathlib import Path
import stat
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .db import canonical, digest
from .dispatch_coordinator import OwnerOccurrenceProof, OwnerRunProof, exact_evidence
from .owner_route_evidence import (
    SCHEMA, RouteEvidenceEnrollment, _candidate, _id, _sha, _time, route_evidence_scope,
)
from .policy import PolicyError, authorize_job, bundle_generation, load_bundle, validate_bundle
from .route_policy import known_billing_basis
from .service import PlatformError

FACT_SCHEMA = "sovite.route-fact/v1"
ENROLLMENT_SCHEMA = "sovite.route-attestor-enrollment/v1"
REQUEST_SCHEMA = "sovite.route-attestation-request/v1"
ROLES = ("qualification", "entitlement", "pricing")
ROUTE_FIELDS = {"grant_id", "model_id", "provider_model", "model_adapter", "model_family",
                "model_class", "harness_id", "harness_capabilities", "provider", "release"}
FACT_FIELDS = {"schema", "installation_id", "issuer_id", "role", "scope_digest", "generation",
               "observed_at", "expires_at", "route", "fact"}
MAX_FACTS = 768
MAX_FACT_BYTES = 16 * 1024
MAX_REQUEST_BYTES = 8 * 1024 * 1024


class AttestationError(ValueError):
    """Invalid producer input or installed authority. No snapshot was issued."""


@dataclass(frozen=True)
class RouteFactIssuer:
    """Installed public authority for one fact role within the attestor scope."""
    issuer_id: str
    role: str
    public_key: Ed25519PublicKey
    principal_id: str
    workspace_id: str
    repository_id: str
    grant_ids: tuple[str, ...]
    not_before: float
    expires_at: float
    max_ttl_seconds: int = 300


def _closed(value, keys):
    return type(value) is dict and set(value) == keys


def _scope(value):
    return value.principal_id, value.workspace_id, value.repository_id


def _grants_valid(value):
    return (type(value) is tuple and 1 <= len(value) <= 256
            and all(_id(grant) for grant in value) and len(set(value)) == len(value))


def _ttl_valid(value):
    return type(value) is int and 1 <= value <= 3600


def _raw_key(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _signed(private_key, payload):
    return {"payload": payload, "signature": base64.b64encode(private_key.sign(canonical(payload))).decode("ascii")}


def _fact_deadline(role, fact, observed_at, expires_at, now):
    """Validate a positive fact and return its effective deadline."""
    if role == "qualification":
        if not _closed(fact, {"qualified", "evidence_ref"}) or fact["qualified"] is not True:
            return None
    elif role == "entitlement":
        if (not _closed(fact, {"account_entitled", "model_available", "evidence_ref"})
                or fact["account_entitled"] is not True or fact["model_available"] is not True):
            return None
    else:
        if (not _closed(fact, {"billing_basis", "hold_amount", "evidence_ref", "offer"})
                or not known_billing_basis(fact["billing_basis"]) or type(fact["hold_amount"]) is not str):
            return None
        offer = fact["offer"]
        if offer is not None:
            if (not _closed(offer, {"kind", "reduction_percent", "provenance", "billing_basis",
                                    "observed_at", "expires_at"})
                    or offer["kind"] != "unit_cost_reduction"
                    or type(offer["reduction_percent"]) is not int or not 1 <= offer["reduction_percent"] <= 100
                    or not _sha(offer["provenance"]) or offer["billing_basis"] != fact["billing_basis"]
                    or not _time(offer["observed_at"]) or not _time(offer["expires_at"])
                    or not offer["observed_at"] <= observed_at <= now < offer["expires_at"]):
                return None
            expires_at = min(expires_at, offer["expires_at"])
    return expires_at if _sha(fact["evidence_ref"]) else None


class RouteEvidenceAttestor:
    """Verify three independent source receipts per grant and sign exact snapshots.

    Construct only in an independent owner process with an explicitly installed
    enrollment and independently managed key. The receiving owner store still
    authenticates the live occurrence/run and checks current policy and fences.
    """

    def __init__(self, *, installation_id, enrollment, private_key, fact_issuers, clock=time.time):
        if (not _id(installation_id) or not isinstance(enrollment, RouteEvidenceEnrollment)
                or not isinstance(private_key, Ed25519PrivateKey)
                or not isinstance(enrollment.public_key, Ed25519PublicKey)
                or _raw_key(private_key.public_key()) != _raw_key(enrollment.public_key)
                or not all(_id(value) for value in (enrollment.issuer_id, *_scope(enrollment)))
                or not _grants_valid(enrollment.grant_ids) or not _ttl_valid(enrollment.max_ttl_seconds)
                or type(fact_issuers) not in (tuple, list) or not 1 <= len(fact_issuers) <= 256):
            raise AttestationError("Invalid installed attestor enrollment")
        issuers, keys = {}, {_raw_key(enrollment.public_key)}
        for issuer in fact_issuers:
            if (not isinstance(issuer, RouteFactIssuer) or not _id(issuer.issuer_id)
                    or issuer.issuer_id == enrollment.issuer_id or issuer.issuer_id in issuers
                    or issuer.role not in ROLES or not isinstance(issuer.public_key, Ed25519PublicKey)
                    or _raw_key(issuer.public_key) in keys
                    or _scope(issuer) != _scope(enrollment) or not _grants_valid(issuer.grant_ids)
                    or not set(issuer.grant_ids) <= set(enrollment.grant_ids)
                    or not _time(issuer.not_before) or not _time(issuer.expires_at)
                    or issuer.not_before >= issuer.expires_at or not _ttl_valid(issuer.max_ttl_seconds)):
                raise AttestationError("Invalid or ambiguous installed fact issuer")
            issuers[issuer.issuer_id] = issuer
            keys.add(_raw_key(issuer.public_key))
        if {issuer.role for issuer in issuers.values()} != set(ROLES):
            raise AttestationError("All three independent fact issuer roles must be enrolled")
        self.installation_id = installation_id
        self.enrollment = enrollment
        self._private_key = private_key
        self._issuers = issuers
        self._clock = clock

    def _verify_fact(self, envelope, role, grant_id, scope, generation, now):
        if not _closed(envelope, {"payload", "signature"}):
            return None
        payload, signature = envelope["payload"], envelope["signature"]
        if (not _closed(payload, FACT_FIELDS) or payload["schema"] != FACT_SCHEMA
                or payload["role"] != role or payload["installation_id"] != self.installation_id
                or payload["scope_digest"] != scope or payload["generation"] != generation
                or not _id(payload["issuer_id"]) or not _closed(payload["route"], ROUTE_FIELDS)
                or payload["route"]["grant_id"] != grant_id
                or type(signature) is not str or len(signature) != 88):
            return None
        issuer = self._issuers.get(payload["issuer_id"])
        observed_at, expires_at = payload["observed_at"], payload["expires_at"]
        if (issuer is None or issuer.role != role or grant_id not in issuer.grant_ids
                or not _time(observed_at) or not _time(expires_at)
                or not issuer.not_before <= observed_at <= now < min(expires_at, issuer.expires_at)
                or not 0 < expires_at - observed_at <= issuer.max_ttl_seconds):
            return None
        try:
            issuer.public_key.verify(base64.b64decode(signature, validate=True), canonical(payload))
        except (ValueError, TypeError, InvalidSignature):
            return None
        deadline = _fact_deadline(role, payload["fact"], observed_at, min(expires_at, issuer.expires_at), now)
        if deadline is None:
            return None
        return payload, deadline, "sha256:" + digest(envelope)

    def attest(self, *, proof, input_class, bundle, revision, facts, selected_grant_id=None):
        """Return one signed complete snapshot; absent/conflicting facts omit grants."""
        now = self._clock()
        try:
            scope = route_evidence_scope(proof, input_class)
            bundle = validate_bundle(bundle)
        except (PlatformError, PolicyError):
            raise AttestationError("Invalid occurrence or reviewed bundle") from None
        if (_scope(proof) != _scope(self.enrollment) or bundle_generation(bundle) != proof.generation
                or not _time(now) or type(revision) is not int or not 1 <= revision < 2**63
                or type(facts) is not list or len(facts) > MAX_FACTS):
            raise AttestationError("Invalid snapshot scope, revision or bounded input")
        if isinstance(proof, OwnerRunProof):
            if selected_grant_id not in self.enrollment.grant_ids:
                raise AttestationError("A run snapshot requires its exact admitted grant")
            grants = (selected_grant_id,)
        else:
            if selected_grant_id is not None:
                raise AttestationError("Occurrence snapshots cover the complete enrollment")
            grants = self.enrollment.grant_ids

        grouped = {}
        for envelope in facts:
            try:
                encoded = canonical(envelope)
                if len(encoded) > MAX_FACT_BYTES:
                    raise AttestationError("Fact exceeds the bounded size")
                envelope = json.loads(encoded)
            except (TypeError, ValueError, RecursionError):
                raise AttestationError("Invalid bounded fact input") from None
            payload = envelope.get("payload") if type(envelope) is dict else None
            route = payload.get("route") if type(payload) is dict else None
            grant = route.get("grant_id") if type(route) is dict else None
            role = payload.get("role") if type(payload) is dict else None
            if _id(grant) and grant in grants and role in ROLES:
                grouped.setdefault((grant, role), []).append(envelope)

        candidates = []
        expires_at = now + self.enrollment.max_ttl_seconds
        for grant in sorted(grants):
            slots = [grouped.get((grant, role), []) for role in ROLES]
            if any(len(slot) != 1 for slot in slots):
                continue
            verified = [self._verify_fact(slot[0], role, grant, scope, proof.generation, now)
                        for role, slot in zip(ROLES, slots)]
            if any(value is None for value in verified):
                continue
            qualification, entitlement, pricing = verified
            route = qualification[0]["route"]
            if any(canonical(value[0]["route"]) != canonical(route) for value in verified[1:]):
                continue
            quote = pricing[0]["fact"]
            candidate = {**route, "generation": proof.generation, "qualified": True, "account_entitled": True,
                         "qualification_expires_at": qualification[1], "observed_at": now,
                         "expires_at": min(now + self.enrollment.max_ttl_seconds, *(value[1] for value in verified)),
                         "billing_basis": quote["billing_basis"], "hold_amount": quote["hold_amount"],
                         "references": {role: value[2] for role, value in zip(ROLES, verified)}}
            try:
                evidence = _candidate(candidate, now)
                recipe = authorize_job(bundle, grant, proof.principal_id, input_class,
                                       is_operator=(proof.is_operator if isinstance(proof, OwnerOccurrenceProof)
                                                    else proof.principal_id == "operator"))
            except (PlatformError, PolicyError, TypeError, ValueError):
                continue
            if not exact_evidence(evidence, recipe, proof.generation, now):
                continue
            expires_at = min(expires_at, candidate["expires_at"])
            candidates.append(candidate)
        # The owner's reader requires every candidate to remain valid throughout
        # the snapshot. A complete snapshot expires at the earliest fact deadline.
        for candidate in candidates:
            candidate["expires_at"] = expires_at
        payload = {"schema": SCHEMA, "installation_id": self.installation_id,
                   "issuer_id": self.enrollment.issuer_id, "scope_digest": scope, "generation": proof.generation,
                   "revision": revision, "observed_at": now, "expires_at": expires_at, "candidates": candidates}
        if len(canonical(payload)) > 512 * 1024:
            raise AttestationError("Snapshot exceeds the owner store bound")
        return _signed(self._private_key, payload)


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise AttestationError("Duplicate JSON field")
        value[key] = item
    return value


def _json_file(path, limit):
    with open(path, "rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise AttestationError("Input file exceeds the bound")
    return json.loads(raw, object_pairs_hook=_unique_pairs)


def _private_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise AttestationError("The private key must be an owner-only regular file")
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise AttestationError("Private key exceeds the bound")
    return serialization.load_pem_private_key(raw, password=None)


def _enrollment(data, private_key):
    if (not _closed(data, {"schema", "installation_id", "attestor", "fact_issuers"})
            or data["schema"] != ENROLLMENT_SCHEMA or type(data["fact_issuers"]) is not list
            or len(data["fact_issuers"]) > 256):
        raise AttestationError("Invalid enrollment file")
    def entry(value, cls):
        keys = {field.name for field in fields(cls)}
        if not _closed(value, keys) or type(value["grant_ids"]) is not list or type(value["public_key"]) is not str:
            raise AttestationError("Invalid installed issuer entry")
        return cls(**{**value, "grant_ids": tuple(value["grant_ids"]),
                      "public_key": serialization.load_pem_public_key(value["public_key"].encode("ascii"))})
    return RouteEvidenceAttestor(installation_id=data["installation_id"], private_key=private_key,
                                 enrollment=entry(data["attestor"], RouteEvidenceEnrollment),
                                 fact_issuers=[entry(value, RouteFactIssuer) for value in data["fact_issuers"]])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Independent owner route evidence attestor")
    parser.add_argument("--enrollment", required=True, type=Path)
    parser.add_argument("--private-key", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--request", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        attestor = _enrollment(_json_file(args.enrollment, 512 * 1024), _private_file(args.private_key))
        request = _json_file(args.request, MAX_REQUEST_BYTES)
        if (not _closed(request, {"schema", "proof_kind", "proof", "input_class", "revision", "facts",
                                  "selected_grant_id"}) or request["schema"] != REQUEST_SCHEMA
                or request["proof_kind"] not in ("occurrence", "run")):
            raise AttestationError("Invalid attestation request")
        cls = OwnerOccurrenceProof if request["proof_kind"] == "occurrence" else OwnerRunProof
        if not _closed(request["proof"], {field.name for field in fields(cls)}):
            raise AttestationError("Invalid owner proof shape")
        bundle, _ = load_bundle(args.bundle)
        envelope = attestor.attest(proof=cls(**request["proof"]), input_class=request["input_class"],
                                   bundle=bundle, revision=request["revision"], facts=request["facts"],
                                   selected_grant_id=request["selected_grant_id"])
        encoded = canonical(envelope)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
    except (OSError, ValueError, TypeError, PlatformError, RecursionError):
        parser.exit(1, "Route evidence attestation failed; no snapshot should be published.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
