import base64
import copy
from dataclasses import asdict, replace
import json
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import yaml

from sovite.db import canonical, digest
from sovite.dispatch_coordinator import DispatchUncertain
from sovite.owner_route_evidence import route_evidence_scope
from sovite.route_evidence_attestor import (
    AttestationError, ENROLLMENT_SCHEMA, FACT_SCHEMA, REQUEST_SCHEMA, ROLES, ROUTE_FIELDS,
    RouteEvidenceAttestor, RouteFactIssuer, main,
)
from sovite.service import PlatformError
from test_dispatch_coordinator import TASK, _run_proof
from test_operator_recipes import installed
from test_owner_route_evidence import owner_store, publish, resolve


def _sign(key, payload):
    return {"payload": payload, "signature": base64.b64encode(key.sign(canonical(payload))).decode()}


@pytest.fixture
def producer(owner_store):
    platform, _, owner, private, entry, values, _ = owner_store
    now = time.time()
    keys = {role: Ed25519PrivateKey.generate() for role in ROLES}
    issuers = [RouteFactIssuer(role + "-authority", role, keys[role].public_key(),
                               entry.principal_id, entry.workspace_id, entry.repository_id,
                               entry.grant_ids, now - 60, now + 600, 300) for role in ROLES]
    attestor = RouteEvidenceAttestor(installation_id=platform.settings.installation_id,
                                     enrollment=entry, private_key=private, fact_issuers=issuers)
    with platform.db.sessions() as session:
        bundle, _ = platform.active(session)
    facts = []
    for value in values.values():
        raw = json.loads(canonical(asdict(value)))
        route = {key: raw[key] for key in ROUTE_FIELDS}
        for role, fact in {
            "qualification": {"qualified": True},
            "entitlement": {"account_entitled": True, "model_available": True},
            "pricing": {"billing_basis": value.billing_basis, "hold_amount": value.hold_amount, "offer": None},
        }.items():
            fact["evidence_ref"] = "sha256:" + digest({"synthetic": role, "grant": value.grant_id})
            payload = {"schema": FACT_SCHEMA, "installation_id": platform.settings.installation_id,
                       "role": role, "issuer_id": role + "-authority",
                       "scope_digest": route_evidence_scope(owner.occurrence, owner.occurrence.input_class),
                       "generation": owner.occurrence.generation, "observed_at": now - 1,
                       "expires_at": now + 90, "route": route.copy(), "fact": fact}
            facts.append(_sign(keys[role], payload))
    return attestor, bundle, facts, keys, issuers


def attest(owner_store, producer, *, facts=None, revision=1, proof=None, selected_grant_id=None, bundle=None):
    _, _, owner, _, _, _, _ = owner_store
    attestor, original, all_facts, _, _ = producer
    return attestor.attest(proof=proof or owner.occurrence, input_class=owner.occurrence.input_class,
                           bundle=original if bundle is None else bundle, revision=revision,
                           facts=all_facts if facts is None else facts, selected_grant_id=selected_grant_id)


def test_independent_signed_facts_drive_actual_owner_store_and_latest_coordinator(owner_store, producer):
    _, coordinator, owner, _, _, _, _ = owner_store
    _, _, facts, _, _ = producer
    envelope = attest(owner_store, producer)
    assert publish(owner_store, envelope) == 1
    assert publish(owner_store, envelope) == 1
    candidates = envelope["payload"]["candidates"]
    assert len(candidates) == 2
    for candidate in candidates:
        assert candidate["references"] == {fact["payload"]["role"]: "sha256:" + digest(fact) for fact in facts
                                          if fact["payload"]["route"]["grant_id"] == candidate["grant_id"]}
    assert TASK not in repr(envelope) and owner.occurrence.lease_id not in repr(envelope)
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.grant_id == "change-assessment"
    proof = _run_proof(coordinator, owner, job)
    assert coordinator.dispatch(job.id, proof) == {"job_id": job.id, "status": "completed"}
    assert len(coordinator.budget.calls) == len(coordinator.budget.mark_calls) == coordinator.worker.calls == 1


@pytest.mark.parametrize("defect", [
    "missing", "duplicate", "tampered", "bad_signature", "wrong_scope", "wrong_generation", "wrong_role",
    "wrong_issuer", "unqualified", "not_entitled", "unavailable", "stale", "future", "over_ttl",
    "wrong_model", "wrong_harness", "disagree_family", "invalid_release", "unknown_billing", "invalid_amount",
    "expired_offer", "wrong_offer_basis", "extra_field",
])
def test_bad_facts_omit_candidate_in_complete_snapshot(owner_store, producer, defect):
    _, _, facts, keys, _ = producer
    initial = attest(owner_store, producer)
    assert publish(owner_store, initial) == 1
    target = "change-assessment"
    facts = copy.deepcopy(facts)
    candidates = [i for i, fact in enumerate(facts) if fact["payload"]["route"]["grant_id"] == target]
    indices = {facts[index]["payload"]["role"]: index for index in candidates}
    selected = "entitlement" if defect in {"not_entitled", "unavailable"} else "pricing" if defect in {
        "unknown_billing", "invalid_amount", "expired_offer", "wrong_offer_basis"} else "qualification"
    index = indices[selected]
    payload = facts[index]["payload"]
    now = time.time()
    if defect == "missing":
        facts.pop(index)
    elif defect == "duplicate":
        facts.append(copy.deepcopy(facts[index]))
    elif defect == "tampered":
        payload["route"]["model_class"] = "other-class"
    elif defect == "bad_signature":
        facts[index]["signature"] = base64.b64encode(b"x" * 64).decode()
    else:
        if defect == "wrong_scope":
            payload["scope_digest"] = "sha256:" + "f" * 64
        elif defect == "wrong_generation":
            payload["generation"] = "sha256:" + "f" * 64
        elif defect == "wrong_role":
            payload["role"] = "entitlement"
        elif defect == "wrong_issuer":
            payload["issuer_id"] = "entitlement-authority"
        elif defect == "unqualified":
            payload["fact"]["qualified"] = False
        elif defect == "not_entitled":
            payload["fact"]["account_entitled"] = False
        elif defect == "unavailable":
            payload["fact"]["model_available"] = False
        elif defect == "stale":
            payload["expires_at"] = now - 0.1
        elif defect == "future":
            payload["observed_at"] = now + 1
        elif defect == "over_ttl":
            payload["expires_at"] = now + 301
        elif defect in {"wrong_model", "wrong_harness", "invalid_release"}:
            for i in candidates:
                p = facts[i]["payload"]
                field, value = {"wrong_model": ("provider_model", "wrong-model"),
                                "wrong_harness": ("harness_id", "wrong-harness"),
                                "invalid_release": ("release", "v2")}[defect]
                p["route"][field] = value
                facts[i] = _sign(keys[p["role"]], p)
        elif defect == "disagree_family":
            payload["route"]["model_family"] = "other-family"
        elif defect == "unknown_billing":
            payload["fact"]["billing_basis"] = "unknown"
        elif defect == "invalid_amount":
            payload["fact"]["hold_amount"] = "1e2"
        elif defect in {"expired_offer", "wrong_offer_basis"}:
            payload["fact"]["offer"] = {"kind": "unit_cost_reduction", "reduction_percent": 50,
                "billing_basis": "other" if defect == "wrong_offer_basis" else payload["fact"]["billing_basis"],
                "provenance": "sha256:" + "a" * 64, "observed_at": now - 4,
                "expires_at": now - 1 if defect == "expired_offer" else now + 10}
        elif defect == "extra_field":
            payload["fact"]["unknown"] = True
        facts[index] = _sign(keys[selected], payload)
    replacement = attest(owner_store, producer, revision=2, facts=facts)
    assert publish(owner_store, replacement) == 2
    assert resolve(owner_store, target) is None
    assert resolve(owner_store, "incident-forensics") is not None
    assert not owner_store[1].budget.calls


def test_exact_offer_quote_and_expiry_reach_owner_and_run_refresh(owner_store, producer):
    _, coordinator, owner, _, _, _, _ = owner_store
    _, _, facts, keys, _ = producer
    facts = copy.deepcopy(facts)
    now = time.time()
    offer_end = now + 15
    for index, envelope in enumerate(facts):
        payload = envelope["payload"]
        if payload["role"] == "pricing" and payload["route"]["grant_id"] == "change-assessment":
            payload["fact"]["hold_amount"] = "0.731"
            payload["fact"]["offer"] = {"kind": "unit_cost_reduction", "reduction_percent": 50,
                "billing_basis": payload["fact"]["billing_basis"], "provenance": "sha256:" + "a" * 64,
                "observed_at": now - 3, "expires_at": offer_end}
            facts[index] = _sign(keys["pricing"], payload)
    envelope = attest(owner_store, producer, facts=facts)
    assert envelope["payload"]["expires_at"] == offer_end
    assert all(c["expires_at"] == offer_end for c in envelope["payload"]["candidates"])
    assert publish(owner_store, envelope) == 1
    assert resolve(owner_store, "change-assessment").hold_amount == "0.731"
    job = coordinator.admit(owner.occurrence, TASK)
    proof = _run_proof(coordinator, owner, job)
    with pytest.raises(AttestationError):
        attest(owner_store, producer, proof=proof, revision=2)
    for index, item in enumerate(facts):
        payload = item["payload"]
        if payload["role"] == "pricing" and payload["route"]["grant_id"] == job.grant_id:
            payload["fact"]["hold_amount"] = "0.9"
            facts[index] = _sign(keys["pricing"], payload)
    updated = attest(owner_store, producer, revision=2, proof=proof, selected_grant_id=job.grant_id, facts=facts)
    assert [c["grant_id"] for c in updated["payload"]["candidates"]] == [job.grant_id]
    assert publish(owner_store, updated, proof=proof) == 2
    with pytest.raises((DispatchUncertain, PlatformError)):
        coordinator.dispatch(job.id, proof)
    assert not coordinator.budget.mark_calls and coordinator.worker.calls == 0


def test_enrollment_bound_and_complete_empty_snapshot(owner_store, producer):
    platform, _, owner, private, entry, _, _ = owner_store
    _, bundle, facts, _, issuers = producer
    for wrong in (
        [replace(issuers[0], public_key=issuers[1].public_key), *issuers[1:]],
        [replace(issuers[0], public_key=entry.public_key), *issuers[1:]],
        [replace(issuers[0], workspace_id="other"), *issuers[1:]],
        [replace(issuers[0], grant_ids=("not-enrolled",)), *issuers[1:]],
        issuers[:2],
    ):
        with pytest.raises(AttestationError):
            RouteEvidenceAttestor(installation_id=platform.settings.installation_id,
                enrollment=entry, private_key=private, fact_issuers=wrong)
    with pytest.raises(AttestationError):
        attest(owner_store, producer, proof=replace(owner.occurrence, workspace_id="other"))
    with pytest.raises(AttestationError):
        attest(owner_store, producer, proof=replace(owner.occurrence, generation="sha256:" + "b" * 64))
    with pytest.raises(AttestationError):
        attest(owner_store, producer, revision=True)
    assert publish(owner_store, attest(owner_store, producer)) == 1
    expired = [replace(issuer, expires_at=time.time() - 0.1) if issuer.role == "pricing" else issuer for issuer in issuers]
    attestor = RouteEvidenceAttestor(installation_id=platform.settings.installation_id, enrollment=entry,
                                     private_key=private, fact_issuers=expired)
    result = attestor.attest(proof=owner.occurrence, input_class=owner.occurrence.input_class, bundle=bundle,
                            revision=2, facts=facts)
    assert result["payload"]["candidates"] == []
    assert publish(owner_store, result) == 2
    assert resolve(owner_store, "change-assessment") is None
    with pytest.raises(PlatformError):
        publish(owner_store, attest(owner_store, producer, revision=1))


def test_independent_cli_exact_enrollment_and_key_permissions(owner_store, producer, tmp_path):
    platform, _, owner, private, entry, _, _ = owner_store
    _, bundle, facts, _, issuers = producer
    def encoded(item):
        return {**vars(item), "public_key": item.public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    enrollment = {"schema": ENROLLMENT_SCHEMA, "installation_id": platform.settings.installation_id,
                  "attestor": encoded(entry), "fact_issuers": [encoded(issuer) for issuer in issuers]}
    request = {"schema": REQUEST_SCHEMA, "proof_kind": "occurrence", "proof": asdict(owner.occurrence),
               "selected_grant_id": None, "revision": 1, "input_class": owner.occurrence.input_class, "facts": facts}
    for path, data in [("enrollment.json", enrollment), ("request.json", request)]:
        (tmp_path / path).write_bytes(canonical(data))
    (tmp_path / "bundle.yaml").write_text(yaml.safe_dump(bundle))
    key = tmp_path / "key.pem"
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    output = tmp_path / "output.json"
    args = ["--enrollment", str(tmp_path / "enrollment.json"), "--private-key", str(key),
            "--bundle", str(tmp_path / "bundle.yaml"), "--request", str(tmp_path / "request.json"),
            "--output", str(output)]
    key.chmod(0o644)
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 1 and not output.exists()
    key.chmod(0o600)
    assert main(args) == 0
    assert publish(owner_store, json.loads(output.read_bytes())) == 1
    before = output.read_bytes()
    with pytest.raises(SystemExit):
        main(args)
    assert output.read_bytes() == before
    assert output.stat().st_mode & 0o077 == 0
