import base64
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from sqlalchemy import select

from sovite.db import MetadataRow, canonical
from sovite.dispatch_coordinator import DispatchUncertain
from sovite.owner_route_evidence import OwnerRouteEvidence, RouteEvidenceEnrollment, SCHEMA, route_evidence_scope
from sovite.service import PlatformError
from test_dispatch_coordinator import TASK, _multi, _run_proof, _specific
from test_operator_recipes import installed


@pytest.fixture
def owner_store(installed):
    routes = [{"id": "latest", "selection": "latest_qualified", "selector": {},
               "model_family": "assessment-family", "model_class": "assessment-class"}]
    platform, coordinator, owner, _ = _multi(installed, routes)
    platform.settings = replace(platform.settings, installation_id="owner-evidence-fixture")
    private = Ed25519PrivateKey.generate()
    entry = RouteEvidenceEnrollment("synthetic-attestor", private.public_key(), owner.occurrence.principal_id,
        owner.occurrence.workspace_id, owner.occurrence.repository_id,
        tuple(coordinator.evidence.values), max_ttl_seconds=600)
    values = coordinator.evidence.values.copy()
    store = OwnerRouteEvidence(platform, installation_id=platform.settings.installation_id,
                               enrollments=[entry], owner_proof=owner)
    coordinator.evidence = store
    return platform, coordinator, owner, private, entry, values, store


def signed(fixture, *, revision=1, values=None, proof=None, expiry=None, mutate=None):
    platform, _, owner, private, entry, original, _ = fixture
    proof = proof or owner.occurrence
    values = list(original.values()) if values is None else values
    now = time.time()
    candidates = []
    for value in values:
        candidate = json.loads(canonical(asdict(value)))
        candidate["references"] = {key: "sha256:" + letter * 64 for key, letter in
                                  [("qualification", "a"), ("entitlement", "b"), ("pricing", "c")]}
        candidates.append(candidate)
    payload = {"schema": SCHEMA,"installation_id": platform.settings.installation_id,
               "issuer_id": entry.issuer_id, "scope_digest": route_evidence_scope(proof, owner.occurrence.input_class),
               "generation": proof.generation,"revision": revision,
               "observed_at": min((e.observed_at for e in values), default=now - 1),
               "expires_at": expiry if expiry is not None else max((e.expires_at for e in values), default=now + 30),
               "candidates": candidates}
    if mutate:
        mutate(payload)
    return {"payload": payload, "signature": base64.b64encode(private.sign(canonical(payload))).decode()}


def publish(fixture, envelope, proof=None):
    _, _, owner, _, _, _, store = fixture
    return store.publish(proof=proof or owner.occurrence, input_class=owner.occurrence.input_class, envelope=envelope)


def resolve(fixture, grant):
    _, _, owner, _, _, _, store = fixture
    return store.resolve_occurrence(grant_id=grant, generation=owner.occurrence.generation,
                                     input_class=owner.occurrence.input_class, recipe={}, proof=owner.occurrence)


def test_signed_owner_snapshot_drives_exact_latest_qualified_admission_and_dispatch(owner_store):
    platform, coordinator, owner, _, _, _, store = owner_store
    assert resolve(owner_store,"change-assessment") is None
    signed_first = signed(owner_store)
    assert publish(owner_store,signed_first) == 1
    assert publish(owner_store,signed_first) == 1
    job = coordinator.admit(owner.occurrence, TASK)
    assert job.grant_id == "change-assessment"
    assert coordinator.admit(owner.occurrence, TASK).id == job.id
    proof = _run_proof(coordinator, owner, job)
    assert coordinator.dispatch(job.id, proof) == {"job_id": job.id, "status": "completed"}
    assert len(coordinator.budget.calls) == len(coordinator.budget.mark_calls) == coordinator.worker.calls == 1
    with platform.db.sessions() as session:
        rows = session.scalars(select(MetadataRow).where(MetadataRow.key.startswith("route_evidence_"))).all()
        assert len(rows)==1 and rows[0].value == signed_first
        assert TASK not in repr(rows[0].value) and owner.occurrence.lease_id not in repr(rows[0].value)


def test_complete_signed_snapshot_revokes_omitted_candidates_and_does_not_restore_stale(owner_store):
    platform, coordinator, owner, _, entry, values, store = owner_store
    first = signed(owner_store)
    assert publish(owner_store,first)==1
    assert publish(owner_store,signed(owner_store,revision=2,values=[values["incident-forensics"]]))==2
    assert resolve(owner_store,"change-assessment") is None
    # Restart with the exact installed key and owner. The durable revision persists.
    restarted=OwnerRouteEvidence(platform,installation_id=platform.settings.installation_id,enrollments=[entry],owner_proof=owner)
    with pytest.raises(PlatformError,match="revision is stale"):
        restarted.publish(proof=owner.occurrence,input_class=owner.occurrence.input_class,envelope=first)
    with pytest.raises(PlatformError,match="revision is stale"):
        publish(owner_store,signed(owner_store,revision=2))
    job=coordinator.admit(owner.occurrence,TASK)
    assert job.grant_id=="incident-forensics"
    proof=_run_proof(coordinator,owner,job)
    assert publish(owner_store,signed(owner_store,revision=3,values=[],proof=proof),proof=proof)==3
    with pytest.raises((DispatchUncertain,PlatformError)):
        coordinator.dispatch(job.id,proof)
    assert not coordinator.budget.mark_calls and coordinator.worker.calls==0


@pytest.mark.parametrize("change",["signature","scope_digest","issuer_id","generation","installation_id","unpriced","expiry","different-model","invalid-amount"])
def test_owner_evidence_refuses_invalid_or_unbound_attestations(owner_store,change):
    def mutate(payload):
        if change in {"scope_digest","generation"}: payload[change]="sha256:"+"f"*64
        elif change in {"issuer_id","installation_id"}: payload[change]="different-authority"
        elif change=="unpriced": payload["candidates"][0]["references"].pop("pricing")
        elif change=="expiry": payload["expires_at"]=time.time()-1
        elif change=="different-model": payload["candidates"][0]["provider_model"]="uninstalled-model"
        elif change=="invalid-amount": payload["candidates"][0]["hold_amount"]="1e2"
    envelope=signed(owner_store,mutate=mutate)
    if change=="signature": envelope["signature"]=base64.b64encode(b"x"*64).decode()
    with pytest.raises(PlatformError): publish(owner_store,envelope)
    assert resolve(owner_store,"change-assessment") is None
    assert not owner_store[1].budget.calls


def test_current_owner_authority_and_key_are_required_on_every_read(owner_store):
    platform, coordinator, owner, _, entry, _, store=owner_store
    assert publish(owner_store,signed(owner_store))==1
    owner.active=False
    assert resolve(owner_store,"change-assessment") is None
    with pytest.raises(PlatformError):publish(owner_store,signed(owner_store,revision=2))
    owner.active=True
    replaced=OwnerRouteEvidence(platform,installation_id=platform.settings.installation_id,
        enrollments=[replace(entry,public_key=Ed25519PrivateKey.generate().public_key())],owner_proof=owner)
    assert replaced.resolve_occurrence(grant_id="change-assessment",generation=owner.occurrence.generation,
        input_class=owner.occurrence.input_class,recipe={},proof=owner.occurrence) is None
    with platform.db.sessions.begin() as session:
        row=session.scalar(select(MetadataRow).where(MetadataRow.key.startswith("route_evidence_")))
        envelope=dict(row.value);envelope["signature"]=base64.b64encode(b"x"*64).decode();row.value=envelope
    assert resolve(owner_store,"change-assessment") is None


def test_snapshot_revision_is_atomic_under_competing_publishers(owner_store):
    _, _, _, _, _, values, _ = owner_store
    a=signed(owner_store,values=[values["incident-forensics"]])
    b=signed(owner_store,values=[values["change-assessment"]])
    def attempt(envelope):
        try: return publish(owner_store,envelope)
        except PlatformError as error: return error.code
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(attempt,[a,b]))
    assert sorted(results,key=str)==[1,"route_evidence_revision_conflict"]
    assert sum(resolve(owner_store,grant) is not None for grant in values)==1


def test_evidence_expiry_and_quote_change_hold_prior_admission(owner_store):
    platform, coordinator, owner, _, entry, values, store = owner_store
    assert publish(owner_store,signed(owner_store))==1
    job=coordinator.admit(owner.occurrence,TASK)
    proof=_run_proof(coordinator,owner,job)
    changed=replace(values[job.grant_id],hold_amount="9.25")
    assert publish(owner_store,signed(owner_store,revision=2,values=[changed],proof=proof),proof=proof)==2
    with pytest.raises((DispatchUncertain,PlatformError)):
        coordinator.dispatch(job.id,proof)
    assert not coordinator.budget.mark_calls
    expired=OwnerRouteEvidence(platform,installation_id=platform.settings.installation_id,enrollments=[entry],owner_proof=owner,clock=lambda:time.time()+900)
    assert expired.resolve(grant_id=job.grant_id,generation=proof.generation,input_class=owner.occurrence.input_class,job=job,proof=proof) is None
