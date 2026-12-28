"""Typed collector admission turns into one scoped owner dispatch, never a generic task."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import copy
import hashlib
import json
from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
import yaml

from sovite.api import create_app
from sovite.db import Job, MetadataRow, digest
from sovite.dispatch_coordinator import DispatchCoordinator, OwnerOccurrenceProof, TrustedRouteEvidence
from sovite.operator_recipes import _prepare, occurrence_identity
from sovite.policy import load_bundle, validate_bundle, PolicyError
from sovite.review_dispatch import ReviewDispatchEnrollment, ReviewDispatchOwner, ReviewOwnerRequest
from sovite.route_policy_store import save_policy
from sovite.service import PlatformError
from test_dispatch_coordinator import ScopedOwner, SharedBudget, MultiEvidence, WorkerBoundary, _run_proof
from test_operator_recipes import installed, binding, headers, rows, CALLER, _review_packet, _enable_review_packet

POLICY = "c3-review-route"
PATH = "/api/operator-recipes/update-review/review-packets"


class EnrolledReviewIssuer(ScopedOwner):
    def __init__(self, request, proof):
        super().__init__(proof)
        self.request = request
        self.active = True
        self.issued = []

    def resolve_review_occurrence(self, request):
        self.issued.append(request)
        return self.occurrence if self.active and request == self.request else None

    def resolve_occurrence(self, proof):
        return super().resolve_occurrence(proof) if self.active else None


def fixture(installed, *, stamp=None):
    platform, _, recipe = installed
    recipe, _ = _enable_review_packet(platform, recipe)
    bundle, _ = load_bundle(Path(platform.settings.bundle_path))
    # Use the actual C3 data class and allow a distractor grant of equal class;
    # typed review admission must still select just the one fixed recipe grant.
    bundle["restricted_class"] = "C3"
    recipe.update(grant_id="incident-forensics", input_class="C3", owner_dispatch_policy=POLICY)
    for grant in bundle["grants"]:
        grant.update(input_class="C3", output_class="C3")
    bundle["operator_recipes"] = [recipe]
    path = Path(platform.settings.bundle_path)
    path.write_text(yaml.safe_dump(bundle))
    generation = platform.reload(str(path))
    packet, packet_digest = _review_packet(stamp, head="b" * 40)
    body = {**binding(platform, recipe, trigger="event", trigger_id="pr:42:" + "b" * 40, source_revision="b" * 40),
            "packet": packet, "packet_digest": packet_digest}
    occurrence, _ = _prepare(recipe, generation, body)
    occurrence["review_packet"] = {"version": packet["schema"], "digest": packet_digest,
                                    "generated_at": packet["generated_at"], "packet": packet}
    task = json.dumps({"instructions": recipe["task"], "target": recipe["target"],
                       "source_revision": occurrence["source_revision"], "source_basis": occurrence["source_basis"],
                       "review_packet": packet}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    request = ReviewOwnerRequest(recipe["id"], "operations", "workspace-1", "repository-1",
        digest(occurrence_identity(occurrence)), generation, digest(task), "C3")
    proof = OwnerOccurrenceProof(request.occurrence_id, "run-1", "attempt-1", "invocation-1", 72,
        "work-lease-1", "work-fence-1", generation, request.caller, request.workspace_id, request.repository_id,
        request.task_digest, request.input_class, False, True, True)
    issuer = EnrolledReviewIssuer(request, proof)
    budget = SharedBudget(issuer)
    worker = WorkerBoundary(platform)
    now = time.time()
    model, harness = bundle["models"][0], bundle["harnesses"][0]
    evidence = {g["id"]: TrustedRouteEvidence(g["id"], generation, model["id"], model["model"], model["adapter"],
                    "private-family", "private-class", harness["id"], tuple(harness["capabilities"]), "private-provider",
                    True, True, now + 300, now - 1, now + 300, "owner-entitlement", "0.01") for g in bundle["grants"]}
    save_policy(platform, POLICY, None, {"schema_version":"sovite.route-policy/v1", "routes":[
        {"id":"wrong-review-grant", "selection":"specific", "grant_ids":["change-assessment"]},
        {"id":"enrolled-review-grant", "selection":"specific", "grant_ids":[recipe["grant_id"]]}]}, actor="operator")
    coordinator = DispatchCoordinator(platform, policy_id=POLICY, evidence=MultiEvidence(evidence),
                                      budget=budget, worker=worker, owner_proof=issuer, review_only=True)
    owner = ReviewDispatchOwner(coordinator, ReviewDispatchEnrollment(recipe["id"], request.caller,
                                                                      request.workspace_id, request.repository_id))
    return platform, recipe, body, occurrence, task, issuer, budget, coordinator, owner


def test_required_owner_is_fail_closed_and_generic_paths_refused(installed):
    platform, recipe, body, occurrence, task, issuer, budget, coordinator, _ = fixture(installed)
    with TestClient(create_app(platform.settings, platform)) as client:
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 503
        assert rows(platform) == 0
        assert not issuer.issued and not budget.calls
    for caller, is_operator in (("operations", False), ("operator", True)):
        with pytest.raises(PlatformError) as error:
            platform.submit(recipe["grant_id"], task, caller, "generic-bypass", "C3", is_operator=is_operator)
        assert error.value.code == "review_packet_required"
    with pytest.raises(PlatformError) as error:
        platform.submit(recipe["grant_id"], task, "operations", digest(occurrence_identity(occurrence)), "C3",
                        expected_generation=body["expected_generation"], operator_occurrence=occurrence)
    assert error.value.code == "review_dispatch_required"
    with pytest.raises(PlatformError):
        coordinator.admit(issuer.occurrence, task)
    assert rows(platform) == 0 and not budget.calls


def test_exact_receipt_dispatch_and_replay_after_work_lease_end(installed):
    platform, recipe, body, occurrence, task, issuer, budget, coordinator, owner = fixture(installed)
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        assert client.post(PATH, headers=headers(), json=body).status_code == 403
        assert client.post(PATH, headers=headers(CALLER), json={**body, "work_proof": {}}).status_code == 422
        accepted = client.post(PATH, headers=headers(CALLER), json=body)
        assert accepted.status_code == 201, accepted.text
        receipt = accepted.json()
        assert set(receipt) == {"receipt", "status"}
        with platform.db.sessions() as session:
            job = session.scalar(select(Job))
            assert job.task == task and job.resolved["operator_occurrence"] == occurrence
            record = session.get(MetadataRow, job.resolved["dispatch_occurrence"]["key"]).value
            assert record["review_occurrence_digest"] == digest(occurrence) and record["job_id"] == job.id
        assert len(budget.calls) == 1 and budget.calls[0][2] == recipe["grant_id"]
        proof = _run_proof(coordinator, issuer, job)
        coordinator.dispatch(job.id, proof)
        assert platform.get_job(job.id).status == "completed" and len(budget.mark_calls) == 1
        issuer.active = False
        replay = client.post(PATH, headers=headers(CALLER), json=body)
        assert replay.status_code == 201 and replay.json()["receipt"] == receipt["receipt"]
        changed = copy.deepcopy(body)
        changed["packet"]["runtime"]["images"] = [{"synthetic": "changed"}]
        changed["packet_digest"] = "sha256:" + hashlib.sha256(json.dumps(changed["packet"], sort_keys=True,
                                ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        assert client.post(PATH, headers=headers(CALLER), json=changed).status_code == 409
        assert rows(platform) == 1 and len(budget.calls) == 1 and len(budget.mark_calls) == 1
        assert platform.db.verify_audit()["valid"]
    with TestClient(create_app(platform.settings, platform)) as client:
        assert client.post(PATH, headers=headers(CALLER), json=body).json()["receipt"] == receipt["receipt"]


def test_ambiguous_reserve_cannot_change_work_lineage_and_recovers_once(installed):
    platform, _, body, _, _, issuer, budget, _, owner = fixture(installed)
    budget.lose_reserve_response = True
    budget.hide_reserve = True
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 503
        assert rows(platform) == 0 and len(budget.calls) == 1
        original = issuer.occurrence
        issuer.occurrence = replace(original, work_item_id=73, run_id="run-2", lease_id="lease-2")
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 503
        assert rows(platform) == 0 and len(budget.calls) == 1
        issuer.occurrence = original
        budget.hide_reserve = False
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 201
        assert rows(platform) == 1 and len(budget.calls) == 1


def test_noncurrent_packet_and_foreign_work_proof_refused_before_reserve(installed):
    platform, _, body, _, _, issuer, budget, _, owner = fixture(installed)
    original = issuer.occurrence
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        issuer.occurrence = replace(original, workspace_id="other-workspace")
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 503
        issuer.occurrence = original
        stale, stale_digest = _review_packet(datetime.now(timezone.utc) - timedelta(hours=1), head="b" * 40)
        assert client.post(PATH, headers=headers(CALLER), json={**body, "packet":stale,"packet_digest":stale_digest}).status_code in (403,422)
        assert rows(platform) == 0 and not budget.calls
    bundle = platform.active()[0]
    bundle["operator_recipes"][0].pop("review_packet")
    with pytest.raises(PolicyError):
        validate_bundle(bundle)


def test_typed_review_uses_enrolled_work_proof_resolver_and_replays_own_receipt(installed):
    from sovite.vuoro_work_proof import VuoroWorkProofResolver
    from test_vuoro_work_proof import enrollment as work_enrollment, facts, Reader

    platform, recipe, body, occurrence, task, issuer, budget, coordinator, owner = fixture(installed)
    enrollment = replace(work_enrollment(issuer.occurrence), recipe_id=recipe["id"])
    issuer.occurrence = enrollment.occurrence
    reader = Reader(facts(enrollment, time.time()))
    resolver = VuoroWorkProofResolver(platform, reader, (enrollment,))
    coordinator.owner_proof = resolver
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        accepted = client.post(PATH, headers=headers(CALLER), json=body)
        assert accepted.status_code == 201, accepted.text
        with platform.db.sessions() as session:
            job = session.scalar(select(Job))
        proof = _run_proof(coordinator, issuer, job)
        assert resolver.resolve(proof) == proof
        # A live foreign or stale Work lease cannot launch through the resolver;
        # the caller's exact previously accepted occurrence receipt stays valid.
        reader.value[2]["current_lease"]["stale"] = True
        assert resolver.resolve(proof) is None
        replay = client.post(PATH, headers=headers(CALLER), json=body)
        assert replay.status_code == 201 and replay.json()["receipt"] == accepted.json()["receipt"]
        assert len(budget.calls) == 1 and coordinator.worker.calls == 0
