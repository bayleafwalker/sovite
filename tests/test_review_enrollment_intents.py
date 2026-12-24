"""Independent enrollment handoff is durable, bounded and never grants dispatch authority."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import copy
import hashlib

from fastapi.testclient import TestClient
from sqlalchemy import select
import yaml

from sovite.api import create_app
from sovite.db import AuditEvent, canonical, digest
from sovite.operator_recipes import occurrence_identity
from sovite.review_dispatch import ReviewDispatchOwner
from sovite.review_enrollment_intents import read_intents
from test_review_dispatch import fixture, PATH, headers, CALLER
from test_operator_recipes import installed, binding, rows, _review_packet


def changed_packet(body, stamp=None):
    replacement = copy.deepcopy(body)
    if stamp is None:
        replacement["packet"]["runtime"]["images"] = [{"synthetic": "protected test payload"}]
    else:
        replacement["packet"], _ = _review_packet(stamp, head=body["source_revision"])
    replacement["packet_digest"] = "sha256:" + hashlib.sha256(canonical(replacement["packet"])).hexdigest()
    return replacement


def test_concurrent_intent_and_independent_enrollment_after_restart(installed):
    platform, recipe, body, occurrence, task, issuer, budget, coordinator, owner = fixture(installed)
    issuer.active = False
    app = create_app(platform.settings, platform, review_dispatch_owner=owner)
    with TestClient(app) as client:
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _: client.post(PATH, headers=headers(CALLER), json=body).status_code, range(4)))
        assert results == [503] * 4
        assert rows(platform) == 0 and not budget.calls and coordinator.worker.calls == 0
        original = read_intents(owner)
        value, = original["items"]
        intent = value["intent"]
        assert value["state"] == "pending" and value["intent_digest"] == digest(intent)
        assert intent["request"]["occurrence_id"] == digest(occurrence_identity(occurrence))
        assert intent["request"]["task_digest"] == digest(task)
        assert read_intents(owner, occurrence_id=intent["request"]["occurrence_id"])["items"] == original["items"]
        assert not read_intents(owner, occurrence_id="f" * 64)["items"]
        foreign = ReviewDispatchOwner(coordinator, replace(owner.enrollment, workspace_id="foreign"))
        assert not read_intents(foreign, occurrence_id=intent["request"]["occurrence_id"])["items"]
        assert intent["packet_digest"] == body["packet_digest"]
        assert intent["source_head"] == body["source_revision"]
        assert "review_packet" not in intent and "packet" not in intent and "task" not in intent
        assert len(canonical(intent)) <= 4096
        with platform.db.sessions() as session:
            events = list(session.scalars(select(AuditEvent).where(AuditEvent.action == "review.enrollment_requested")))
        assert len(events) == 1
        assert client.post(PATH, headers=headers(CALLER), json=changed_packet(body)).status_code == 409
        assert read_intents(owner)["items"] == original["items"] and not budget.calls
    restarted = ReviewDispatchOwner(coordinator, owner.enrollment)
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=restarted)) as client:
        assert read_intents(restarted)["items"] == original["items"]
        issuer.active = True
        accepted = client.post(PATH, headers=headers(CALLER), json=body)
        assert accepted.status_code == 201
        assert rows(platform) == 1 and len(budget.calls) == 1 and coordinator.worker.calls == 0
        assert read_intents(restarted)["items"][0]["state"] == "admitted"
        assert client.post(PATH, headers=headers(CALLER), json=body).json() == accepted.json()
        assert len(budget.calls) == 1
        # A new current daily occurrence needs its own exact independent proof.
        scheduled = {**body, "trigger": "schedule", "trigger_id": datetime.now(timezone.utc).date().isoformat()}
        assert client.post(PATH, headers=headers(CALLER), json=scheduled).status_code == 503
        current = read_intents(restarted, limit=1)
        assert current["next"] is not None
        remaining = read_intents(restarted, after=current["next"], limit=1)
        states = {item["intent"]["trigger"]: item["state"] for item in current["items"] + remaining["items"]}
        assert states == {"event": "admitted", "schedule": "pending"} and remaining["next"] is None
        assert rows(platform) == 1 and len(budget.calls) == 1 and coordinator.worker.calls == 0
        pending = next(item["intent"] for item in current["items"] + remaining["items"] if item["state"] == "pending")
        issuer.request = replace(issuer.request, occurrence_id=pending["request"]["occurrence_id"],
                                 task_digest=pending["request"]["task_digest"])
        issuer.occurrence = replace(issuer.occurrence, occurrence_id=issuer.request.occurrence_id,
                                    task_digest=issuer.request.task_digest, work_item_id=73, run_id="run-2",
                                    attempt_id="attempt-2", invocation_id="invocation-2", lease_id="lease-2", fence="work-fence-2")
        accepted_daily = client.post(PATH, headers=headers(CALLER), json=scheduled)
        assert accepted_daily.status_code == 201 and accepted_daily.json()["receipt"] != accepted.json()["receipt"]
        assert client.post(PATH, headers=headers(CALLER), json=scheduled).json() == accepted_daily.json()
        assert client.post(PATH, headers=headers(CALLER), json=body).json() == accepted.json()
        assert rows(platform) == 2 and len(budget.calls) == 2 and len(budget.reserved) == 2
        assert all(item["state"] == "admitted" for item in read_intents(restarted)["items"])
    assert platform.db.verify_audit()["valid"]


def test_stale_paused_wrong_binding_never_creates_intent(installed):
    platform, recipe, body, _, _, issuer, budget, coordinator, owner = fixture(installed)
    issuer.active = False
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        stale = changed_packet(body, datetime.now(timezone.utc) - timedelta(hours=1))
        assert client.post(PATH, headers=headers(CALLER), json=stale).status_code == 422
        wrong = {**body, "target_enrollment_revision": "sha256:" + "f" * 64}
        assert client.post(PATH, headers=headers(CALLER), json=wrong).status_code in (403, 409)
        assert not read_intents(owner)["items"]
        pause = binding(platform, recipe, reason="synthetic hold")
        assert client.post("/api/operator-recipes/update-review/pause", headers=headers(), json=pause).status_code == 200
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 403
        assert not read_intents(owner)["items"] and not issuer.issued
        assert client.post("/api/operator-recipes/update-review/resume", headers=headers(), json=pause).status_code == 200
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 503
        assert read_intents(owner)["items"][0]["state"] == "pending"
        assert client.post("/api/operator-recipes/update-review/pause", headers=headers(), json=pause).status_code == 200
        assert read_intents(owner)["items"][0]["state"] == "paused"
        assert client.post(PATH, headers=headers(CALLER), json={**body, "trigger_id": "new-event"}).status_code == 403
        assert len(read_intents(owner)["items"]) == 1
        assert rows(platform) == 0 and not budget.calls and coordinator.worker.calls == 0
    # New generation with same recipe still supersedes the pending exact intent.
    bundle = platform.active()[0]
    bundle["operator_recipes"][0]["name"] += " revised"
    with open(platform.settings.bundle_path, "w") as stream:
        yaml.safe_dump(bundle, stream)
    platform.reload(platform.settings.bundle_path)
    assert read_intents(owner)["items"][0]["state"] == "superseded"
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 409
        assert len(read_intents(owner)["items"]) == 1


def test_existing_uncertain_dispatch_hold_is_visible_without_reissue(installed):
    platform, _, body, _, _, issuer, budget, coordinator, owner = fixture(installed)
    budget.lose_reserve_response = True
    budget.hide_reserve = True
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 503
        intent, = read_intents(owner)["items"]
        assert intent["state"] == "dispatch_held"
        assert rows(platform) == 0 and len(budget.calls) == 1 and coordinator.worker.calls == 0
        assert client.post(PATH, headers=headers(CALLER), json=changed_packet(body)).status_code == 409
        assert len(budget.calls) == 1


def test_expired_intent_withdraws_only_new_enrollment_eligibility(installed, monkeypatch):
    from sovite import review_enrollment_intents
    platform, _, body, _, _, issuer, budget, _, owner = fixture(installed)
    issuer.active = False
    with TestClient(create_app(platform.settings, platform, review_dispatch_owner=owner)) as client:
        assert client.post(PATH, headers=headers(CALLER), json=body).status_code == 503
        intent, = read_intents(owner)["items"]
        assert intent["state"] == "pending"
        future = datetime.fromisoformat(intent["intent"]["expires_at"]) + timedelta(seconds=1)

        class FutureClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return future.astimezone(tz)

        with monkeypatch.context() as context:
            context.setattr(review_enrollment_intents, "datetime", FutureClock)
            observed, = read_intents(owner)["items"]
        assert observed["state"] == "expired" and observed["intent_digest"] == intent["intent_digest"]
        assert rows(platform) == 0 and not budget.calls
