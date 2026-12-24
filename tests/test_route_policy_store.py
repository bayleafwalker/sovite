"""Private route preferences: owner CAS, historical integrity and exact previews."""
from concurrent.futures import ThreadPoolExecutor
import asyncio
import copy
import threading
import time

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
import yaml

from sovite.api import create_app
from sovite.db import AuditEvent, MetadataRow, digest
from sovite.route_policy_store import list_revisions, read_policy, save_policy
from sovite.service import Platform, PlatformError
from sovite.worker import Worker
from test_operator_recipes import CALLER, TOKEN, installed

BASE = "/api/route-policies"


def policy(*grants):
    return {"schema_version": "sovite.route-policy/v1", "routes": [
        {"id": f"route-{index}", "grant_ids": [grant], "selection": "specific"}
        for index, grant in enumerate(grants, 1)]}


def headers(token=TOKEN):
    return {"Authorization": f"Bearer {token}"}


def put(client, name, content, expected=None):
    return client.put(f"{BASE}/{name}", headers=headers(), json={"policy": content, "expected_revision": expected})


def audit_saves(platform):
    with platform.db.sessions() as session:
        return session.scalars(select(AuditEvent).where(AuditEvent.action == "route_policy.saved")).all()


def test_cas_history_replay_digest_and_restart(installed):
    platform, _, _ = installed
    initial = policy("incident-forensics", "change-assessment")
    reversed_order = policy("change-assessment", "incident-forensics")
    with TestClient(create_app(platform.settings, platform)) as client:
        created = put(client, "primary", initial)
        assert created.status_code == 200
        first = created.json()
        assert first["policy_digest"] == "sha256:" + digest(initial)
        assert first["revision"] != first["policy_digest"] and first["revision_number"] == 1
        assert first["parent_revision"] is None and not first["replayed"]
        assert put(client, "primary", initial).json()["replayed"] is True
        second = put(client, "primary", reversed_order, first["revision"]).json()
        third = put(client, "primary", initial, second["revision"]).json()
        # Return to the same content without resurrecting the old CAS token.
        assert third["policy_digest"] == first["policy_digest"] and third["revision"] != first["revision"]
        assert third["parent_revision"] == second["revision"] and third["revision_number"] == 3
        conflict = put(client, "primary", policy("change-assessment"), first["revision"])
        assert conflict.status_code == 409 and conflict.json()["detail"]["code"] == "route_policy_revision_conflict"
        replayed = put(client, "primary", reversed_order, first["revision"]).json()
        assert replayed["revision"] == second["revision"] and replayed["current_revision"] == third["revision"]
        assert replayed["replayed"] is True
        assert client.get(f"{BASE}/primary", headers=headers()).json()["revision"] == third["revision"]
        history = client.get(f"{BASE}/primary/revisions", params={"limit": 2}, headers=headers()).json()
        assert [row["revision"] for row in history["items"]] == [third["revision"], second["revision"]]
        older = client.get(f"{BASE}/primary/revisions", headers=headers(),
                           params={"from_revision": history["next_from_revision"]}).json()
        assert [row["revision"] for row in older["items"]] == [first["revision"]]
        assert older["next_from_revision"] is None
        original = client.get(f"{BASE}/primary/revisions/{first['revision']}", headers=headers()).json()
        assert original["policy"] == initial and original["current_revision"] == third["revision"]
        put(client, "z-other", initial)
        assert client.get(f"{BASE}/z-other/revisions/{first['revision']}", headers=headers()).status_code == 404
        listing = client.get(BASE, headers=headers(), params={"limit": 1}).json()
        assert [row["policy_id"] for row in listing["items"]] == ["primary"]
        rest = client.get(BASE, headers=headers(), params={"after": listing["next_after"]}).json()
        assert [row["policy_id"] for row in rest["items"]] == ["z-other"] and rest["next_after"] is None
    assert len(audit_saves(platform)) == 4
    restarted = Platform(platform.settings)
    try:
        restarted.initialize()
        assert read_policy(restarted, "primary")["revision"] == third["revision"]
        assert [r["revision"] for r in list_revisions(restarted, "primary")["items"]] == [third["revision"], second["revision"], first["revision"]]
        assert restarted.db.verify_audit()["valid"]
    finally:
        restarted.db.engine.dispose()


def test_saved_preview_historical_exact_policy_with_separate_observations(installed):
    platform, bundle, _ = installed
    initial = policy("change-assessment", "incident-forensics")
    first = save_policy(platform, "routing", None, initial, actor="operator")
    latest = save_policy(platform, "routing", first["revision"], policy("incident-forensics"), actor="operator")
    generation = platform.active()[1]
    now = time.time()
    observation = {"grant_id": "change-assessment", "model_id": "assessment-model", "harness_id": "assessment-harness",
                   "generation": generation, "observed_at": now-2, "expires_at": now+60,
                   "provenance": "fixture:observation-not-persisted", "availability": "available", "entitlement": "entitled",
                   "billing_basis": "fixture", "model_fitness": {"state": "qualified", "provenance": "fixture:claim"}}
    request = {"revision": first["revision"], "observations": [observation], "expected_generation": generation, "input_class": "C2"}
    with TestClient(create_app(platform.settings, platform)) as client:
        response = client.post(f"{BASE}/routing/preview", headers=headers(), json=request)
        assert response.status_code == 200
        result = response.json()
        assert [c["grant_id"] for c in result["candidates"]] == ["change-assessment", "incident-forensics"]
        assert result["saved_policy"]["revision"] == first["revision"]
        assert result["saved_policy"]["policy_digest"] == first["policy_digest"]
        assert result["saved_policy"]["current_revision_at_read"] == latest["revision"]
        assert result["candidates"][0]["observation"]["source"] == "operator_supplied"
        assert result["provider_readiness"] == "not_probed"
        assert client.post(f"{BASE}/routing/preview", headers=headers(), json={**request,"expected_generation":"sha256:"+"0"*64}).status_code == 409
        protected = client.post(f"{BASE}/routing/preview", headers=headers(), json={**request,"input_class":"C3"}).json()
        assert [c["grant_id"] for c in protected["candidates"]] == ["incident-forensics"]
        assert protected["exclusions"][0]["reason"] == "class_denied"
        assert client.get("/api/jobs", headers=headers()).json()["items"] == []
        historical = client.get(f"{BASE}/routing/revisions/{first['revision']}", headers=headers()).json()
        assert historical["policy"] == initial and "observations" not in historical["policy"]
    assert all("fixture:observation-not-persisted" not in str(event.detail) for event in audit_saves(platform))
    with platform.db.sessions() as session:
        assert all("fixture:observation-not-persisted" not in str(row.value)
                   for row in session.scalars(select(MetadataRow).where(MetadataRow.key.startswith("route_",autoescape=True))))
    # Preferences survive unrelated configuration activation, but every preview
    # must resolve again under the new bundle generation and input/grant authority.
    edited = copy.deepcopy(bundle)
    next(grant for grant in edited["grants"] if grant["id"] == "incident-forensics")["enabled"] = False
    with open(platform.settings.bundle_path,"w") as stream:
        yaml.safe_dump(edited,stream)
    platform.reload(platform.settings.bundle_path)
    assert read_policy(platform,"routing",first["revision"])["policy"] == initial
    with TestClient(create_app(platform.settings,platform)) as client:
        assert client.post(f"{BASE}/routing/preview",headers=headers(),json=request).status_code == 409
        fresh=client.post(f"{BASE}/routing/preview",headers=headers(),json={**request,"expected_generation":platform.active()[1],"observations":[]}).json()
        assert [c["grant_id"] for c in fresh["candidates"]] == ["change-assessment"]
        assert fresh["exclusions"][0]["reason"] == "grant_disabled"


def test_concurrent_create_and_edit_have_one_winner(installed):
    platform, _, _ = installed
    def race(expected, documents):
        barrier = threading.Barrier(2)
        def writer(document):
            barrier.wait(timeout=10)
            try:
                return save_policy(platform, "concurrent", expected, document, actor="operator")["revision"]
            except PlatformError as exc:
                return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(writer, documents))
        assert outcomes.count("route_policy_revision_conflict") == 1
        return next(value for value in outcomes if value.startswith("sha256:"))
    first = race(None, [policy("incident-forensics"), policy("change-assessment")])
    second = race(first, [policy("incident-forensics", "change-assessment"), policy("change-assessment", "incident-forensics")])
    assert [r["revision"] for r in list_revisions(platform,"concurrent")["items"]] == [second, first]
    assert len(audit_saves(platform)) == 2


def test_policy_change_does_not_cancel_or_rebind_active_job(installed):
    platform, _, _ = installed
    job = platform.submit("incident-forensics", "Synthetic test", "operator", "fixture-active-task", "C3", is_operator=True)
    worker = Worker(platform)
    claimed = worker.claim()
    assert claimed.id == job.id and claimed.status == "running"
    generation=platform.active()[1]
    resolved=copy.deepcopy(claimed.resolved)
    first=save_policy(platform,"change",None,policy("incident-forensics"),actor="operator")
    save_policy(platform,"change",first["revision"],policy("change-assessment"),actor="operator")
    current=platform.get_job(job.id)
    assert platform.active()[1] == generation == current.generation
    assert current.resolved == resolved and current.status == "running" and not current.cancel_requested
    assert worker.renew(job.id, fence=claimed.execution_fence)
    asyncio.run(worker.execute(claimed))
    assert platform.get_job(job.id).status == "completed"


def test_saved_route_policy_roles_origin_and_closed_payloads(installed):
    platform, _, _ = installed
    platform.settings.secure_cookies = False
    platform.settings.author_token = "synthetic-author-route-store-tests-00000"
    content=policy("incident-forensics")
    body={"policy":content,"expected_revision":None}
    origin=platform.settings.public_origin
    with TestClient(create_app(platform.settings,platform),base_url=origin) as client:
        assert client.get(BASE).status_code == 401
        for token in (CALLER, platform.settings.author_token):
            assert client.get(BASE,headers=headers(token)).status_code == 403
            assert client.put(f"{BASE}/primary",headers=headers(token),json=body).status_code == 403
            assert client.get(f"{BASE}/primary/revisions",headers=headers(token)).status_code == 403
            assert client.post(f"{BASE}/primary/preview",headers=headers(token),json={"revision":"sha256:"+"0"*64,"observations":[]}).status_code == 403
        assert client.post("/api/auth/session",json={"token":TOKEN}).status_code == 200
        assert client.put(f"{BASE}/primary",json=body).status_code == 403
        assert client.put(f"{BASE}/primary",headers={"Origin":"https://wrong.invalid"},json=body).status_code == 403
        assert client.put(f"{BASE}/primary",headers={"Origin":origin},json=body).status_code == 200
        assert client.get(BASE).status_code == 200
        assert client.put(f"{BASE}/bad",headers=headers(),json={"policy":content}).status_code == 422
        assert put(client,"bad",{**content,"observations":[]}).status_code == 422
        invalid=copy.deepcopy(content);invalid["routes"][0]["endpoint"]="https://forbidden.invalid"
        assert put(client,"bad",invalid).status_code == 422
        assert client.put(f"{BASE}/bad",headers=headers(),content='{"policy":{},"policy":{},"expected_revision":null}').status_code == 422
        assert client.get(f"{BASE}/bad/revisions/invalid",headers=headers()).status_code == 422
    assert len(audit_saves(platform)) == 1


def test_corrupt_revision_content_cannot_be_read_or_previewed(installed):
    platform, _, _ = installed
    saved = save_policy(platform,"corrupt",None,policy("incident-forensics"),actor="operator")
    with platform.db.sessions.begin() as session:
        rows = session.scalars(select(MetadataRow).where(MetadataRow.key.startswith("route_rev_",autoescape=True))).all()
        assert len(rows)==1
        record=copy.deepcopy(rows[0].value);record["policy"]=policy("change-assessment");rows[0].value=record
    with TestClient(create_app(platform.settings,platform)) as client:
        response=client.get(f"{BASE}/corrupt",headers=headers())
        assert response.status_code==503 and response.json()["detail"]["code"]=="route_policy_state_invalid"
        response=client.post(f"{BASE}/corrupt/preview",headers=headers(),json={"revision":saved["revision"],"observations":[]})
        assert response.status_code==503
        assert client.get(BASE,headers=headers()).status_code==503
        assert client.get("/api/jobs",headers=headers()).json()["items"]==[]


def test_hosted_saved_preferences_are_unavailable(tmp_path):
    from test_hosting import build_hosted

    settings,platform,_,_=build_hosted(tmp_path)
    try:
        with TestClient(create_app(settings,platform)) as client:
            auth=headers(settings.operator_token)
            body={"expected_revision":None,"policy":policy("incident-forensics")}
            assert client.get(BASE,headers=auth).status_code==403
            assert client.put(f"{BASE}/primary",headers=auth,json=body).status_code==403
            assert client.get(f"{BASE}/primary",headers=auth).status_code==403
            assert client.get(f"{BASE}/primary/revisions",headers=auth).status_code==403
            assert client.post(f"{BASE}/primary/preview",headers=auth,json={"revision":"sha256:"+"0"*64,"observations":[]}).status_code==403
    finally:
        platform.db.engine.dispose()
