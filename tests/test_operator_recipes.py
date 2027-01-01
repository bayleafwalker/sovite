"""Owner-transaction automation checks through installed task admission."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import asyncio
import copy
import json
import os
import threading
import time
import uuid

import pytest
import yaml
import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select

from sovite.api import create_app
from sovite.db import Job
from sovite.operator_recipes import recipe_revision, run_occurrence, tick
from sovite.policy import PolicyError, load_bundle, validate_bundle
from sovite.service import Platform, PlatformError
from sovite.settings import Settings
from sovite.worker import Worker

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "operator-token-for-recipe-tests-0000"
CALLER = "caller-token-for-recipe-tests-000000"
HEAD = "a" * 40


@pytest.fixture(params=["sqlite", "postgresql"])
def installed(request, tmp_path):
    url = f"sqlite:///{tmp_path}/control.db"
    schema, admin = None, None
    if request.param == "postgresql":
        url = os.environ.get("SOVITE_TEST_POSTGRES_URL")
        if not url:
            if os.environ.get("SOVITE_EXECUTION_REQUIRE_PG") == "1":
                pytest.fail("SOVITE_TEST_POSTGRES_URL is required for the recipe concurrency tests")
            pytest.skip("SOVITE_TEST_POSTGRES_URL is unset")
        if url.startswith(("postgresql://", "postgres://")):
            url = "postgresql+psycopg://" + url.split("://", 1)[1]
        admin = create_engine(url)
        schema = "sovite_recipes_" + uuid.uuid4().hex
        with admin.begin() as conn:
            conn.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    bundle, _ = load_bundle(ROOT / "config/platform.local.yaml")
    recipe = {"id": "update-review", "name": "Private update review (fixture)",
              "grant_id": "change-assessment", "input_class": "C2",
              "target": {"id": "fixture", "enrollment_revision": "sha256:" + "b" * 64},
              "task": "Compare the frozen synthetic source against the synthetic running image. Report missing evidence as unknown.",
              "schedule_utc": "00:00", "event_enabled": True}
    bundle["operator_recipes"] = [recipe]
    path = tmp_path / "bundle.yaml"
    path.write_text(yaml.safe_dump(bundle))
    settings = Settings(database_url=url, database_schema=schema, bundle_path=str(path),
                        artifact_path=str(tmp_path / "artifacts"), operator_token=TOKEN,
                        caller_tokens={"operations": CALLER}, require_qualification=False)
    platform = Platform(settings)
    try:
        platform.db.migrate()
        platform.initialize()
        yield platform, bundle, recipe
    finally:
        platform.db.engine.dispose()
        if admin:
            with admin.begin() as conn:
                conn.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
            admin.dispose()


def headers(token=TOKEN):
    return {"Authorization": "Bearer " + token}


def binding(platform, recipe, **changes):
    result = {"expected_generation": platform.active()[1],
              "recipe_revision": recipe_revision(recipe), "target_id": recipe["target"]["id"],
              "target_enrollment_revision": recipe["target"]["enrollment_revision"]}
    result.update(changes)
    return result


def rows(platform):
    with platform.db.sessions() as session:
        return session.scalar(select(func.count()).select_from(Job))


def test_manual_occurrence_smoke_and_private_provenance(installed):
    platform, _, recipe = installed
    body = binding(platform, recipe, trigger="manual", trigger_id="run-1", source_revision=HEAD)
    path = "/api/operator-recipes/update-review/occurrences"
    with TestClient(create_app(platform.settings, platform)) as client:
        assert client.get("/api/operator-recipes", headers=headers(CALLER)).status_code == 403
        assert client.post(path, headers=headers(CALLER), json=body).status_code == 403
        listed = client.get("/api/operator-recipes", headers=headers()).json()
        item = listed["items"][0]
        assert item["availability"] == "available" and item["target_observation"] == "unknown"
        assert item["preview"]["harness_id"] == "assessment-harness"
        first = client.post(path, headers=headers(), json=body)
        assert first.status_code == 201, first.text
        job = first.json()
        repeated = client.post(path, headers=headers(), json=body)
        assert repeated.status_code == 201 and repeated.json()["id"] == job["id"]
        assert rows(platform) == 1
        assert job["resolved"]["operator_occurrence"]["source_revision"] == HEAD
        assert job["resolved"]["operator_occurrence"]["target_id"] == recipe["target"]["id"]
        assert json.loads(job["task"])["instructions"] == recipe["task"]
        assert asyncio.run(Worker(platform).run_once())
        occurrences = client.get("/api/operator-recipes", headers=headers()).json()["occurrences"]
        assert len(occurrences) == 1 and occurrences[0]["job"]["status"] == "completed"
        assert occurrences[0]["trigger_id"] == "run-1"
        assert platform.db.verify_audit()["valid"]


def _review_packet(now=None, *, kind="live", head=HEAD, cluster="cluster-fixture", source="flux-system/cluster"):
    now = now or datetime.now(timezone.utc)
    stamp = now.isoformat().replace("+00:00", "Z")
    packet = {"schema": "appservice.update-review.v1", "generated_at": stamp,
        "git": {"base": HEAD, "head": head,
                "policy_basis": {"revision": HEAD, "policy_digest": "sha256:" + "1" * 64,
                    "exceptions_digest": "sha256:" + "2" * 64, "role": "supplied_comparison_basis"},
                "head_policy": {"revision": head, "policy_digest": "sha256:" + "3" * 64,
                    "exceptions_digest": "sha256:" + "4" * 64, "policy_changed": False,
                    "exceptions_changed": False}},
        "runtime": {"cluster_uid": cluster, "source_name": source,
            "source_artifact_before": "a" * 40, "source_artifact_after": "a" * 40,
            "source_artifact_stable": True, "kustomizations": [], "images": [], "scanner": {}},
        "collector": {"observation_kind": kind, "started_at": stamp, "finished_at": stamp,
            "version": "appservice-update-review/exact-basis-v1", "source_digest": "sha256:" + "5" * 64,
            "dependency_digests": {"docs/scripts/helper.py": "sha256:" + "6" * 64}, "wire_limit_bytes": 49152}}
    raw = json.dumps(packet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return packet, "sha256:" + __import__("hashlib").sha256(raw).hexdigest()


def _enable_review_packet(platform, recipe, *, max_age=300):
    bundle, _ = load_bundle(ROOT / "config/platform.local.yaml")
    bundle["restricted_class"] = "C2"
    recipe = copy.deepcopy(recipe)
    recipe.pop("source_revision", None)
    recipe["review_packet"] = {"caller": "operations", "cluster_uid": "cluster-fixture",
        "source_name": "flux-system/cluster", "collector_version": "appservice-update-review/exact-basis-v1",
        "collector_source_digest": "sha256:" + "5" * 64,
        "collector_dependency_digests": {"docs/scripts/helper.py": "sha256:" + "6" * 64},
        "base_revision": HEAD, "max_age_seconds": max_age}
    bundle["operator_recipes"] = [recipe]
    path = Path(platform.settings.bundle_path)
    path.write_text(yaml.safe_dump(bundle))
    generation = platform.reload(str(path))
    return recipe, generation


def test_review_packet_admission_is_caller_scoped_and_replay_safe(installed, monkeypatch):
    platform, _, recipe = installed
    recipe, generation = _enable_review_packet(platform, recipe, max_age=1)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr("sovite.operator_recipes._now", lambda: now)
    packet, packet_digest = _review_packet(head="b" * 40, now=now)
    body = {**binding(platform, recipe, trigger="event", trigger_id="packet-1", source_revision="b" * 40),
            "packet": packet, "packet_digest": packet_digest}
    path = "/api/operator-recipes/update-review/review-packets"
    with pytest.raises(PlatformError, match="requires enrolled review packet admission"):
        platform.submit(recipe["grant_id"], "arbitrary task", "operations", "unbound", recipe["input_class"])
    async def scenario():
        transport = httpx.ASGITransport(app=create_app(platform.settings, platform))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            wrong = await client.post(path, headers=headers(), json=body)
            assert wrong.status_code == 403
            accepted = await client.post(path, headers=headers(CALLER), json=body)
            assert accepted.status_code == 201, accepted.text
            assert "result" not in accepted.json() and "task" not in accepted.json()
            receipt = accepted.json()["receipt"]
            monkeypatch.setattr("sovite.operator_recipes._now", lambda: now + timedelta(seconds=2))
            platform.inhibit("change-assessment", "fixture revocation")
            replay = await client.post(path, headers=headers(CALLER), json=body)
            assert replay.status_code == 201 and replay.json()["receipt"] == receipt
            assert replay.json()["status"] == "unavailable"
            occurrence = (await client.get("/api/operator-recipes", headers=headers())).json()["occurrences"][0]
            assert occurrence["review_packet"] == {"version": packet["schema"], "digest": packet_digest,
                                                    "generated_at": packet["generated_at"]}
            with platform.db.sessions() as session:
                row = session.scalar(select(Job).where(Job.receipt == receipt))
                job_id = row.id
                assert row.caller == "operations" and row.resolved["submission_role"] == "caller"
                assert row.resolved["operator_occurrence"]["review_packet"]["packet"] == packet
    asyncio.run(scenario())


def test_review_packet_concurrent_replay_has_one_owner_receipt(installed):
    platform, _, recipe = installed
    recipe, _ = _enable_review_packet(platform, recipe)
    packet, packet_digest = _review_packet()
    binding_data = binding(platform, recipe, trigger="event", trigger_id="concurrent-packet", source_revision=HEAD)
    from sovite.operator_recipes import run_review_occurrence
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(run_review_occurrence, platform, recipe["id"], binding_data,
                               packet, packet_digest, caller="operations") for _ in range(2)]
        rows_found = [future.result() for future in futures]
    assert rows_found[0].id == rows_found[1].id
    assert rows(platform) == 1
    with platform.db.sessions() as session:
        row = session.get(Job, rows_found[0].id)
        resolved = platform.authorize_existing_job(session, row)
        assert resolved["grant"]["id"] == "change-assessment"
        assert row.resolved["operator_occurrence"]["review_packet"]["digest"] == packet_digest


@pytest.mark.parametrize("mutation", ["fixture", "target", "target_binding", "revision", "sha", "source", "unstable", "stale", "dependency", "missing", "wire"])
def test_review_packet_rejections(installed, mutation):
    platform, _, recipe = installed
    recipe, _ = _enable_review_packet(platform, recipe)
    packet, packet_digest = _review_packet()
    body = {**binding(platform, recipe, trigger="event", trigger_id="reject-" + mutation, source_revision=HEAD),
            "packet": packet, "packet_digest": packet_digest}
    if mutation == "fixture": packet["collector"]["observation_kind"] = "fixture"
    elif mutation == "target": packet["runtime"]["cluster_uid"] = "other"
    elif mutation == "target_binding": body["target_id"] = "other"
    elif mutation == "revision": packet["git"]["head"] = "b" * 40
    elif mutation == "sha": packet["runtime"]["source_artifact_before"] = "invalid"
    elif mutation == "source": packet["runtime"]["source_name"] = "other"
    elif mutation == "unstable": packet["runtime"]["source_artifact_after"] = "b" * 40
    elif mutation == "dependency": packet["collector"]["dependency_digests"] = {}
    elif mutation == "missing": del packet["schema"]
    elif mutation == "wire": packet["collector"]["wire_limit_bytes"] = 1
    elif mutation == "stale":
        old = datetime.now(timezone.utc).replace(year=datetime.now(timezone.utc).year - 1)
        packet["generated_at"] = old.isoformat().replace("+00:00", "Z")
    raw = json.dumps(packet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    body["packet_digest"] = "sha256:" + __import__("hashlib").sha256(raw).hexdigest()
    async def scenario():
        transport = httpx.ASGITransport(app=create_app(platform.settings, platform))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.post("/api/operator-recipes/update-review/review-packets",
                                        headers=headers(CALLER), json=body)
            assert response.status_code == (409 if mutation == "target_binding" else 422)
    asyncio.run(scenario())


def test_review_packet_rejects_external_destination_and_native_harness(installed):
    platform, _, recipe = installed
    _enable_review_packet(platform, recipe)
    from sovite.policy import PolicyError, validate_bundle
    bundle, _ = platform.active()
    external = copy.deepcopy(bundle)
    next(item for item in external["destinations"] if item["id"] == "private-state").update(kind="cloud", boundary="private")
    with pytest.raises(PolicyError, match="operator-owned private"):
        validate_bundle(external)
    native = copy.deepcopy(bundle)
    native["models"][0].update(adapter="openai-compatible", model="fixture-native", endpoint="http://localhost:9000/v1", wire_api="responses")
    native["harnesses"][0]["kind"] = "native-codex"
    with pytest.raises(PolicyError, match="fixed no-tools"):
        validate_bundle(native)
    class_aware = copy.deepcopy(bundle)
    grant = next(item for item in class_aware["grants"] if item["id"] == "change-assessment")
    grant["return_contract"] = "class-aware"
    with pytest.raises(PolicyError, match="reference-only"):
        validate_bundle(class_aware)


def test_authority_target_and_input_mismatch_refused(installed):
    platform, _, recipe = installed
    body = binding(platform, recipe, trigger="event", trigger_id="event-1", source_revision=HEAD)
    path = "/api/operator-recipes/update-review/occurrences"
    with TestClient(create_app(platform.settings, platform)) as client:
        for change in ({"target_id": "foreign"}, {"target_enrollment_revision": "sha256:" + "c" * 64},
                       {"recipe_revision": "sha256:" + "d" * 64}):
            response = client.post(path, headers=headers(), json={**body, **change})
            assert response.status_code == 409 and response.json()["detail"]["code"] == "recipe_binding_mismatch"
        assert client.post(path, headers=headers(), json={**body, "task": "injected"}).status_code == 422
        assert rows(platform) == 0
        assert client.post(path, headers=headers(), json=body).status_code == 201
        changed = client.post(path, headers=headers(), json={**body, "source_revision": "e" * 40})
        assert changed.status_code == 409 and changed.json()["detail"]["code"] == "idempotency_conflict"
        assert rows(platform) == 1
        platform.inhibit("change-assessment", "operator maintenance")
        denied = client.post(path, headers=headers(), json={**body, "trigger_id": "event-2"})
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "grant_inhibited"
        assert rows(platform) == 1


def test_schedule_and_event_concurrent_replay_across_instances(installed):
    platform, _, recipe = installed
    restarted = Platform(platform.settings)
    restarted.initialize()
    slot = datetime.now(timezone.utc).date().isoformat()
    base = binding(platform, recipe)
    try:
        for trigger, trigger_id, source in (("schedule", slot, None), ("event", "delivery-1", HEAD)):
            gate = threading.Barrier(2)
            body = {**base, "trigger": trigger, "trigger_id": trigger_id, "source_revision": source}
            def launch(owner):
                gate.wait(timeout=10)
                return run_occurrence(owner, recipe["id"], body).id
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs = list(pool.map(launch, (platform, restarted)))
            assert jobs[0] == jobs[1]
        assert rows(restarted) == 2
        tick(restarted)
        tick(platform)
        assert rows(platform) == 2
        assert platform.db.verify_audit()["valid"]
    finally:
        restarted.db.engine.dispose()


def test_pause_generation_and_restart_recover_only_admitted_occurrences(installed):
    platform, bundle, recipe = installed
    body = binding(platform, recipe, trigger="manual", trigger_id="initial")
    first = run_occurrence(platform, recipe["id"], body)
    pause = {key: value for key, value in body.items() if key not in ("trigger", "trigger_id")}
    path = "/api/operator-recipes/update-review"
    with TestClient(create_app(platform.settings, platform)) as client:
        assert client.post(path + "/pause", headers=headers(), json={**pause, "reason": "review"}).status_code == 200
    restarted = Platform(platform.settings)
    restarted.initialize()
    try:
        tick(restarted)
        assert run_occurrence(restarted, recipe["id"], body).id == first.id
        with pytest.raises(PlatformError, match="paused"):
            run_occurrence(restarted, recipe["id"], {**body, "trigger_id": "paused"})
        assert rows(restarted) == 1
        updated = copy.deepcopy(bundle)
        updated["metadata"]["description"] = "Unrelated revision"
        Path(restarted.settings.bundle_path).write_text(yaml.safe_dump(updated))
        restarted.reload(restarted.settings.bundle_path)
        assert run_occurrence(restarted, recipe["id"], body).id == first.id
        with pytest.raises(PlatformError) as stale:
            run_occurrence(restarted, recipe["id"], {**body, "trigger_id": "stale"})
        assert stale.value.code == "revision_superseded"
        with TestClient(create_app(restarted.settings, restarted)) as client:
            assert client.get("/api/operator-recipes", headers=headers()).json()["items"][0]["availability"] == "paused"
            assert client.post(path + "/resume", headers=headers(), json={**pause, "reason": "resume"}).status_code == 409
            current = binding(restarted, recipe)
            assert client.post(path + "/resume", headers=headers(), json={**current, "reason": "resume"}).status_code == 200
        assert run_occurrence(restarted, recipe["id"], {**body, **current, "trigger_id": "resumed"}).id != first.id
        assert rows(restarted) == 2
    finally:
        restarted.db.engine.dispose()


def test_lifespan_scheduler_explicit_opt_in(installed):
    platform, _, _ = installed
    assert rows(platform) == 0
    with TestClient(create_app(platform.settings, platform)) as client:
        assert client.get("/api/operator-recipes", headers=headers()).json()["scheduler_enabled"] is False
    assert rows(platform) == 0
    platform.settings.operator_recipes_scheduler_enabled = True
    with TestClient(create_app(platform.settings, platform)) as client:
        expiry = time.monotonic() + 10
        while rows(platform) == 0 and time.monotonic() < expiry:
            time.sleep(0.02)
        status = client.get("/api/operator-recipes", headers=headers()).json()
        assert status["scheduler_enabled"] is True
        assert len(status["occurrences"]) == 1 and status["occurrences"][0]["trigger"] == "schedule"
    with TestClient(create_app(platform.settings, platform)):
        pass
    assert rows(platform) == 1


def test_persisted_recipe_task_mismatch_refused_at_execution(installed):
    platform, _, recipe = installed
    job = run_occurrence(platform, recipe["id"], binding(platform, recipe, trigger="manual", trigger_id="run-1"))
    with platform.db.sessions.begin() as session:
        row = session.get(Job, job.id)
        row.task += " changed task"
    with platform.db.sessions() as session:
        row = session.get(Job, job.id)
        with pytest.raises(PlatformError) as denied:
            platform.authorize_existing_job(session, row)
        assert denied.value.code == "recipe_binding_mismatch"


def test_early_or_past_schedule_slot_never_creates_work(installed):
    platform, _, recipe = installed
    with pytest.raises(PlatformError) as denied:
        run_occurrence(platform, recipe["id"], binding(platform, recipe, trigger="schedule", trigger_id="2000-01-01"))
    assert denied.value.code == "schedule_not_due" and rows(platform) == 0


@pytest.mark.parametrize("mutation", [
    lambda recipe: recipe.update(grant_id="not-installed"),
    lambda recipe: recipe.update(input_class="C3"),
    lambda recipe: recipe.update(schedule_utc="24:00"),
    lambda recipe: recipe.update(target={"id": "foreign", "enrollment_revision": "latest"}),
])
def test_invalid_recipe_policy_refused(mutation):
    bundle, _ = load_bundle(ROOT / "config/platform.local.yaml")
    recipe = {"id": "review", "grant_id": "change-assessment", "input_class": "C2",
              "task": "Review frozen sample", "target": {"id": "fixture", "enrollment_revision": "sha256:" + "b" * 64}}
    mutation(recipe)
    bundle["operator_recipes"] = [recipe]
    with pytest.raises(PolicyError):
        validate_bundle(bundle)


def test_hosted_recipe_definitions_and_scheduler_are_refused(tmp_path):
    from sovite.hosting import compile_bundle
    from test_hosting import build_hosted

    settings, platform, bundle, envelope = build_hosted(tmp_path)
    try:
        bundle["operator_recipes"] = [{"id": "review", "grant_id": "change-assessment", "input_class": "C1",
            "task": "Review frozen sample", "target": {"id": "fixture", "enrollment_revision": "sha256:" + "b" * 64}}]
        with pytest.raises(PolicyError, match="Hosted operator recipes"):
            compile_bundle(bundle, envelope)
        with pytest.raises(ValueError, match="private installation"):
            Settings(hosting_envelope_path=settings.hosting_envelope_path, operator_recipes_scheduler_enabled=True)
    finally:
        platform.db.engine.dispose()


def test_helm_scheduler_is_opt_in():
    import shutil
    import subprocess

    helm = shutil.which("helm")
    if not helm:
        pytest.skip("Helm is required")
    chart = ROOT / "deploy/helm/sovite"
    for enabled in (False, True):
        output = subprocess.run([helm, "template", "sovite", str(chart), "--set",
                                 "control.operatorRecipesSchedulerEnabled=" + str(enabled).lower()],
                                check=True, text=True, capture_output=True).stdout
        deployments = [doc for doc in yaml.safe_load_all(output) if doc and doc.get("kind") == "Deployment"]
        settings = {}
        for deployment in deployments:
            for container in deployment["spec"]["template"]["spec"]["containers"]:
                for env in container.get("env", []):
                    if env["name"] == "SOVITE_OPERATOR_RECIPES_SCHEDULER_ENABLED":
                        settings[container["name"]] = env["value"]
        assert settings == ({"control": "true"} if enabled else {})
