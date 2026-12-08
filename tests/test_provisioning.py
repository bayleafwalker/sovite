"""Declarative review, current authority, and work state are different records."""
import asyncio
import copy
import json
from pathlib import Path
from dataclasses import replace
import os
import uuid

from sqlalchemy import create_engine, select
from sovite.db import AuditEvent, GrantState
from sovite.qualification import current_qualification, key_digest

import pytest
from fastapi.testclient import TestClient

from sovite import policy
from sovite.api import create_app
from sovite.provisioning import plan_bundle
from sovite.service import Platform, PlatformError
from sovite.worker import Worker
from test_backend import setup
from test_hosting import ACTIVATOR, AUTHOR, build_hosted, control_transport, qualify
from sovite import control_client


ROOT = Path(__file__).resolve().parents[1]


def bundle():
    return policy.load_bundle(ROOT / "config/platform.local.yaml")[0]


def test_noop_and_revision_changes_do_not_assert_deployment_or_permission():
    original = bundle()
    assert not plan_bundle(original, original)["generation_changed"]
    desired = copy.deepcopy(original)
    desired["agents"][0]["instructions"] = "PRIVATE-DECLARATION-CANARY"
    desired["grants"][1]["enabled"] = False
    report = plan_bundle(original, desired)
    assert report["generation_changed"]
    assert report["resource_changes"] == [
        {"section": "agents", "id": desired["agents"][0]["id"], "action": "change"},
        {"section": "grants", "id": desired["grants"][1]["id"], "action": "change"},
    ]
    assert "PRIVATE-DECLARATION-CANARY" not in json.dumps(report)
    assert all(value is False for value in report["assertions"].values())
    assert report["activation_effect"]["requests_old_running_work_cancellation"]
    assert original["agents"][0]["instructions"] != desired["agents"][0]["instructions"]


def test_reordering_is_not_mistaken_for_same_generation():
    original = bundle()
    desired = copy.deepcopy(original)
    desired["agents"].reverse()
    report = plan_bundle(original, desired)
    assert report["generation_changed"] and not report["resource_changes"]
    assert report["reordered_sections"] == ["agents"]


def test_removed_and_added_resource_and_invalid_bundle():
    original = bundle()
    desired = copy.deepcopy(original)
    desired["grants"] = desired["grants"][:1]
    new = copy.deepcopy(desired["grants"][0])
    new["id"] = "new-grant"
    desired["grants"].append(new)
    assert [x["action"] for x in plan_bundle(original, desired)["resource_changes"]] == ["remove", "add"]
    desired["grants"][0]["agent"] = "missing"
    with pytest.raises(policy.PolicyError):
        plan_bundle(original, desired)


def test_reviewed_activation_retains_independent_work_and_authority(setup):
    _, platform, original = setup
    active = platform.active()[1]
    # Each caller owns a distinct request; a shared idempotency key does not
    # make unrelated work the same job or turn a receipt into authority.
    a = platform.submit("incident-forensics", "first synthetic work", "cloud-codex", "same")
    b = platform.submit("incident-forensics", "second synthetic work", "operations", "same")
    assert a.id != b.id
    assert asyncio.run(Worker(platform).run_once())
    a, b = platform.get_job(a.id), platform.get_job(b.id)
    completed, pending = (a, b) if a.status == "completed" else (b, a)
    assert completed.status == "completed" and pending.status == "queued"
    with pytest.raises(PlatformError):
        platform.public_status(completed.receipt, pending.caller)
    desired = copy.deepcopy(original)
    desired["metadata"]["version"] = "reviewed"
    plan = plan_bundle(original, desired)
    proposed = platform.compile(desired)
    assert proposed == plan["desired_generation"]
    # Compiling and reviewing do not affect jobs or current generation.
    assert platform.active()[1] == active
    assert platform.get_job(pending.id).status == "queued"
    intervening = copy.deepcopy(original)
    intervening["metadata"]["version"] = "intervening"
    intervening_generation = platform.compile(intervening)
    platform.activate(intervening_generation, expected_current=active)
    with pytest.raises(PlatformError) as stale:
        platform.activate(proposed, expected_current=active)
    assert stale.value.code == "configuration_changed"
    assert platform.active()[1] == intervening_generation
    assert platform.get_job(pending.id).status == "blocked"
    assert platform.get_job(completed.id).status == "completed"
    assert platform.public_status(completed.receipt, completed.caller)["status"] == "unavailable"
    # Current operational inhibits survive generation changes.
    platform.inhibit("incident-forensics", "hold")
    platform.activate(proposed, expected_current=intervening_generation)
    with pytest.raises(PlatformError) as denied:
        platform.submit("incident-forensics", "third", "cloud-codex", "third")
    assert denied.value.code == "grant_inhibited"
    assert platform.active()[1] == proposed


def test_hosted_guard_uses_distinct_route_and_enforces_roles(tmp_path):
    settings, platform, original, envelope = build_hosted(tmp_path)
    baseline = platform.active()[1]
    desired = copy.deepcopy(original)
    desired["metadata"]["version"] = "reviewed"
    plan = plan_bundle(original, desired, baseline_envelope=envelope, desired_envelope=envelope)
    assert plan["baseline_generation"] == baseline
    proposed = platform.compile(desired, "author")
    assert plan["desired_generation"] == proposed
    path = f"/api/bundles/{proposed}/activate-if-current/{baseline}"
    with TestClient(create_app(settings, platform)) as client:
        assert client.post(path, headers={"Authorization": "Bearer " + AUTHOR}).status_code == 403
        env = {"SOVITE_CONTROL_URL": "https://control.example", "SOVITE_ACTIVATOR_TOKEN": ACTIVATOR}
        result = control_client.activate_command(proposed, expected_current=baseline,
            env=env, transport=control_transport(client))
        assert result["generation"] == proposed
        with pytest.raises(control_client.ControlError, match="409"):
            control_client.activate_command(baseline, expected_current=baseline,
                env=env, transport=control_transport(client))
    assert platform.active()[1] == proposed


def test_guarded_initialization_does_not_bootstrap_empty_installation(tmp_path):
    from sovite.settings import Settings
    platform = Platform(Settings(database_url=f"sqlite:///{tmp_path}/empty.db",
        artifact_path=str(tmp_path / "artifacts"), bundle_path=str(ROOT / "config/platform.local.yaml"),
        require_qualification=False))
    platform.db.migrate()
    with pytest.raises(PlatformError) as not_initialized:
        platform.initialize(bootstrap=False)
    assert not_initialized.value.code == "configuration_changed"
    with pytest.raises(PlatformError) as missing:
        platform.active()
    assert missing.value.code == "not_initialized"


def test_two_reviewed_activations_can_only_have_one_winner(setup):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    _, platform, original = setup
    baseline = platform.active()[1]
    candidates = []
    for version in ("candidate-a", "candidate-b"):
        desired = copy.deepcopy(original)
        desired["metadata"]["version"] = version
        candidates.append(platform.compile(desired))
    ready = Barrier(2)

    def activate(generation):
        ready.wait(timeout=5)
        try:
            return platform.activate(generation, expected_current=baseline)
        except PlatformError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(activate, candidates))
    winner = platform.active()[1]
    assert winner in candidates
    assert sorted(results) == sorted([winner, "configuration_changed"])


def test_old_hosted_server_cannot_silently_ignore_guard():
    import httpx
    calls = []

    def old_server(request):
        calls.append(request.url.path)
        return httpx.Response(404)

    baseline = "sha256:" + "a" * 64
    desired = "sha256:" + "b" * 64
    env = {"SOVITE_CONTROL_URL": "https://control.example", "SOVITE_ACTIVATOR_TOKEN": ACTIVATOR}
    with pytest.raises(control_client.ControlError, match="404"):
        control_client.activate_command(desired, expected_current=baseline,
            env=env, transport=httpx.MockTransport(old_server))
    assert calls == [f"/api/bundles/{desired}/activate-if-current/{baseline}"]


@pytest.mark.parametrize("membership", ["add", "remove"])
@pytest.mark.parametrize("reorder", [True, False])
def test_plan_reports_relative_order_with_membership_change(membership, reorder):
    original = bundle()
    original["agents"].append(dict(original["agents"][0], id="unused-agent"))
    desired = copy.deepcopy(original)
    if membership == "add":
        desired["agents"].append(dict(desired["agents"][0], id="new-agent"))
    else:
        desired["agents"].pop()
    if reorder:
        desired["agents"][:2] = reversed(desired["agents"][:2])
    report = plan_bundle(original, desired)
    assert report["generation_changed"]
    assert report["reordered_sections"] == (["agents"] if reorder else [])


def test_recovery_hold_covers_restored_only_grants(setup):
    _, platform, original = setup
    target = platform.active()[1]
    desired = copy.deepcopy(original)
    desired["grants"] = desired["grants"][:1]
    current = platform.compile(desired)
    platform.activate(current, expected_current=target)

    assert platform.recovery_lock("Review recovery", include_generation=target) == {
        "status": "locked", "grants": 2, "generation": current,
    }
    platform.activate(target, expected_current=current)
    with platform.db.sessions() as session:
        assert all(session.get(GrantState, grant["id"]).inhibited for grant in original["grants"])
    assert platform.db.verify_audit()["valid"]


def test_recovery_hold_unknown_target_is_atomic(setup):
    _, platform, original = setup
    with pytest.raises(PlatformError) as missing:
        platform.recovery_lock("Review recovery", include_generation="sha256:" + "0" * 64)
    assert missing.value.code == "not_found"
    with platform.db.sessions() as session:
        assert not any(session.get(GrantState, grant["id"]).inhibited for grant in original["grants"])


@pytest.mark.parametrize("change", ["none", "revoked", "expired", "runtime"])
def test_rollback_qualification_is_rechecked_while_held(tmp_path, change):
    hosted = build_hosted(tmp_path)
    settings, platform, original, _ = hosted
    target = platform.active()[1]
    qualify(hosted, "platform")
    tenant = qualify(hosted, "tenant")
    desired = copy.deepcopy(original)
    desired["metadata"]["version"] = "intermediate"
    current = platform.compile(desired, "author")
    platform.activate(current, "activator", expected_current=target)
    platform.recovery_lock("Review recovery", include_generation=target)
    if change == "revoked":
        settings.qualification_revoked_keys = [key_digest(tenant.public_key)]
    elif change == "expired":
        next(entry for entry in settings.qualification_issuers if entry["role"] == "tenant")["expires_at"] = 1
    elif change == "runtime":
        settings.deployment_binding = "sha256:" + "a" * 64

    platform.activate(target, "activator", expected_current=current)
    with platform.db.sessions() as session:
        assert (current_qualification(session, settings, target, "local") is not None) == (change == "none")
        assert session.get(GrantState, "incident-forensics").inhibited


@pytest.mark.parametrize("finish_kind", ["cancelled", "result"])
def test_recovery_hold_preserves_running_cancellation(setup, finish_kind):
    _, platform, original = setup
    target = platform.active()[1]
    running = platform.submit("incident-forensics", "synthetic work", "cloud-codex", "running")
    worker = Worker(platform)
    claimed = worker.claim()
    assert claimed.id == running.id
    desired = copy.deepcopy(original)
    desired["metadata"]["version"] = "intermediate"
    current = platform.compile(desired)
    platform.activate(current, expected_current=target)
    assert platform.get_job(running.id).cancel_requested
    platform.recovery_lock("Review recovery", include_generation=target)
    platform.activate(target, expected_current=current)
    assert platform.get_job(running.id).cancel_requested
    if finish_kind == "cancelled":
        worker.finish(running.id, cancelled=True, fence=claimed.execution_fence)
    else:
        artifact = platform.store.put(running.id, {"private": "synthetic result"})
        worker.finish(running.id, artifact=artifact, fence=claimed.execution_fence)
    assert platform.get_job(running.id).status in {"blocked", "cancelled"}
    assert platform.get_job(running.id).released_at is None


def test_postgresql_guarded_activation(tmp_path):
    url = os.environ.get("SOVITE_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("SOVITE_TEST_POSTGRES_URL is unset")
    from sovite.settings import Settings
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    admin = create_engine(url)
    schema = "provision_test_" + uuid.uuid4().hex
    with admin.begin() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    settings = Settings(database_url=url, database_schema=schema,
        artifact_path=str(tmp_path / "artifacts"), bundle_path=str(ROOT / "config/platform.local.yaml"),
        require_qualification=False)
    platform = Platform(settings)
    other = Platform(replace(settings))
    try:
        platform.db.migrate()
        platform.initialize()
        original, baseline = platform.active()
        candidates = []
        for version in ("candidate-a", "candidate-b"):
            desired = copy.deepcopy(original)
            desired["metadata"]["version"] = version
            candidates.append(platform.compile(desired))
        ready = Barrier(2)

        def activate(pair):
            owner, generation = pair
            ready.wait(timeout=5)
            try:
                return owner.activate(generation, expected_current=baseline)
            except PlatformError as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(activate, zip((platform, other), candidates)))
        winner = platform.active()[1]
        assert winner in candidates
        assert sorted(results) == sorted([winner, "configuration_changed"])
        with platform.db.sessions() as session:
            events = session.scalars(select(AuditEvent).where(AuditEvent.action == "configuration.activated")).all()
            assert [event.target for event in events] == [winner]
        assert platform.db.verify_audit()["valid"]
    finally:
        other.db.engine.dispose()
        platform.db.engine.dispose()
        with admin.begin() as connection:
            connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()


def test_recovery_hold_handles_changed_hosting_envelope(tmp_path):
    settings, platform, original, envelope = build_hosted(tmp_path)
    baseline = platform.active()[1]
    envelope["revision"] += 1
    Path(settings.hosting_envelope_path).write_text(json.dumps(envelope))
    target = platform.compile(original, "author")
    assert target != baseline
    result = platform.recovery_lock("Review recovery", include_generation=target)
    assert result["generation"] == baseline
    platform.activate(target, "activator", expected_current=baseline)
    with platform.db.sessions() as session:
        assert all(session.get(GrantState, grant["id"]).inhibited for grant in original["grants"])


def test_recovery_lock_cli_include_generation(setup, monkeypatch, capsys):
    import sys
    from sovite import cli
    from sovite.settings import Settings

    settings, platform, _ = setup
    target = platform.active()[1]
    monkeypatch.setattr(Settings, "from_env", lambda **kwargs: settings)
    monkeypatch.setattr(sys, "argv", ["sovite", "recovery-lock", "--reason",
        "Review recovery", "--include-generation", target])
    cli.main()
    assert json.loads(capsys.readouterr().out)["status"] == "locked"
    with platform.db.sessions() as session:
        assert session.get(GrantState, "incident-forensics").inhibited
