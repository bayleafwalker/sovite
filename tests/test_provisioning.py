"""Declarative review, current authority, and work state are different records."""
import asyncio
import copy
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sovite import policy
from sovite.api import create_app
from sovite.provisioning import plan_bundle
from sovite.service import Platform, PlatformError
from sovite.worker import Worker
from test_backend import setup
from test_hosting import ACTIVATOR, AUTHOR, build_hosted, control_transport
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
