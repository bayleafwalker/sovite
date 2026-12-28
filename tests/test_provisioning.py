"""Declarative review, current authority, and work state are different records."""
import asyncio
import copy
import json
from pathlib import Path
from dataclasses import replace
import os
import uuid

from sqlalchemy import create_engine, select
from sovite.db import AuditEvent, GrantState, MetadataRow
from sovite.qualification import current_qualification, key_digest

import pytest
from fastapi.testclient import TestClient

from sovite import policy
from sovite.api import create_app
from sovite.provisioning import plan_bundle
from sovite.service import Platform, PlatformError
from sovite.worker import Worker
from test_backend import setup
from test_hosting import ACTIVATOR, AUTHOR, OPERATOR, build_hosted, control_transport, qualify
from sovite import control_client


ROOT = Path(__file__).resolve().parents[1]


def refusals(platform):
    # A new session reads only what was committed.
    with platform.db.sessions() as session:
        return list(session.scalars(select(AuditEvent).where(
            AuditEvent.action == "configuration.activation_refused").order_by(AuditEvent.sequence)))


def postgres_url():
    url = os.environ.get("SOVITE_TEST_POSTGRES_URL")
    if not url:
        if os.environ.get("SOVITE_PROVISIONING_REQUIRE_PG") == "1":
            pytest.fail("SOVITE_TEST_POSTGRES_URL is required")
        pytest.skip("SOVITE_TEST_POSTGRES_URL is unset")
    return url


@pytest.fixture(params=["sqlite", "postgresql"])
def owner(request, tmp_path):
    """An initialized development installation on each supported database."""
    from sovite.settings import Settings
    settings = Settings(database_url=f"sqlite:///{tmp_path}/owner.db", artifact_path=str(tmp_path / "artifacts"),
        bundle_path=str(ROOT / "config/platform.local.yaml"), require_qualification=False)
    admin = None
    if request.param == "postgresql":
        settings.database_url, settings.database_schema = postgres_url(), "provision_test_" + uuid.uuid4().hex
        admin = create_engine(settings.database_url)
        with admin.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{settings.database_schema}"')
    platform = Platform(settings)
    try:
        platform.db.migrate()
        platform.initialize()
        yield platform
    finally:
        platform.db.engine.dispose()
        if admin is not None:
            with admin.begin() as connection:
                connection.exec_driver_sql(f'DROP SCHEMA "{settings.database_schema}" CASCADE')
            admin.dispose()


def variant(original, version, **changes):
    desired = copy.deepcopy(original)
    desired["metadata"]["version"] = version
    desired.update(changes)
    return desired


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
    assert report["reorder_only"]
    desired["agents"][0]["instructions"] = "changed as well"
    assert not plan_bundle(original, desired)["reorder_only"]
    assert not plan_bundle(original, original)["reorder_only"]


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
    platform.initialize(bootstrap=False)
    with pytest.raises(PlatformError) as refused:
        platform.activate("sha256:" + "b" * 64, expected_current="sha256:" + "a" * 64)
    assert refused.value.code == "configuration_changed"
    assert [(event.target, event.detail) for event in refusals(platform)] == [("sha256:" + "b" * 64, {
        "reason": "configuration_changed", "expected_current": "sha256:" + "a" * 64, "observed_current": None})]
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
    url = postgres_url()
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
        loser = next(generation for generation in candidates if generation != winner)
        assert [(event.target, event.detail) for event in refusals(platform)] == [(loser, {
            "reason": "configuration_changed", "expected_current": baseline, "observed_current": winner})]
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


def test_refusal_is_recorded_after_rollback_and_changes_nothing_else(owner):
    original, baseline = owner.active()
    queued = owner.submit("incident-forensics", "synthetic work", "cloud-codex", "queued")
    current = owner.compile(variant(original, "current"))
    proposed = owner.compile(variant(original, "proposed"))
    owner.activate(current, expected_current=baseline)
    waiting = owner.submit("incident-forensics", "synthetic work", "cloud-codex", "waiting")

    with pytest.raises(PlatformError) as refused:
        owner.activate(proposed, expected_current=baseline)
    assert (refused.value.code, refused.value.status) == ("configuration_changed", 409)

    [event] = refusals(owner)
    assert (event.actor, event.target, event.detail) == ("operator", proposed, {
        "reason": "configuration_changed", "expected_current": baseline, "observed_current": current})
    assert owner.active()[1] == current
    assert owner.get_job(queued.id).status == "blocked"
    assert owner.get_job(waiting.id).status == "queued"
    with owner.db.sessions() as session:
        assert session.scalars(select(AuditEvent.target).where(
            AuditEvent.action == "configuration.activated")).all() == [current]
    assert owner.db.verify_audit()["valid"]


def test_refusal_inside_a_caller_transaction_leaves_no_partial_activation(owner):
    original, baseline = owner.active()
    desired = variant(original, "proposed")
    proposed = owner.compile(desired)
    with pytest.raises(PlatformError, match="expected generation"):
        with owner.db.sessions.begin() as session:
            owner.db.authority_lock(session)
            owner.activate_bundle(session, desired, proposed, expected_current=proposed)
    assert owner.active()[1] == baseline and not refusals(owner)


def test_refusal_record_never_keeps_text_that_is_not_a_generation(owner):
    baseline = owner.active()[1]
    for generation, expected in ((baseline, "a-pasted-credential"), ("a-pasted-credential", baseline)):
        with pytest.raises(PlatformError):
            owner.activate(generation, expected_current=expected)
    with owner.db.sessions() as session:
        rows = session.scalars(select(AuditEvent)).all()
        assert "a-pasted-credential" not in json.dumps([[row.target, row.detail] for row in rows])
    first, second = refusals(owner)
    assert first.detail["expected_current"] == "invalid" and second.target == "invalid"


def test_reorder_only_change_needs_an_explicit_override(owner):
    original, baseline = owner.active()
    queued = owner.submit("incident-forensics", "synthetic work", "cloud-codex", "queued")
    reordered = copy.deepcopy(original)
    reordered["agents"].reverse()
    proposed = owner.compile(reordered)
    for guard in ({"expected_current": baseline}, {}):
        with pytest.raises(PlatformError) as refused:
            owner.activate(proposed, **guard)
        assert refused.value.code == "reorder_only"
    assert [event.detail["reason"] for event in refusals(owner)] == ["reorder_only"] * 2
    assert owner.active()[1] == baseline
    assert owner.get_job(queued.id).status == "queued"

    owner.activate(proposed, expected_current=baseline, allow_reorder_only=True)
    assert owner.active()[1] == proposed
    assert owner.get_job(queued.id).status == "blocked"
    # A reorder together with a real change is an ordinary change.
    owner.activate(owner.compile(variant(original, "changed")), expected_current=proposed)


def test_reordering_under_a_changed_envelope_is_a_real_change(tmp_path):
    settings, platform, original, envelope = build_hosted(tmp_path)
    baseline = platform.active()[1]
    envelope["revision"] += 1
    Path(settings.hosting_envelope_path).write_text(json.dumps(envelope))
    target = platform.compile(original, "author")
    assert platform.activate(target, "activator", expected_current=baseline) == target


def test_active_enforced_installation_requires_the_expected_generation(owner, tmp_path):
    baseline = owner.active()[1]
    (tmp_path / "hosted").mkdir()
    enforced = build_hosted(tmp_path / "hosted")[2]
    assert enforced["mode"] == "enforced" and not owner.settings.hosting_envelope_path
    changed = variant(enforced, "changed")
    owner.settings.require_qualification = True
    # Development installations keep working without the guard, also into enforced mode.
    first, second = owner.compile(enforced), owner.compile(changed)
    owner.activate(first)
    with pytest.raises(PlatformError) as refused:
        owner.activate(second)
    assert (refused.value.code, refused.value.status) == ("precondition_required", 428)
    # Leaving enforced mode is a change of the enforced installation too.
    with pytest.raises(PlatformError):
        owner.activate(baseline)
    assert [(event.target, event.detail["observed_current"]) for event in refusals(owner)] == [
        (second, first), (baseline, first)]
    owner.activate(first)
    owner.activate(second, expected_current=first)
    assert owner.active()[1] == second


def test_hosted_unguarded_route_initializes_but_does_not_change(tmp_path):
    settings, platform, original, _ = build_hosted(tmp_path)
    baseline = platform.active()[1]
    desired = platform.compile(variant(original, "changed"), "author")
    env = {"SOVITE_CONTROL_URL": "https://control.example", "SOVITE_ACTIVATOR_TOKEN": ACTIVATOR}
    with TestClient(create_app(settings, platform)) as client:
        transport = control_transport(client)
        with pytest.raises(control_client.ControlError, match="428: .*--expected-current"):
            control_client.activate_command(desired, env=env, transport=transport)
        assert platform.active()[1] == baseline
        audit = client.get("/api/audit", headers={"Authorization": "Bearer " + OPERATOR}).json()["items"]
        event = next(item for item in audit if item["action"] == "configuration.activation_refused")
        assert (event["actor"], event["target"]) == ("activator", desired)
        assert event["detail"] == {"reason": "precondition_required", "expected_current": None, "observed_current": baseline}

        with platform.db.sessions.begin() as session:
            session.delete(session.get(MetadataRow, "active_generation"))
        assert control_client.activate_command(desired, env=env, transport=transport)["generation"] == desired

        reordered = variant(original, "changed")
        reordered["data_classes"].reverse()
        target = platform.compile(reordered, "author")
        assert target != desired
        with pytest.raises(control_client.ControlError, match="409: .*--allow-reorder-only"):
            control_client.activate_command(target, expected_current=desired, env=env, transport=transport)
        control_client.activate_command(target, expected_current=desired, allow_reorder_only=True,
            env=env, transport=transport)
    assert platform.active()[1] == target


def test_client_reports_refusals_with_fixed_text_only():
    import httpx
    env = {"SOVITE_CONTROL_URL": "https://control.example", "SOVITE_ACTIVATOR_TOKEN": ACTIVATOR}
    generation = "sha256:" + "a" * 64
    for body in ({"detail": {"code": "PRIVATE-CANARY"}}, {"detail": {"code": ["PRIVATE-CANARY"]}},
                 ["PRIVATE-CANARY"], {"detail": {"code": "reorder_only", "message": "PRIVATE-CANARY"}}):
        with pytest.raises(control_client.ControlError, match="409") as refused:
            control_client.activate_command(generation, expected_current=generation, env=env,
                transport=httpx.MockTransport(lambda request: httpx.Response(409, json=body)))
        assert "PRIVATE-CANARY" not in str(refused.value)


def run_cli(monkeypatch, *arguments):
    import sys
    from sovite import cli
    monkeypatch.setattr(sys, "argv", ["sovite", *map(str, arguments)])
    cli.main()


def test_cli_plan_refuses_reorder_only(tmp_path, monkeypatch, capsys):
    baseline, desired = ROOT / "config/platform.local.yaml", tmp_path / "desired.yaml"
    reordered = bundle()
    reordered["agents"].reverse()
    desired.write_text(json.dumps(reordered))
    with pytest.raises(SystemExit) as refused:
        run_cli(monkeypatch, "provision-plan", "--baseline", baseline, "--desired", desired)
    output = capsys.readouterr()
    assert refused.value.code == 1 and json.loads(output.out)["reorder_only"]
    assert "--allow-reorder-only" in output.err
    run_cli(monkeypatch, "provision-plan", "--baseline", baseline, "--desired", desired, "--allow-reorder-only")


@pytest.mark.parametrize("command", ["activate", "reload"])
def test_local_cli_guards_and_records(setup, tmp_path, monkeypatch, capsys, command):
    from sovite.settings import Settings
    settings, platform, original = setup
    monkeypatch.setattr(Settings, "from_env", lambda **kwargs: settings)
    baseline = platform.active()[1]
    path = tmp_path / "desired.yaml"
    path.write_text(json.dumps(variant(original, "changed")))
    generation = platform.compile(variant(original, "changed"))
    argument = generation if command == "activate" else path
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, command, argument, "--expected-current", "sha256:" + "0" * 64)
    assert json.loads(capsys.readouterr().err)["code"] == "configuration_changed"
    assert [event.target for event in refusals(platform)] == [generation]
    run_cli(monkeypatch, command, argument, "--expected-current", baseline)
    assert platform.active()[1] == generation


@pytest.mark.parametrize("command", ["activate", "reload"])
def test_help_labels_the_guard_as_compare_and_set_only(monkeypatch, capsys, command):
    monkeypatch.setenv("COLUMNS", "1000")  # Wrapping splits hyphenated words.
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, command, "--help")
    text = " ".join(capsys.readouterr().out.split())
    assert "compare-and-set only" in text and "does not check that the change was reviewed" in text


def test_failure_to_record_a_refusal_is_loud_and_changes_nothing(setup, monkeypatch):
    _, platform, original = setup
    baseline = platform.active()[1]
    proposed = platform.compile(variant(original, "proposed"))

    def unavailable(*args, **kwargs):
        raise RuntimeError("audit storage unavailable")

    monkeypatch.setattr(platform.db, "audit", unavailable)
    with pytest.raises(RuntimeError, match="audit storage unavailable"):
        platform.activate(proposed, expected_current=proposed)
    assert platform.active()[1] == baseline
