"""Schedule policy, real owner admission and restart checks with a fixed clock."""
from datetime import datetime
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from sovite import operator_recipes
from sovite.api import create_app
from sovite.db import digest
from sovite.policy import PolicyError, validate_bundle
from sovite.recipe_schedules import schedule_window
from sovite.service import Platform, PlatformError
from test_operator_recipes import binding, headers, installed, rows


def window(recipe, instant):
    return schedule_window(recipe, datetime.fromisoformat(instant + "Z"))


def test_legacy_utc_never_backfills_yesterday():
    recipe = {"schedule_utc": "09:15"}
    assert window(recipe, "2026-03-29T09:14") == (None, "2026-03-29T09:15:00+00:00")
    assert window(recipe, "2026-03-29T09:15") == ("2026-03-29", "2026-03-30T09:15:00+00:00")
    assert window(recipe, "2026-03-29T23:59")[0] == "2026-03-29"
    assert window(recipe, "2026-03-30T00:00")[0] is None
    assert window({}, "2026-03-30T00:00") == (None, None)


def test_legacy_daily_slot_preserves_pre_upgrade_job_key(installed, monkeypatch):
    platform, _, recipe = installed
    monkeypatch.setattr(operator_recipes, "_now", lambda: datetime.fromisoformat("2026-03-29T09:15Z"))
    request = binding(platform, recipe, trigger="schedule", trigger_id="2026-03-29")
    job = operator_recipes.run_occurrence(platform, recipe["id"], request)
    # Pre-upgrade daily keys included both revisions but not the bundle generation.
    legacy_slot = {key: request[key] for key in (
        "recipe_revision", "target_id", "target_enrollment_revision", "trigger", "trigger_id")}
    legacy_slot["recipe_id"] = recipe["id"]
    assert job.idempotency_key == digest({
        "caller": "operator", "domain": "operator-occurrence/v1", "key": digest(legacy_slot)})


def test_weekday_is_local_and_changes_utc_offset():
    schedule = {"at": "01:30", "weekdays": ["fri", "mon"], "timezone": "Europe/Helsinki", "missed": "skip"}
    recipe = {"schedule": schedule}
    assert window(recipe, "2026-03-26T23:30:59") == ("2026-03-26T23:30Z", "2026-03-29T22:30:00+00:00")
    assert window(recipe, "2026-03-26T23:31")[0] is None
    assert window(recipe, "2026-03-27T23:30")[0] is None
    schedule["missed"] = "run_once"
    assert window(recipe, "2026-03-29T22:29")[0] == "2026-03-26T23:30Z"
    assert window(recipe, "2026-03-29T22:30")[0] == "2026-03-29T22:30Z"


def test_spring_gap_is_skipped_and_autumn_fold_has_one_slot():
    recipe = {"schedule": {"at": "03:30", "timezone": "Europe/Helsinki", "weekdays": ["sun"], "missed": "run_once"}}
    # The skipped local Sunday leaves a two-week span.
    assert window(recipe, "2026-03-29T01:30") == ("2026-03-22T01:30Z", "2026-04-05T00:30:00+00:00")
    assert window(recipe, "2026-10-25T00:29")[1] == "2026-10-25T00:30:00+00:00"
    for hour in ("00", "01"):
        assert window(recipe, f"2026-10-25T{hour}:30") == ("2026-10-25T00:30Z", "2026-11-01T01:30:00+00:00")
    recipe["schedule"]["missed"] = "skip"
    assert window(recipe, "2026-10-25T01:30")[0] is None


def test_interval_not_reset_at_midnight():
    recipe = {"schedule": {"interval_minutes": 17, "missed": "run_once"}}
    assert window(recipe, "1970-01-02T00:00") == ("1970-01-01T23:48Z", "1970-01-02T00:05:00+00:00")


def test_schedule_policy_rejects_bad_or_ambiguous_values(installed):
    _, bundle, recipe = installed
    calendar = {"at": "12:30", "missed": "skip"}
    recipe["schedule"] = calendar
    with pytest.raises(PolicyError):
        validate_bundle(bundle)  # legacy schedule also set
    del recipe["schedule_utc"]
    validate_bundle(bundle)
    for invalid in (
        {}, {"at": "09:00"}, {"interval_minutes": 1}, {**calendar, "missed": "backfill"},
        {**calendar, "at": "24:00"}, {**calendar, "timezone": "No/SuchZone"},
        {**calendar, "timezone": "../UTC"}, {**calendar, "weekdays": []},
        {**calendar, "weekdays": ["mon", "mon"]}, {**calendar, "weekdays": ["abc"]},
        {**calendar, "interval_minutes": 15}, {**calendar, "command": "run"},
        *({"interval_minutes": minutes, "missed": "skip"} for minutes in (0, 525601, 0.1, True)),
    ):
        recipe["schedule"] = invalid
        with pytest.raises(PolicyError):
            validate_bundle(bundle)


@pytest.mark.parametrize("missed", ["run_once", "skip"])
def test_restart_coalesces_or_skips_and_reports_next_run(installed, missed, monkeypatch):
    platform, bundle, recipe = installed
    del recipe["schedule_utc"]
    recipe["schedule"] = {"interval_minutes": 15, "missed": missed}
    Path(platform.settings.bundle_path).write_text(yaml.safe_dump(bundle))
    platform.reload(platform.settings.bundle_path)
    now = datetime.fromisoformat("2026-10-01T15:15:30Z")
    monkeypatch.setattr(operator_recipes, "_now", lambda: now)
    operator_recipes.tick(platform)
    assert rows(platform) == 1

    now = datetime.fromisoformat("2026-10-31T12:17Z")
    restarted = Platform(platform.settings)
    try:
        restarted.initialize()
        for slot in ("2026-10-31T12:00Z", "2026-10-31T12:30Z"):
            with pytest.raises(PlatformError) as denied:
                operator_recipes.run_occurrence(
                    restarted, recipe["id"], binding(restarted, recipe, trigger="schedule", trigger_id=slot))
            assert denied.value.code == "schedule_not_due"
        operator_recipes.tick(restarted)
        operator_recipes.tick(platform)
        assert rows(platform) == (2 if missed == "run_once" else 1)
        with TestClient(create_app(restarted.settings, restarted)) as client:
            response = client.get("/api/operator-recipes", headers=headers()).json()
            item = response["items"][0]
            assert item["schedule"] == recipe["schedule"]
            assert item["next_run_at"] == "2026-10-31T12:30:00+00:00"
            assert item["current_slot"] == ("2026-10-31T12:15Z" if missed == "run_once" else None)
            if missed == "run_once":
                assert any(row["trigger_id"] == item["current_slot"] for row in response["occurrences"])
        now = datetime.fromisoformat("2026-10-31T12:30Z")
        operator_recipes.tick(restarted)
        assert rows(platform) == (3 if missed == "run_once" else 2)
    finally:
        restarted.db.engine.dispose()


def test_recipe_edit_does_not_repeat_admitted_slot(installed, monkeypatch):
    platform, bundle, recipe = installed
    del recipe["schedule_utc"]
    recipe["schedule"] = {"interval_minutes": 15, "missed": "run_once"}
    now = datetime.fromisoformat("2026-10-01T15:22Z")
    monkeypatch.setattr(operator_recipes, "_now", lambda: now)
    path = Path(platform.settings.bundle_path)
    path.write_text(yaml.safe_dump(bundle))
    platform.reload(path)
    original = binding(platform, recipe, trigger="schedule", trigger_id="2026-10-01T15:15Z")
    operator_recipes.tick(platform)
    assert rows(platform) == 1

    recipe["task"] = "Updated task"
    recipe["target"]["enrollment_revision"] = "sha256:" + "a" * 64
    path.write_text(yaml.safe_dump(bundle))
    platform.reload(path)
    operator_recipes.tick(platform)
    assert rows(platform) == 1
    assert operator_recipes.run_occurrence(platform, recipe["id"], original).generation == original["expected_generation"]
    with pytest.raises(PlatformError) as changed:
        operator_recipes.run_occurrence(
            platform, recipe["id"], binding(platform, recipe, trigger="schedule", trigger_id=original["trigger_id"]))
    assert changed.value.code == "idempotency_conflict"

    now = datetime.fromisoformat("2026-10-01T15:31Z")
    operator_recipes.tick(platform)
    assert rows(platform) == 2


def test_missing_host_timezone_isolated_to_one_schedule(installed, monkeypatch):
    from zoneinfo import ZoneInfoNotFoundError

    platform, bundle, recipe = installed
    bundle["operator_recipes"].append({**recipe, "id": "working"})
    del recipe["schedule_utc"]
    recipe["schedule"] = {"at": "09:00", "timezone": "Europe/Helsinki", "missed": "run_once"}
    path = Path(platform.settings.bundle_path)
    path.write_text(yaml.safe_dump(bundle))
    platform.reload(path)

    def missing(zone):
        raise ZoneInfoNotFoundError(zone)

    monkeypatch.setattr("sovite.recipe_schedules.ZoneInfo", missing)
    monkeypatch.setattr(operator_recipes, "_now", lambda: datetime.fromisoformat("2026-10-01T15:22Z"))
    operator_recipes.tick(platform)
    with TestClient(create_app(platform.settings, platform)) as client:
        response = client.get("/api/operator-recipes", headers=headers())
        assert response.status_code == 200
        failed, working = response.json()["items"]
        assert failed["schedule_error"] == "schedule_timezone_unavailable"
        assert failed["current_slot"] is failed["next_run_at"] is None
        assert working["schedule_error"] is None
        assert working["current_slot"] == "2026-10-01"
        assert [row["recipe_id"] for row in response.json()["occurrences"]] == ["working"]
