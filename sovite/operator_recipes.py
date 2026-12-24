"""Private operator automation, admitted through the existing task owner.

An occurrence is a Job. The same owner transaction records its identity,
resolved grant and provenance, so there is no separate dispatch ledger or
crash window between recording a trigger and admitting its task.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timezone

from sqlalchemy import select

from .db import BundleRevision, Job, MetadataRow, digest
from .service import PlatformError, job_dict


SCHEMA = "sovite.operator-occurrence/v1"
LOG = logging.getLogger(__name__)


def recipe_revision(recipe: dict) -> str:
    return "sha256:" + digest(recipe)


def _get_recipe(bundle: dict, recipe_id: str) -> dict:
    for recipe in bundle.get("operator_recipes", []):
        if recipe["id"] == recipe_id:
            return recipe
    raise PlatformError("recipe_unavailable", "The specified recipe is unavailable", 404)


def _private(platform):
    if platform.settings.hosting_envelope_path:
        raise PlatformError("recipe_unavailable", "Operator recipes require a private installation", 403)


def _pause_key(recipe_id: str) -> str:
    return "recipe_pause_" + digest(recipe_id)


def _paused(session, recipe_id: str) -> dict:
    row = session.get(MetadataRow, _pause_key(recipe_id))
    return row.value if row is not None else {"paused": False}


def scheduled_slot(recipe: dict, now: datetime | None = None) -> str | None:
    """The current UTC day's slot only. Older missed days are not backfilled."""
    now = now or datetime.now(timezone.utc)
    at = recipe.get("schedule_utc")
    if at is None or now.strftime("%H:%M") < at:
        return None
    return now.date().isoformat()


def _assert_binding(recipe: dict, binding: dict) -> None:
    if (binding.get("recipe_revision") != recipe_revision(recipe)
            or binding.get("target_id") != recipe["target"]["id"]
            or binding.get("target_enrollment_revision") != recipe["target"]["enrollment_revision"]):
        raise PlatformError("recipe_binding_mismatch", "The recipe or declared target differs from the requested binding")


def occurrence_identity(binding: dict) -> dict:
    return {key: binding[key] for key in (
        "recipe_id", "recipe_revision", "target_id", "target_enrollment_revision", "trigger", "trigger_id")}


def _prepare(recipe: dict, generation: str, binding: dict) -> tuple[dict, str]:
    _assert_binding(recipe, binding)
    trigger, trigger_id = binding.get("trigger"), binding.get("trigger_id")
    if (not isinstance(trigger_id, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", trigger_id) is None):
        raise PlatformError("invalid_trigger_id", "The trigger identity is invalid", 422)
    if trigger == "schedule":
        if ("schedule_utc" not in recipe
                or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", trigger_id) is None):
            raise PlatformError("trigger_unavailable", "The recipe has no matching daily schedule", 422)
    elif trigger == "event":
        if not recipe.get("event_enabled", False):
            raise PlatformError("trigger_unavailable", "This recipe does not permit event occurrences", 403)
    elif trigger != "manual":
        raise PlatformError("invalid_trigger", "The trigger kind is invalid", 422)
    supplied = binding.get("source_revision")
    configured = recipe.get("source_revision")
    if supplied is not None and (not isinstance(supplied, str)
            or re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", supplied) is None):
        raise PlatformError("invalid_source_revision", "Use an exact Git source revision", 422)
    if configured is not None and supplied is not None and supplied != configured:
        raise PlatformError("recipe_source_mismatch", "The source revision differs from the configured recipe")
    if trigger == "schedule" and supplied is not None and supplied != configured:
        raise PlatformError("recipe_source_mismatch", "Scheduled work uses only the configured source revision")
    revision = configured or supplied
    if trigger == "event" and revision is None:
        raise PlatformError("source_revision_required", "Event occurrences require an exact source revision", 422)
    occurrence = {"schema": SCHEMA, "recipe_id": recipe["id"],
                  "recipe_revision": recipe_revision(recipe), "generation": generation,
                  "target_id": recipe["target"]["id"],
                  "target_enrollment_revision": recipe["target"]["enrollment_revision"],
                  "trigger": trigger, "trigger_id": trigger_id,
                  "source_revision": revision,
                  "source_basis": "configured" if configured else "operator_supplied" if supplied else "unknown"}
    # The caller cannot inject instructions, arbitrary context, or a destination.
    # The declared target and source are context references, not observations or
    # credentials. The selected grant must permit their data class.
    task = json.dumps({"instructions": recipe["task"], "target": recipe["target"],
                       "source_revision": revision, "source_basis": occurrence["source_basis"]},
                      ensure_ascii=False, separators=(",", ":"))
    return occurrence, task


def run_occurrence(platform, recipe_id: str, binding: dict, *, actor: str = "operator") -> Job:
    _private(platform)
    generation = binding.get("expected_generation")
    # Immutable definitions allow exact replay after another generation is
    # activated. Platform.submit rechecks the active generation before any
    # NEW admission and can recover an existing receipt with no re-admission.
    with platform.db.sessions() as session:
        row = session.get(BundleRevision, generation)
        if row is None:
            raise PlatformError("configuration_missing", "The recipe generation is unavailable", 404)
        recipe = _get_recipe(row.bundle, recipe_id)
    occurrence, task = _prepare(recipe, generation, binding)
    key = digest(occurrence_identity(occurrence))
    return platform.submit(recipe["grant_id"], task, actor, key, recipe["input_class"],
                           is_operator=True, expected_generation=generation,
                           operator_occurrence=occurrence)


def check_binding(platform, session, occurrence: dict, *, grant_id: str, task: str,
                  input_class: str | None, expected_generation: str | None) -> dict:
    """Check the exact recipe provenance and task at the owner boundary."""
    _private(platform)
    bundle, generation = platform.active(session)
    if expected_generation != generation:
        raise PlatformError("revision_superseded", "The recipe generation is no longer active")
    if not isinstance(occurrence, dict):
        raise PlatformError("recipe_binding_mismatch", "Occurrence provenance is invalid")
    recipe = _get_recipe(bundle, occurrence.get("recipe_id"))
    expected, expected_task = _prepare(recipe, generation, occurrence)
    if (expected != occurrence or task != expected_task or recipe["grant_id"] != grant_id
            or recipe["input_class"] != input_class):
        raise PlatformError("recipe_binding_mismatch", "The occurrence does not match the installed recipe")
    return recipe


def check_admission(platform, session, occurrence: dict, *, grant_id: str, task: str,
                    input_class: str | None, expected_generation: str | None) -> None:
    """Revalidate under Platform.submit's authority lock, after replay lookup."""
    recipe = check_binding(platform, session, occurrence, grant_id=grant_id, task=task,
                           input_class=input_class, expected_generation=expected_generation)
    if _paused(session, recipe["id"])["paused"]:
        raise PlatformError("recipe_paused", "The recipe is paused", 403)
    if occurrence["trigger"] == "schedule" and scheduled_slot(recipe) != occurrence["trigger_id"]:
        raise PlatformError("schedule_not_due", "The requested UTC daily slot is not due")


def set_paused(platform, recipe_id: str, binding: dict, *, paused: bool, actor: str) -> dict:
    _private(platform)
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        bundle, generation = platform.active(session)
        if generation != binding.get("expected_generation"):
            raise PlatformError("revision_superseded", "The recipe generation is no longer active")
        recipe = _get_recipe(bundle, recipe_id)
        _assert_binding(recipe, binding)
        key = _pause_key(recipe_id)
        current = session.get(MetadataRow, key)
        value = {"paused": paused, "reason": binding["reason"], "generation": generation}
        if current is None:
            session.add(MetadataRow(key=key, value=value))
        elif current.value == value:
            return value
        else:
            current.value = value
        platform.db.audit(session, actor, "recipe.paused" if paused else "recipe.resumed", recipe_id,
                          {"recipe_revision": recipe_revision(recipe), "generation": generation,
                           "reason": binding["reason"]})
        return value


def list_recipes(platform, *, actor: str) -> dict:
    if platform.settings.hosting_envelope_path:
        return {"items": [], "occurrences": [], "availability": "unavailable",
                "reason": "private_installation_required", "scheduler_enabled": False}
    with platform.db.sessions() as session:
        bundle, generation = platform.active(session)
        items = []
        for recipe in bundle.get("operator_recipes", []):
            pause = _paused(session, recipe["id"])
            preview = None
            try:
                resolved = platform.authorize(session, recipe["grant_id"], actor,
                                              recipe["input_class"], generation=generation,
                                              is_operator=True)
                code = None
                preview = {"model_id": resolved["model"]["id"],
                           "harness_id": resolved["harness"]["id"],
                           "compute_id": resolved["compute"]["id"]}
            except PlatformError as exc:
                code = exc.code
            items.append({"id": recipe["id"], "name": recipe.get("name", recipe["id"]),
                          "description": recipe.get("description"),
                          "recipe_revision": recipe_revision(recipe), "generation": generation,
                          "grant_id": recipe["grant_id"], "input_class": recipe["input_class"],
                          "target": recipe["target"], "target_observation": "unknown",
                          "source_revision": recipe.get("source_revision"),
                          "schedule_utc": recipe.get("schedule_utc"),
                          "current_slot": scheduled_slot(recipe),
                          "event_enabled": recipe.get("event_enabled", False),
                          "availability": "paused" if pause["paused"] else "unavailable" if code else "available",
                          "pause": pause, "admission_error": code, "preview": preview})
        recent = session.scalars(select(Job).where(
            Job.resolved["operator_occurrence"]["schema"].as_string() == SCHEMA)
            .order_by(Job.created_at.desc(), Job.id).limit(100)).all()
        occurrences = [{**row.resolved["operator_occurrence"], "job": job_dict(row)} for row in recent]
    return {"items": items, "occurrences": occurrences, "availability": "available",
            "scheduler_enabled": platform.settings.operator_recipes_scheduler_enabled}


def tick(platform) -> None:
    """One restart-safe scheduler pass; missed earlier UTC days are skipped."""
    _private(platform)
    with platform.db.sessions() as session:
        bundle, generation = platform.active(session)
    for recipe in bundle.get("operator_recipes", []):
        slot = scheduled_slot(recipe)
        if slot is None:
            continue
        try:
            run_occurrence(platform, recipe["id"], {
                "expected_generation": generation, "recipe_revision": recipe_revision(recipe),
                "target_id": recipe["target"]["id"],
                "target_enrollment_revision": recipe["target"]["enrollment_revision"],
                "trigger": "schedule", "trigger_id": slot})
        except PlatformError as exc:
            LOG.info("Recipe daily occurrence did not admit (%s)", exc.code)


async def scheduler(platform, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(tick, platform)
        except Exception as exc:
            # Database or configuration outages are retried; a lack of a row
            # cannot establish that an occurrence succeeded.
            LOG.warning("Recipe scheduler pass unavailable (%s)", type(exc).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=30)
        except asyncio.TimeoutError:
            pass
