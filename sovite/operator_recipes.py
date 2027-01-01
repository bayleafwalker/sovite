"""Private operator automation, admitted through the existing task owner.

An occurrence is a Job. The same owner transaction records its identity,
resolved grant and provenance, so there is no separate dispatch ledger or
crash window between recording a trigger and admitting its task.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfoNotFoundError

from sqlalchemy import select

from .db import BundleRevision, Job, MetadataRow, canonical, digest
from .recipe_schedules import schedule_window
from .policy import PolicyError, validate_bundle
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


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _schedule_window(recipe: dict, now: datetime) -> tuple[str | None, str | None]:
    try:
        return schedule_window(recipe, now)
    except ZoneInfoNotFoundError as exc:
        # A replica may lack zone data available on the validating host.
        raise PlatformError("schedule_timezone_unavailable", "Schedule time zone unavailable on this host", 503) from exc


def scheduled_slot(recipe: dict, now: datetime | None = None) -> str | None:
    return _schedule_window(recipe, now or _now())[0]


def _assert_binding(recipe: dict, binding: dict) -> None:
    if (binding.get("recipe_revision") != recipe_revision(recipe)
            or binding.get("target_id") != recipe["target"]["id"]
            or binding.get("target_enrollment_revision") != recipe["target"]["enrollment_revision"]):
        raise PlatformError("recipe_binding_mismatch", "The recipe or declared target differs from the requested binding")


def occurrence_identity(binding: dict) -> dict:
    # Rich UTC slots survive edits. The full binding stays in the request
    # digest, so a changed request conflicts rather than recovering an old job.
    # Preserve the existing receipt keys for date-only schedule_utc slots.
    if binding["trigger"] == "schedule" and "T" in binding["trigger_id"]:
        return {key: binding[key] for key in ("recipe_id", "trigger", "trigger_id")}
    return {key: binding[key] for key in (
        "recipe_id", "recipe_revision", "target_id", "target_enrollment_revision", "trigger", "trigger_id")}


def _utc(value):
    if not isinstance(value, str) or not (value.endswith("Z") or value.endswith("+00:00")):
        raise ValueError("timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp")
    return parsed.astimezone(timezone.utc)


def _packet_bytes(packet):
    try:
        return json.dumps(packet, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise PlatformError("review_packet_invalid", "The review packet is not compact UTF-8 JSON", 422) from None


def _validate_review_packet(recipe, binding, packet, packet_digest, *, fresh=False):
    config = recipe.get("review_packet")
    if config is None:
        raise PlatformError("review_packet_unavailable", "This recipe does not accept review packets", 403)
    if not isinstance(packet, dict):
        raise PlatformError("review_packet_invalid", "The review packet or digest is invalid", 422)
    raw = _packet_bytes(packet)
    if packet_digest != "sha256:" + hashlib.sha256(raw).hexdigest() or len(raw) > 65536:
        raise PlatformError("review_packet_invalid", "The review packet or digest is invalid", 422)
    try:
        if (packet["schema"] != "appservice.update-review.v1"
                or packet["collector"]["observation_kind"] != "live"
                or packet["collector"]["version"] != config["collector_version"]
                or packet["collector"]["source_digest"] != config["collector_source_digest"]
                or packet["collector"]["dependency_digests"] != config["collector_dependency_digests"]
                or type(packet["collector"]["wire_limit_bytes"]) is not int
                or not len(raw) + 1 <= packet["collector"]["wire_limit_bytes"] <= 65536
                or packet["runtime"]["cluster_uid"] != config["cluster_uid"]
                or packet["runtime"]["source_name"] != config["source_name"]
                or packet["runtime"]["source_artifact_stable"] is not True
                or not isinstance(packet["runtime"]["kustomizations"], list)
                or not isinstance(packet["runtime"]["images"], list)
                or not isinstance(packet["runtime"]["scanner"], dict)
                or packet["git"]["base"] != config["base_revision"]
                or packet["git"]["head"] != binding.get("source_revision")
                or packet["git"]["policy_basis"]["revision"] != packet["git"]["base"]
                or packet["git"]["policy_basis"]["role"] != "supplied_comparison_basis"
                or packet["git"]["head_policy"]["revision"] != packet["git"]["head"]):
            raise ValueError("binding")
        for path in (("git", "base"), ("git", "head"),
                     ("runtime", "source_artifact_before"), ("runtime", "source_artifact_after")):
            value = packet
            for key in path:
                value = value[key]
            if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{40}", value) is None:
                raise ValueError("sha")
        for value in (packet["git"]["policy_basis"]["policy_digest"],
                      packet["git"]["policy_basis"]["exceptions_digest"],
                      packet["git"]["head_policy"]["policy_digest"],
                      packet["git"]["head_policy"]["exceptions_digest"]):
            if not isinstance(value, str) or re.fullmatch(r"sha256:[a-f0-9]{64}", value) is None:
                raise ValueError("policy digest")
        if (type(packet["git"]["head_policy"]["policy_changed"]) is not bool
                or type(packet["git"]["head_policy"]["exceptions_changed"]) is not bool):
            raise ValueError("policy change flags")
        now = datetime.now(timezone.utc)
        started = _utc(packet["collector"]["started_at"])
        finished = _utc(packet["collector"]["finished_at"])
        generated = _utc(packet["generated_at"])
        if (packet["runtime"]["source_artifact_before"] != packet["runtime"]["source_artifact_after"]
                or not started <= finished <= generated <= now
                or (fresh and (now - started).total_seconds() > config["max_age_seconds"])):
            raise ValueError("freshness")
    except (KeyError, TypeError, ValueError):
        raise PlatformError("review_packet_invalid", "The review packet does not match the configured live evidence binding", 422) from None


def run_review_occurrence(platform, recipe_id, binding, packet, packet_digest, *, caller, dispatch_owner=None):
    _private(platform)
    generation = binding.get("expected_generation")
    with platform.db.sessions() as session:
        row = session.get(BundleRevision, generation)
        if row is None:
            raise PlatformError("configuration_missing", "The recipe generation is unavailable", 404)
        recipe = _get_recipe(row.bundle, recipe_id)
    config = recipe.get("review_packet")
    if not config or config["caller"] != caller:
        raise PlatformError("forbidden", "The named collector caller is not authorized for this recipe", 403)
    if not isinstance(packet, dict):
        raise PlatformError("review_packet_invalid", "The review packet must be a JSON object", 422)
    occurrence, task = _prepare(recipe, generation, binding)
    _validate_review_packet(recipe, occurrence, packet, packet_digest)
    occurrence.update(review_packet={"version": packet["schema"], "digest": packet_digest,
                                    "generated_at": packet["generated_at"], "packet": packet})
    task = json.dumps({"instructions": recipe["task"], "target": recipe["target"],
                       "source_revision": occurrence["source_revision"], "source_basis": occurrence["source_basis"],
                       "review_packet": packet}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    key = digest(occurrence_identity(occurrence))
    if recipe.get("owner_dispatch_policy") is not None:
        from .review_dispatch import recover_review_job
        existing = recover_review_job(platform, recipe, occurrence, task, caller)
        if existing is not None:
            return existing
        if dispatch_owner is None:
            raise PlatformError("review_dispatch_unavailable", "The private review dispatch owner is unavailable", 503)
        return dispatch_owner.admit(recipe, occurrence, task, caller)
    return platform.submit(recipe["grant_id"], task, caller, key, recipe["input_class"],
                           is_operator=False, expected_generation=generation,
                           operator_occurrence=occurrence)


def _prepare(recipe: dict, generation: str, binding: dict) -> tuple[dict, str]:
    _assert_binding(recipe, binding)
    trigger, trigger_id = binding.get("trigger"), binding.get("trigger_id")
    if (not isinstance(trigger_id, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", trigger_id) is None):
        raise PlatformError("invalid_trigger_id", "The trigger identity is invalid", 422)
    if trigger == "schedule":
        pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
        if "schedule" in recipe:
            pattern += r"T[0-9]{2}:[0-9]{2}Z"
        elif "schedule_utc" not in recipe:
            raise PlatformError("trigger_unavailable", "The recipe has no schedule", 422)
        if re.fullmatch(pattern, trigger_id) is None:
            raise PlatformError("trigger_unavailable", "The schedule slot format is invalid", 422)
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
    if trigger == "schedule" and supplied is not None and supplied != configured and not recipe.get("review_packet"):
        raise PlatformError("recipe_source_mismatch", "Scheduled work uses only the configured source revision")
    revision = configured or supplied
    if (trigger == "event" or recipe.get("review_packet")) and revision is None:
        raise PlatformError("source_revision_required", "Event occurrences require an exact source revision", 422)
    occurrence = {"schema": SCHEMA, "recipe_id": recipe["id"],
                  "recipe_revision": recipe_revision(recipe), "generation": generation,
                  "target_id": recipe["target"]["id"],
                  "target_enrollment_revision": recipe["target"]["enrollment_revision"],
                  "trigger": trigger, "trigger_id": trigger_id,
                  "source_revision": revision,
                  "source_basis": "configured" if configured else "collector_supplied" if recipe.get("review_packet") else "operator_supplied" if supplied else "unknown"}
    if "event_source" in binding:
        if (trigger != "event" or binding["event_source"] != recipe.get("event_binding", {}).get("source")
                or not binding["event_source"]):
            raise PlatformError("invalid_event_data", "Invalid recipe event source", 422)
        occurrence["event_source"] = binding["event_source"]
        if not configured:
            occurrence["source_basis"] = "event_supplied"
    # The caller cannot inject instructions, arbitrary context, or a destination.
    # The declared target and source are context references, not observations or
    # credentials. The selected grant must permit their data class.
    document = {"instructions": recipe["task"], "target": recipe["target"],
                "source_revision": revision, "source_basis": occurrence["source_basis"]}
    if "event_data" in binding:
        from .event_payload import validate_fields
        declaration = recipe.get("event_binding", {}).get("task_data")
        data = binding["event_data"]
        try:
            validate_fields(data)
            if ("event_source" not in occurrence or not declaration or set(data) != set(declaration["fields"])
                    or declaration["class"] != recipe["input_class"]
                    or ("repository" in data and data["repository"] != recipe["event_binding"].get("repository"))):
                raise ValueError
        except ValueError:
            raise PlatformError("invalid_event_data", "Invalid recipe event data", 422) from None
        # Reconstruct in policy order even after a database JSON round trip.
        occurrence["event_data"] = {name: data[name] for name in declaration["fields"]}
        document["event_data"] = {"class": declaration["class"], "fields": occurrence["event_data"]}
    task = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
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
                  input_class: str | None, expected_generation: str | None,
                  caller: str | None = None) -> dict:
    """Check the exact recipe provenance and task at the owner boundary."""
    _private(platform)
    bundle, generation = platform.active(session)
    if expected_generation != generation:
        raise PlatformError("revision_superseded", "The recipe generation is no longer active")
    if not isinstance(occurrence, dict):
        raise PlatformError("recipe_binding_mismatch", "Occurrence provenance is invalid")
    recipe = _get_recipe(bundle, occurrence.get("recipe_id"))
    expected, expected_task = _prepare(recipe, generation, occurrence)
    packet_record = occurrence.get("review_packet")
    if recipe.get("review_packet") is not None:
        if caller is not None and recipe["review_packet"]["caller"] != caller:
            raise PlatformError("recipe_binding_mismatch", "Review packet caller differs from its enrollment")
        if not isinstance(packet_record, dict) or set(packet_record) != {"version", "digest", "generated_at", "packet"}:
            raise PlatformError("recipe_binding_mismatch", "Review packet provenance is invalid")
        _validate_review_packet(recipe, occurrence, packet_record["packet"], packet_record["digest"])
        if (packet_record["version"] != packet_record["packet"]["schema"]
                or packet_record["generated_at"] != packet_record["packet"]["generated_at"]):
            raise PlatformError("recipe_binding_mismatch", "Review packet provenance is invalid")
        expected["review_packet"] = packet_record
        expected_task = json.dumps({"instructions": recipe["task"], "target": recipe["target"],
            "source_revision": expected["source_revision"], "source_basis": expected["source_basis"],
            "review_packet": packet_record["packet"]}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if (expected != occurrence or task != expected_task or recipe["grant_id"] != grant_id
            or recipe["input_class"] != input_class):
        raise PlatformError("recipe_binding_mismatch", "The occurrence does not match the installed recipe")
    return recipe


def check_admission(platform, session, occurrence: dict, *, grant_id: str, task: str,
                    input_class: str | None, expected_generation: str | None,
                    caller: str | None = None, dispatch_policy_id: str | None = None) -> None:
    """Revalidate under Platform.submit's authority lock, after replay lookup."""
    recipe = check_binding(platform, session, occurrence, grant_id=grant_id, task=task,
                           input_class=input_class, expected_generation=expected_generation,
                           caller=caller)
    if recipe.get("owner_dispatch_policy") != dispatch_policy_id:
        raise PlatformError("review_dispatch_required", "The installed recipe requires its exact private dispatch owner", 403)
    if recipe.get("review_packet") is not None:
        record = occurrence["review_packet"]
        _validate_review_packet(recipe, occurrence, record["packet"], record["digest"], fresh=True)
    if _paused(session, recipe["id"])["paused"]:
        raise PlatformError("recipe_paused", "The recipe is paused", 403)
    if occurrence["trigger"] == "schedule" and scheduled_slot(recipe) != occurrence["trigger_id"]:
        raise PlatformError("schedule_not_due", "The requested schedule slot is not due")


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
        now = _now()
        for recipe in bundle.get("operator_recipes", []):
            schedule_error = None
            try:
                slot, next_run_at = _schedule_window(recipe, now)
            except PlatformError as exc:
                slot = next_run_at = None
                schedule_error = exc.code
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
                          "schedule": recipe.get("schedule"), "schedule_error": schedule_error,
                          "current_slot": slot, "next_run_at": next_run_at,
                          "event_enabled": recipe.get("event_enabled", False),
                          "availability": ("paused" if pause["paused"] else "unavailable" if code else
                                           "collector_required" if recipe.get("review_packet") else "available"),
                          "pause": pause, "admission_error": code, "preview": preview})
        recent = session.scalars(select(Job).where(
            Job.resolved["operator_occurrence"]["schema"].as_string() == SCHEMA)
            .order_by(Job.created_at.desc(), Job.id).limit(100)).all()
        occurrences = []
        for row in recent:
            occurrence = dict(row.resolved["operator_occurrence"])
            evidence = occurrence.get("review_packet")
            if evidence:
                occurrence["review_packet"] = {key: evidence[key] for key in ("version", "digest", "generated_at")}
            occurrences.append({**occurrence, "job": job_dict(row)})
    return {"items": items, "occurrences": occurrences, "availability": "available",
            "scheduler_enabled": platform.settings.operator_recipes_scheduler_enabled}


def tick(platform) -> None:
    """One restart-safe scheduler pass; at most one slot per recipe."""
    _private(platform)
    with platform.db.sessions() as session:
        bundle, generation = platform.active(session)
    for recipe in bundle.get("operator_recipes", []):
        try:
            slot = scheduled_slot(recipe)
            if slot is None or recipe.get("review_packet"):
                continue
            run_occurrence(platform, recipe["id"], {
                "expected_generation": generation, "recipe_revision": recipe_revision(recipe),
                "target_id": recipe["target"]["id"],
                "target_enrollment_revision": recipe["target"]["enrollment_revision"],
                "trigger": "schedule", "trigger_id": slot})
        except PlatformError as exc:
            LOG.info("Scheduled occurrence did not admit (%s)", exc.code)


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



def preview_recipe_definition(platform, recipe: dict, expected_generation: str) -> dict:
    """Validate one proposed recipe against a copy of the exact active bundle."""
    _private(platform)
    if (type(recipe) is not dict or not isinstance(recipe.get("id"), str)
            or re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,95}", recipe["id"]) is None):
        raise PlatformError("invalid_recipe", "The recipe draft has an invalid identity", 422)
    if not isinstance(expected_generation, str) or re.fullmatch(r"sha256:[a-f0-9]{64}", expected_generation) is None:
        raise PlatformError("invalid_recipe", "An exact active configuration generation is required", 422)
    try:
        if len(canonical(recipe)) > platform.settings.max_request_bytes:
            raise ValueError("Recipe exceeds size limit")
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise PlatformError("invalid_recipe", "The recipe must be bounded UTF-8 data", 422) from exc

    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        bundle, generation = platform.active(session)
        if generation != expected_generation:
            raise PlatformError("revision_superseded", "The configuration revision is no longer active", 409)
        candidate = copy.deepcopy(bundle)
        recipes = candidate.setdefault("operator_recipes", [])
        replacement = next((index for index, value in enumerate(recipes) if value["id"] == recipe["id"]), None)
        if replacement is None:
            recipes.append(copy.deepcopy(recipe))
        else:
            recipes[replacement] = copy.deepcopy(recipe)
        try:
            validated = validate_bundle(candidate)
        except PolicyError as exc:
            raise PlatformError("invalid_recipe", "The recipe draft does not match the current bundle contract", 422) from exc
        definition = _get_recipe(validated, recipe["id"])
        return {"valid": True, "preview_only": True, "action": "create" if replacement is None else "replace",
                "recipe": definition, "recipe_revision": recipe_revision(definition),
                "expected_generation": generation, "target_observation": "unknown"}
