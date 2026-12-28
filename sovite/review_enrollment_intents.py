"""Digest-only handoff from validated private review admission to the independent issuer."""
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import re

from sqlalchemy import select

from .db import Job, MetadataRow, canonical, digest
from .dispatch_admission import review_dispatch_key
from .operator_recipes import _assert_binding, _get_recipe, _paused, _utc, scheduled_slot
from .review_dispatch import ReviewDispatchOwner, review_key
from .service import PlatformError

SCHEMA = "sovite.review-enrollment-intent/v1"
_PREFIX = "review_intent_"
_HEX = re.compile(r"[a-f0-9]{64}")
_SHA = re.compile(r"[a-f0-9]{40}")
_SHA256 = re.compile(r"sha256:[a-f0-9]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_KEY = re.compile(_PREFIX + _HEX.pattern)
_FIELDS = {"schema", "request", "grant_id", "policy_id", "recipe_revision", "target_id",
           "target_enrollment_revision", "trigger", "schedule_slot", "source_base", "source_head",
           "packet_digest", "occurrence_digest", "expires_at", "dispatch_record_key", "job_key"}
_REQUEST_FIELDS = {"recipe_id", "caller", "workspace_id", "repository_id", "occurrence_id", "generation",
                   "task_digest", "input_class"}


def _key(caller, occurrence_id):
    return _PREFIX + digest({"caller": caller, "occurrence_id": occurrence_id})


def record_intent(platform, session, request, recipe, occurrence, task):
    """Called under the existing authority lock after exact packet/grant validation."""
    if len(task.encode("utf-8")) > platform.settings.max_request_bytes:
        raise PlatformError("dispatch_task_mismatch", "Review task exceeds the configured request bound", 422)
    packet = occurrence["review_packet"]["packet"]
    expiry = _utc(packet["collector"]["started_at"]) + timedelta(seconds=recipe["review_packet"]["max_age_seconds"])
    if occurrence["trigger"] == "schedule":
        expiry = min(expiry, _utc(occurrence["trigger_id"] + "T00:00:00Z") + timedelta(days=1))
    intent = {"schema": SCHEMA, "request": asdict(request), "grant_id": recipe["grant_id"],
              "policy_id": recipe["owner_dispatch_policy"], "recipe_revision": occurrence["recipe_revision"],
              "target_id": occurrence["target_id"], "target_enrollment_revision": occurrence["target_enrollment_revision"],
              "trigger": occurrence["trigger"], "schedule_slot": occurrence["trigger_id"] if occurrence["trigger"] == "schedule" else None,
              "source_base": packet["git"]["base"], "source_head": occurrence["source_revision"],
              "packet_digest": occurrence["review_packet"]["digest"], "occurrence_digest": digest(occurrence),
              "expires_at": expiry.isoformat(), "dispatch_record_key": review_dispatch_key(request.caller, occurrence),
              "job_key": review_key(request.caller, occurrence)}
    if len(canonical(intent)) > 4096:
        raise PlatformError("review_enrollment_intent_invalid", "Review enrollment metadata exceeds its bound", 422)
    key = _key(request.caller, request.occurrence_id)
    row = session.get(MetadataRow, key)
    value = {"intent": intent, "intent_digest": digest(intent)}
    if row is not None:
        if row.value != value:
            raise PlatformError("review_enrollment_conflict", "Review occurrence differs from its stored enrollment intent", 409)
        return
    session.add(MetadataRow(key=key, value=value))
    platform.db.audit(session, request.caller, "review.enrollment_requested", request.occurrence_id,
                      {"intent_digest": value["intent_digest"], "generation": request.generation})


def validate_intent(value):
    """Validate the closed digest-only handoff independently of the installed owner."""
    if type(value) is not dict or set(value) != {"intent", "intent_digest"}:
        raise ValueError("Invalid review enrollment intent journal")
    intent = value["intent"]
    if (type(intent) is not dict or set(intent) != _FIELDS or intent["schema"] != SCHEMA
            or len(canonical(intent)) > 4096 or digest(intent) != value["intent_digest"]):
        raise ValueError("Invalid review enrollment intent journal")
    request = intent["request"]
    if (type(request) is not dict or set(request) != _REQUEST_FIELDS
            or not all(type(v) is str and 0 < len(v) <= 128 for v in request.values())):
        raise ValueError("Invalid review enrollment intent request")
    if (not all(_HEX.fullmatch(request[field]) for field in ("occurrence_id", "task_digest"))
            or not all(type(intent[field]) is str and _ID.fullmatch(intent[field]) for field in ("grant_id", "policy_id", "target_id"))
            or not all(type(intent[field]) is str and _SHA256.fullmatch(intent[field]) for field in ("recipe_revision", "target_enrollment_revision", "packet_digest"))
            or not all(type(intent[field]) is str and _SHA.fullmatch(intent[field]) for field in ("source_base", "source_head"))
            or not all(type(intent[field]) is str and _HEX.fullmatch(intent[field]) for field in ("occurrence_digest", "job_key"))
            or type(intent["dispatch_record_key"]) is not str or re.fullmatch(r"dispatch_occ_[a-f0-9]{64}", intent["dispatch_record_key"]) is None
            or intent["trigger"] not in ("event", "schedule", "manual")):
        raise ValueError("Invalid review enrollment intent binding")
    _utc(intent["expires_at"])
    if intent["trigger"] == "schedule":
        if type(intent["schedule_slot"]) is not str or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", intent["schedule_slot"]) is None:
            raise ValueError("Invalid review enrollment schedule slot")
    elif intent["schedule_slot"] is not None:
        raise ValueError("Invalid review enrollment trigger binding")
    return intent


def _validated(row, owner):
    """Only return exact metadata for the installed issuer scope."""
    value = row.value
    intent = validate_intent(value)
    request = intent["request"]
    if row.key != _key(request["caller"], request["occurrence_id"]):
        raise ValueError("Invalid review enrollment intent request")
    enrollment = owner.enrollment
    if ((request["recipe_id"], request["caller"], request["workspace_id"], request["repository_id"], intent["policy_id"])
            != (enrollment.recipe_id, enrollment.caller, enrollment.workspace_id, enrollment.repository_id, owner.coordinator.policy_id)):
        return None
    return value


def _state(owner, session, intent, now):
    """Observation only. The issuer must establish its own current scope and effects."""
    request = intent["request"]
    job = session.scalar(select(Job).where(Job.idempotency_key == intent["job_key"]))
    if job is not None:
        return ("admitted" if job.caller == request["caller"] and job.generation == request["generation"]
                and job.grant_id == intent["grant_id"] and digest(job.task) == request["task_digest"]
                and digest(job.resolved.get("operator_occurrence")) == intent["occurrence_digest"] else "dispatch_held")
    if session.get(MetadataRow, intent["dispatch_record_key"]) is not None:
        return "dispatch_held"
    if now >= _utc(intent["expires_at"]):
        return "expired"
    platform = owner.platform
    try:
        bundle, generation = platform.active(session)
        if generation != request["generation"]:
            return "superseded"
        recipe = _get_recipe(bundle, request["recipe_id"])
        _assert_binding(recipe, intent)
        if (recipe["grant_id"] != intent["grant_id"] or recipe.get("owner_dispatch_policy") != intent["policy_id"]
                or recipe["input_class"] != request["input_class"] or recipe.get("review_packet", {}).get("caller") != request["caller"]):
            return "unavailable"
        if _paused(session, recipe["id"])["paused"]:
            return "paused"
        if intent["trigger"] == "schedule" and scheduled_slot(recipe, now) != intent["schedule_slot"]:
            return "expired"
        platform.authorize(session, intent["grant_id"], request["caller"], request["input_class"],
                           generation=request["generation"], is_operator=False)
    except PlatformError:
        return "unavailable"
    return "pending"


def read_intents(owner, *, occurrence_id=None, after=None, limit=100):
    """Exact lookup or bounded scan. The cursor advances across all scanned rows."""
    if (not isinstance(owner, ReviewDispatchOwner) or owner.platform.settings.hosting_envelope_path
            or type(limit) is not int or not 1 <= limit <= 256
            or (after is not None and (type(after) is not str or _KEY.fullmatch(after) is None))
            or (occurrence_id is not None and (after is not None or type(occurrence_id) is not str or _HEX.fullmatch(occurrence_id) is None))):
        raise ValueError("Invalid private review enrollment intent query")
    now = datetime.now(timezone.utc)
    with owner.platform.db.sessions() as session:
        query = select(MetadataRow).where(MetadataRow.key.startswith(_PREFIX, autoescape=True))
        if occurrence_id is not None:
            query = query.where(MetadataRow.key == _key(owner.enrollment.caller, occurrence_id))
        if after is not None:
            query = query.where(MetadataRow.key > after)
        rows = list(session.scalars(query.order_by(MetadataRow.key).limit(limit + 1)))
        items = []
        for row in rows[:limit]:
            value = _validated(row, owner)
            if value is not None:
                items.append({**value, "state": _state(owner, session, value["intent"], now)})
        return {"schema": "sovite.review-enrollment-observation/v1", "observed_at": now.isoformat(),
                "items": items, "next": rows[limit - 1].key if len(rows) > limit else None}
