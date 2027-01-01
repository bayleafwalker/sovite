"""Private signed deliveries. Only run_occurrence can admit a job."""
from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone

from .db import MetadataRow, digest
from .event_payload import parse
from .operator_recipes import recipe_revision, run_occurrence
from .service import PlatformError

PREFIX = "/api/recipe-events/"
LIMIT = 65536
RECENT = "recipe_event_history"


def recent(platform):
    with platform.db.sessions() as session:
        row = session.get(MetadataRow, RECENT)
        return row.value["items"] if row else []


def _record(session, now, status, reason, **info):
    outcome = {200: "ignored", 202: "accepted"}.get(status, "refused")
    entry = dict(at=datetime.fromtimestamp(now, timezone.utc).isoformat(),
                 outcome=outcome, reason=reason, **info)
    row = session.get(MetadataRow, RECENT)
    if row is None:
        session.add(MetadataRow(key=RECENT, value={"items": [entry]}))
    else:
        row.value = {"items": [entry, *row.value["items"][:99]]}
    return status, {"outcome": outcome, "reason": reason}


def refuse(platform, now, reason, status, source=None):
    # Unauthenticated requests cannot allocate permanent replay keys or echo
    # attacker-controlled strings into the operator log.
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        return _record(session, now, status, reason, source=source)


def _match(bundle, source, event, fields):
    for recipe in bundle.get("operator_recipes", []):
        rule = recipe.get("event_binding")
        if (rule and rule["source"] == source and rule["event"] == event
                and rule.get("repository") == fields.get("repository")):
            return recipe
    return None


def receive(platform, source, headers, raw, now):
    if len(raw) > LIMIT:
        return refuse(platform, now, "oversized", 413)
    config = platform.settings.recipe_event_sources.get(source)
    if not config:
        return refuse(platform, now, "unknown_source", 404)
    signatures = headers.getlist("x-hub-signature-256")
    if len(signatures) != 1:
        return refuse(platform, now, "signature_required", 401, source)
    expected = hmac.new(config["secret"].encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signatures[0].encode(), b"sha256=" + expected.encode()):
        return refuse(platform, now, "invalid_signature", 401, source)
    try:
        delivery, event, fields, revision = parse(config["kind"], raw, headers, now)
    except ValueError as exc:
        reason = "expired" if str(exc) == "expired" else "malformed"
        return refuse(platform, now, reason, 422, source)

    identity = digest([source, delivery])
    key = "delivery_" + identity
    fingerprint = hashlib.sha256(raw).hexdigest()
    info = {"source": source, "delivery": identity}
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        receipt = session.get(MetadataRow, key)
        if receipt:
            if receipt.value["body"] != fingerprint:
                return _record(session, now, 409, "delivery_conflict", **info)
            if "pending" not in receipt.value:
                return _record(session, now, 200, "duplicate", **info)
            # Recover a crash between reservation, owner admission and receipt.
            binding = receipt.value["pending"]
            recipe_id = receipt.value["recipe_id"]
        else:
            # GitHub's delivery header is outside the MAC. Changing that header
            # must not turn a captured signed body into another occurrence.
            body_key = None
            if config["kind"] == "github":
                body_key = "forge_" + digest([source, fingerprint])
                if session.get(MetadataRow, body_key):
                    return _record(session, now, 200, "duplicate", **info)
            bundle, generation = platform.active(session)
            recipe = _match(bundle, source, event, fields)
            if recipe:
                recipe_id = recipe["id"]
                requested = recipe["event_binding"].get("task_data", {}).get("fields", [])
                if not all(name in fields for name in requested):
                    return _record(session, now, 422, "missing_field", **info)
                binding = dict(expected_generation=generation, recipe_revision=recipe_revision(recipe),
                               target_id=recipe["target"]["id"],
                               target_enrollment_revision=recipe["target"]["enrollment_revision"],
                               trigger="event", trigger_id="external." + identity,
                               event_source=source, source_revision=revision)
                if requested:
                    binding["event_data"] = {name: fields[name] for name in requested}
            if body_key:
                session.add(MetadataRow(key=body_key, value={"delivery": identity}))
            value = {"body": fingerprint}
            if not recipe:
                session.add(MetadataRow(key=key, value={**value, "outcome": "ignored"}))
                return _record(session, now, 200, "no_match", **info)
            value.update(pending=binding, recipe_id=recipe_id)
            session.add(MetadataRow(key=key, value=value))

    try:
        run_occurrence(platform, recipe_id, binding)
        status, reason = 202, "admitted"
    except PlatformError as exc:
        if exc.status >= 500:
            raise
        status, reason = exc.status, exc.code
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        receipt = session.get(MetadataRow, key)
        if "pending" not in receipt.value:
            return _record(session, now, 200, "duplicate", **info)
        result = _record(session, now, status, reason, recipe_id=recipe_id, **info)
        receipt.value = {"body": fingerprint, "recipe_id": recipe_id, **result[1]}
        return result
