"""Private signed deliveries. Only run_occurrence can admit a job."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timezone

from .db import MetadataRow, digest
from .event_payload import Delivery, parse, validate_fields
from .operator_recipes import recipe_revision, run_occurrence
from .service import PlatformError

PREFIX = "/api/recipe-events/"
LIMIT = 65536
MAX_PENDING_AGE = 86400
RECENT = "recipe_event_history"
_ACTIONS = {"pull_request": ("opened", "synchronize", "reopened"),
            "comment": ("created",), "issue": ("opened",), "check_completed": ("completed",)}
_TRUSTED = ("OWNER", "MEMBER", "COLLABORATOR")


def recent(platform):
    with platform.db.sessions() as session:
        row = session.get(MetadataRow, RECENT)
        return row.value["items"] if row else []


def _history(session, now, outcome, reason, **info):
    entry = dict(at=datetime.fromtimestamp(now, timezone.utc).isoformat(),
                 outcome=outcome, reason=reason, **info)
    row = session.get(MetadataRow, RECENT)
    if row is None:
        session.add(MetadataRow(key=RECENT, value={"items": [entry]}))
    else:
        items = row.value["items"]
        if outcome != "pending" and "recipe_id" in info:
            items = [item for item in items if not (
                item["outcome"] == "pending" and item["delivery"] == info["delivery"])]
        # Preserve arrival order even for simultaneous deliveries. Ignored
        # events and decisions each have their own quota.
        remaining = {True: 100, False: 100}
        kept = []
        for item in [entry, *items]:
            ignored = item["outcome"] == "ignored"
            if remaining[ignored]:
                kept.append(item)
                remaining[ignored] -= 1
        row.value = {"items": kept}


def _record(session, now, status, reason, **info):
    outcome = {200: "ignored", 202: "accepted"}.get(status, "refused")
    _history(session, now, outcome, reason, **info)
    return status, {"outcome": outcome, "reason": reason}


def _match(bundle, source, delivery: Delivery, kind):
    event, fields = delivery.event, delivery.fields
    for recipe in bundle.get("operator_recipes", []):
        rule = recipe.get("event_binding")
        if not (rule and rule["source"] == source and rule["event"] == event
                and rule.get("repository") == fields.get("repository")):
            continue
        github = kind == "github"
        actions = rule.get("actions", _ACTIONS.get(event) if github else None)
        associations = rule.get("sender_associations", _TRUSTED if github and event == "comment" else None)
        refs = rule.get("refs", () if github and event == "push" else None)
        if actions is not None and delivery.action not in actions:
            continue
        ref = delivery.base_ref if github and event == "pull_request" else fields.get("ref")
        if refs is not None and ref not in refs:
            continue
        if associations is not None and delivery.association not in associations:
            continue
        return recipe
    return None


class Receiver:
    def __init__(self, platform):
        self.platform = platform
        # Prepare keys once so even very long configured secrets cost no
        # more per request than the dummy key for an unknown source.
        self.sources = {
            name: (config["kind"], hmac.new(config["secret"].encode(), digestmod=hashlib.sha256))
            for name, config in platform.settings.recipe_event_sources.items()
        }
        self.unknown = (None, hmac.new(secrets.token_bytes(32), digestmod=hashlib.sha256))

    def receive(self, source, headers, raw, now):
        if len(raw) > LIMIT:
            return 413, {"outcome": "refused", "reason": "oversized"}
        kind, template = self.sources.get(source, self.unknown)
        mac = template.copy()
        mac.update(raw)
        signatures = headers.getlist("x-hub-signature-256")
        supplied = signatures[0].encode() if len(signatures) == 1 else b""
        if not hmac.compare_digest(supplied, b"sha256=" + mac.hexdigest().encode()) or kind is None:
            return 401, {"outcome": "refused", "reason": "invalid_signature"}
        return _authenticated(self.platform, source, kind, headers, raw, now)


def _authenticated(platform, source, kind, headers, raw, now):
    try:
        delivery = parse(kind, raw, headers)
    except ValueError:
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            return _record(session, now, 422, "malformed", source=source)

    fields = delivery.fields
    identity = digest([source, delivery.identity])
    key = "delivery_" + identity
    fingerprint = hashlib.sha256(raw).hexdigest()
    info = {"source": source, "delivery": identity}
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        receipt = session.get(MetadataRow, key)
        # Only an exact pending retry inherits the original freshness decision.
        if delivery.expired(now) and not (
                receipt and "pending" in receipt.value and receipt.value["body"] == fingerprint):
            return _record(session, now, 422, "expired", **info)
        if receipt:
            if receipt.value["body"] != fingerprint:
                return _record(session, now, 409, "delivery_conflict", **info)
            if "pending" not in receipt.value:
                return _record(session, now, 200, "duplicate", **info)
            # Older receipts have no reservation clock. The signed time
            # bounds their recovery without starting a new window on retry.
            reserved_at = receipt.value.get("reserved_at", delivery.timestamp)
            if now - reserved_at > MAX_PENDING_AGE:
                return _record(session, now, 422, "expired", recipe_id=receipt.value["recipe_id"], **info)
            # Recover a crash between reservation, owner admission and receipt.
            binding = receipt.value["pending"]
            recipe_id = receipt.value["recipe_id"]
        else:
            # GitHub's delivery header is outside the MAC. Changing that header
            # must not turn a captured signed body into another occurrence.
            body_key = None
            if kind == "github":
                body_key = "forge_" + digest([source, fingerprint])
                if session.get(MetadataRow, body_key):
                    return _record(session, now, 200, "duplicate", **info)
            bundle, generation = platform.active(session)
            recipe = _match(bundle, source, delivery, kind)
            if recipe:
                recipe_id = recipe["id"]
                requested = recipe["event_binding"].get("task_data", {}).get("fields", [])
                if not all(name in fields for name in requested):
                    return _record(session, now, 422, "missing_field", **info)
                binding = dict(expected_generation=generation, recipe_revision=recipe_revision(recipe),
                               target_id=recipe["target"]["id"],
                               target_enrollment_revision=recipe["target"]["enrollment_revision"],
                               trigger="event", trigger_id="external." + identity,
                               event_source=source, source_revision=delivery.revision)
                if requested:
                    data = {name: fields[name] for name in requested}
                    try:
                        validate_fields(data)
                    except ValueError:
                        return _record(session, now, 422, "invalid_event_data", **info)
                    binding["event_data"] = data
            if body_key:
                session.add(MetadataRow(key=body_key, value={"delivery": identity}))
            value = {"body": fingerprint}
            if not recipe:
                session.add(MetadataRow(key=key, value={**value, "outcome": "ignored"}))
                return _record(session, now, 200, "no_match", **info)
            _history(session, now, "pending", "admission_pending", recipe_id=recipe_id, **info)
            value.update(pending=binding, recipe_id=recipe_id, reserved_at=now)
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
