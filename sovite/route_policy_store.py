"""Private operator route preferences; immutable revisions and one CAS head per name.

These records contain preference documents only. The execution owner still
resolves admission against the current bundle, grant, class and qualification.
"""
from __future__ import annotations

import copy
import re
import time

from sqlalchemy import select

from .db import MetadataRow, canonical, digest
from .route_policy import RoutePolicyError, validate_preferences, preview
from .service import PlatformError

_HEAD_PREFIX = "route_head_"
_REVISION_PREFIX = "route_rev_"
_REVISION_SCHEMA = "sovite.route-policy-revision/v1"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def _private(platform):
    if platform.settings.hosting_envelope_path:
        raise PlatformError("route_policy_unavailable", "Saved route preferences require a private installation", 403)


def _id(value) -> bool:
    return type(value) is str and bool(_ID.fullmatch(value))


def _is_digest(value) -> bool:
    return type(value) is str and bool(_DIGEST.fullmatch(value))


def _validate_id(policy_id):
    if not _id(policy_id):
        raise PlatformError("invalid_route_policy", "Invalid route policy identity", 422)


def _validate_revision(revision):
    if not _is_digest(revision):
        raise PlatformError("invalid_route_policy", "Invalid route policy revision", 422)


def _validate_policy(policy):
    try:
        validate_preferences(policy)
        if len(canonical(policy)) > 65536:
            raise RoutePolicyError("Policy preferences exceed 64 KiB")
    except RoutePolicyError as exc:
        raise PlatformError("invalid_route_policy", str(exc), 422) from exc


def _content_digest(policy):
    return "sha256:" + digest(policy)


def _revision_id(policy_id, parent, policy_digest):
    return "sha256:" + digest({"schema_version": _REVISION_SCHEMA, "policy_id": policy_id,
                               "parent_revision": parent, "policy_digest": policy_digest})


def _head_key(policy_id):
    return _HEAD_PREFIX + digest(policy_id)


def _revision_key(revision):
    return _REVISION_PREFIX + revision.removeprefix("sha256:")


def _invalid_state():
    return PlatformError("route_policy_state_invalid", "Stored route policy metadata failed integrity checks", 503)


def _not_found():
    return PlatformError("route_policy_not_found", "The named route policy or revision is unavailable", 404)


def _head_value(row):
    value = row.value
    if (type(value) is not dict or set(value) != {"policy_id", "current_revision"}
            or not _id(value["policy_id"]) or not _is_digest(value["current_revision"])
            or row.key != _head_key(value["policy_id"])):
        raise _invalid_state()
    return value


def _head(session, policy_id):
    row = session.get(MetadataRow, _head_key(policy_id))
    if row is not None:
        value = _head_value(row)
        if value["policy_id"] != policy_id:
            raise _invalid_state()
    return row


def _read_revision(session, policy_id, revision, *, required=False):
    row = session.get(MetadataRow, _revision_key(revision))
    if row is None:
        raise _invalid_state() if required else _not_found()
    record = row.value
    fields = {"policy_id", "revision", "parent_revision", "revision_number", "policy_digest", "policy", "actor", "created_at"}
    if type(record) is not dict or set(record) != fields:
        raise _invalid_state()
    if record["policy_id"] != policy_id:
        raise _invalid_state() if required else _not_found()
    parent = record["parent_revision"]
    number = record["revision_number"]
    if (record["revision"] != revision or not _is_digest(record["policy_digest"])
            or (parent is not None and not _is_digest(parent))
            or type(number) is not int or number < 1 or ((parent is None) != (number == 1))
            or type(record["actor"]) is not str or not record["actor"]
            or type(record["created_at"]) not in (int, float)
            or not 0 < record["created_at"] <= 253402300799):
        raise _invalid_state()
    try:
        validate_preferences(record["policy"])
        if len(canonical(record["policy"])) > 65536:
            raise RoutePolicyError("Policy preferences exceed storage bound")
    except (RoutePolicyError, TypeError, ValueError, UnicodeError) as exc:
        raise _invalid_state() from exc
    if (record["policy_digest"] != _content_digest(record["policy"])
            or revision != _revision_id(policy_id, parent, record["policy_digest"])):
        raise _invalid_state()
    return record


def _summary(record):
    return {key: value for key, value in record.items() if key != "policy"}


def _projection(record, current_revision, *, replayed=None):
    result = {**record, "current_revision": current_revision}
    if replayed is not None:
        result["replayed"] = replayed
    return result


def save_policy(platform, policy_id: str, expected_revision: str | None, policy: dict, *, actor: str):
    _private(platform)
    _validate_id(policy_id)
    if expected_revision is not None:
        _validate_revision(expected_revision)
    _validate_policy(policy)
    policy = copy.deepcopy(policy)
    policy_digest = _content_digest(policy)
    revision = _revision_id(policy_id, expected_revision, policy_digest)

    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        head = _head(session, policy_id)
        current = head.value["current_revision"] if head is not None else None
        previous = _read_revision(session, policy_id, current, required=True) if current else None
        # A committed identical request can be recovered after later edits. The
        # immutable revision is returned and the current head remains untouched.
        if session.get(MetadataRow, _revision_key(revision)) is not None:
            if head is None:
                raise _invalid_state()
            existing = _read_revision(session, policy_id, revision, required=True)
            return _projection(existing, current, replayed=True)
        if expected_revision != current:
            raise PlatformError("route_policy_revision_conflict", "The named policy has a different current revision", 409)
        record = {
            "policy_id": policy_id, "revision": revision, "parent_revision": current,
            "revision_number": previous["revision_number"] + 1 if previous else 1,
            "policy_digest": policy_digest, "policy": policy, "actor": actor, "created_at": time.time(),
        }
        session.add(MetadataRow(key=_revision_key(revision), value=record))
        value = {"policy_id": policy_id, "current_revision": revision}
        if head is None:
            session.add(MetadataRow(key=_head_key(policy_id), value=value))
        else:
            head.value = value
        platform.db.audit(session, actor, "route_policy.saved", policy_id,
                          {"revision": revision, "parent_revision": current, "policy_digest": policy_digest,
                           "revision_number": record["revision_number"]})
        return _projection(record, revision, replayed=False)


def read_policy(platform, policy_id: str, revision: str | None = None):
    _private(platform)
    _validate_id(policy_id)
    if revision is not None:
        _validate_revision(revision)
    with platform.db.sessions() as session:
        head = _head(session, policy_id)
        if head is None:
            raise _not_found()
        current = head.value["current_revision"]
        current_record = _read_revision(session, policy_id, current, required=True)
        record = (_read_revision(session, policy_id, revision)
                  if revision is not None and revision != current else current_record)
        return _projection(record, current)


def _limit(limit):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise PlatformError("invalid_route_policy", "List limit must be between 1 and 100", 422)


def list_policies(platform, *, limit=100, after=None):
    _private(platform)
    _limit(limit)
    if after is not None:
        _validate_id(after)
    with platform.db.sessions() as session:
        identity = MetadataRow.value["policy_id"].as_string()
        query = select(MetadataRow).where(MetadataRow.key.startswith(_HEAD_PREFIX, autoescape=True))
        if after is not None:
            query = query.where(identity > after)
        heads = session.scalars(query.order_by(identity).limit(limit + 1)).all()
        items = []
        for head in heads[:limit]:
            value = _head_value(head)
            record = _read_revision(session, value["policy_id"], value["current_revision"], required=True)
            items.append(_summary(record))
        next_after = items[-1]["policy_id"] if len(heads) > limit else None
        return {"items": items, "next_after": next_after}


def list_revisions(platform, policy_id: str, *, limit=100, from_revision=None):
    _private(platform)
    _validate_id(policy_id)
    _limit(limit)
    if from_revision is not None:
        _validate_revision(from_revision)
    with platform.db.sessions() as session:
        head = _head(session, policy_id)
        if head is None:
            raise _not_found()
        current = head.value["current_revision"]
        _read_revision(session, policy_id, current, required=True)
        revision = from_revision or current
        items = []
        visited = set()
        while revision is not None and len(items) < limit:
            if revision in visited:
                raise _invalid_state()
            visited.add(revision)
            record = _read_revision(session, policy_id, revision, required=bool(items) or revision == current)
            if items and items[-1]["revision_number"] != record["revision_number"] + 1:
                raise _invalid_state()
            items.append(_summary(record))
            revision = record["parent_revision"]
        if revision is not None:
            parent = _read_revision(session, policy_id, revision, required=True)
            if revision in visited or items[-1]["revision_number"] != parent["revision_number"] + 1:
                raise _invalid_state()
        return {"items": items, "current_revision": current, "next_from_revision": revision}


def preview_saved_policy(platform, policy_id: str, revision: str, observations: list, *, input_class=None,
                         expected_generation=None):
    _validate_revision(revision)
    record = read_policy(platform, policy_id, revision)
    # The revision is immutable even if its named head changes during preview.
    # The existing preview acquires the owner snapshot and rechecks the supplied
    # current platform generation, input class, grant and qualification there.
    result = preview(platform, {**record["policy"], "observations": observations}, input_class=input_class,
                     expected_generation=expected_generation)
    result["saved_policy"] = {key: record[key] for key in ("policy_id", "revision", "policy_digest", "revision_number")}
    result["saved_policy"]["current_revision_at_read"] = record["current_revision"]
    return result
