"""Private owner admission before a Job exists. No preview or public caller data.

The shared budget owner is injected; only a positive pre-effect refusal allows
advancing the captured preference order. The normal Platform.submit transaction
binds the resulting Job and occurrence journal atomically.
"""
from __future__ import annotations

from .db import BindingState, Job, MetadataRow, digest
from .provider_effects import route_allowed
from .dispatch_coordinator import (
    DispatchRefused, DispatchUncertain, OwnerOccurrenceProof,
    _matches, _priority, _release_key, evidence_identity, exact_evidence, check_live_job_fence, proof_digest,
)
from .route_policy_store import read_policy
from .route_policy import installed_binding_exclusion, trial_exclusion
from .service import PlatformError

_SCHEMA = "sovite.dispatch-occurrence/v1"
_PREFIX = "dispatch_occ_"
_RUN_FIELDS = ("occurrence_id", "run_id", "attempt_id", "invocation_id", "work_item_id", "lease_id", "fence",
               "generation", "principal_id", "workspace_id", "repository_id", "task_digest")


def _run_identity(proof):
    values = {field: getattr(proof, field) for field in _RUN_FIELDS}
    if proof.budget_dispatch_scope_digest is not None:
        values["budget_dispatch_scope_digest"] = proof.budget_dispatch_scope_digest
    return digest(values)


def _lineage(proof):
    return {"proof_digest": proof_digest(proof), "run_identity_digest": _run_identity(proof),
            "generation": proof.generation, "principal_id": proof.principal_id,
            "task_digest": proof.task_digest, "input_class": proof.input_class, "is_operator": proof.is_operator}


def review_dispatch_key(caller, occurrence):
    from .operator_recipes import occurrence_identity
    return _PREFIX + digest({"schema": "sovite.dispatch-review-occurrence/v1",
        "principal_id": caller, "occurrence": occurrence_identity(occurrence)})


def _key(proof, review=None):
    if review is not None:
        return review_dispatch_key(proof.principal_id, review.occurrence)
    return _PREFIX + digest({"schema": _SCHEMA, "occurrence_id": proof.occurrence_id,
        "work_item_id": proof.work_item_id, "principal_id": proof.principal_id,
        "workspace_id": proof.workspace_id, "repository_id": proof.repository_id})


def _require_proof(coordinator, proof):
    resolver = getattr(coordinator.owner_proof, "resolve_occurrence", None)
    if (coordinator.platform.settings.hosting_envelope_path or not callable(resolver)
            or not callable(getattr(coordinator.owner_proof, "resolve", None))
            or not all(callable(getattr(coordinator.evidence, name, None)) for name in (
                "resolve_occurrence", "resolve", "recheck"))
            or not all(callable(getattr(coordinator.budget, name, None)) for name in (
                "reserve", "reconcile_reserve", "mark_dispatched", "reconcile_dispatched"))
            or not callable(getattr(coordinator.worker, "dispatch", None))
            or not isinstance(proof, OwnerOccurrenceProof) or not proof.valid()
            or resolver(proof) != proof):
        raise PlatformError("dispatch_owner_proof_required", "Authenticated private owner occurrence proof is required", 403)


def _candidate_recipe(coordinator, session, proof, grant_id, review=None):
    platform = coordinator.platform
    recipe = platform.authorize(session, grant_id, proof.principal_id, proof.input_class,
        generation=proof.generation, is_operator=proof.is_operator)
    if recipe["input_class"] != proof.input_class:
        raise PlatformError("dispatch_input_class_mismatch", "Exact owner input class is required", 403)
    binding_state = session.get(BindingState, recipe["model"]["id"])
    if (not recipe["model"].get("enabled", True) or (binding_state and binding_state.inhibited)
            or not route_allowed(session, recipe, starting=True)):
        raise PlatformError("dispatch_binding_unavailable", "Current model binding cannot admit this task", 403)
    # These caller grants have an independent, typed packet admission path.
    bundle, _ = platform.active(session)
    if review is not None:
        from .operator_recipes import check_admission
        if grant_id != review.grant_id:
            raise PlatformError("review_grant_mismatch", "The review requires its exact enrolled grant", 403)
        check_admission(platform, session, review.occurrence, grant_id=grant_id, task=review.task,
                        input_class=proof.input_class, expected_generation=proof.generation,
                        caller=proof.principal_id, dispatch_policy_id=coordinator.policy_id)
        accepts = getattr(coordinator.worker, "accepts_recipe", None)
        if callable(accepts) and not accepts(recipe):
            raise PlatformError("review_worker_profile_unavailable", "Review is outside the enrolled worker profile", 403)
    elif any(item["grant_id"] == grant_id and (item.get("owner_dispatch_policy") is not None
            or (not proof.is_operator and item.get("review_packet", {}).get("caller") == proof.principal_id))
            for item in bundle.get("operator_recipes", ())):
        raise PlatformError("review_packet_required", "The grant requires enrolled packet admission", 403)
    return recipe


def _resolve(coordinator, proof, route, grant_id, review=None):
    _require_proof(coordinator, proof)
    with coordinator.platform.db.sessions.begin() as session:
        if review is not None:
            coordinator.platform.db.authority_lock(session)
        recipe = _candidate_recipe(coordinator, session, proof, grant_id, review)
    selector = route.get("selector", {})
    if (recipe["model"]["id"] not in selector.get("model_ids", [recipe["model"]["id"]])
            or recipe["harness"]["id"] not in selector.get("harness_ids", [recipe["harness"]["id"]])
            or installed_binding_exclusion(route, recipe["model"], recipe["harness"], recipe["destinations"]) is not None):
        return None
    evidence = coordinator.evidence.resolve_occurrence(grant_id=grant_id,
        generation=proof.generation, input_class=proof.input_class, recipe=recipe, proof=proof)
    if not exact_evidence(evidence, recipe, proof.generation, coordinator.clock()) or not _matches(route, evidence):
        return None
    return evidence


def _select(coordinator, proof, policy, review=None):
    with coordinator.platform.db.sessions() as session:
        bundle, generation = coordinator.platform.active(session)
        if generation != proof.generation:
            raise PlatformError("revision_superseded", "The task configuration revision is no longer active", 409)
        grants = sorted(item["id"] for item in bundle["grants"])
    now = coordinator.clock()
    groups = []
    for index, route in enumerate(policy["policy"]["routes"]):
        # A trial's cohort is fixed by the authenticated logical occurrence.
        # Check before resolving any grant evidence so a nonmember cannot
        # accidentally enter the trial route or cause it to act as fallback.
        if trial_exclusion(route, now, proof) is not None:
            continue
        candidates = []
        for grant_id in grants:
            if grant_id not in route.get("grant_ids", [grant_id]):
                continue
            try:
                evidence = _resolve(coordinator, proof, route, grant_id, review)
            except DispatchRefused:
                continue
            except PlatformError as exc:
                if exc.status != 403 or exc.code == "dispatch_owner_proof_required":
                    raise
                continue
            if evidence is not None:
                candidates.append(evidence)
        candidates.sort(key=lambda e: e.grant_id)
        if route["selection"] == "latest_qualified":
            candidates.sort(key=lambda e: _release_key(e.release), reverse=True)
        groups.append((_priority(route, index, now), index, route, candidates))
    ordered, seen = [], set()
    for _, _, route, candidates in sorted(groups, key=lambda group: group[:2]):
        for evidence in candidates:
            if evidence.grant_id in seen:
                continue
            seen.add(evidence.grant_id)
            if len(ordered) >= 4096:
                raise PlatformError("dispatch_route_limit", "Owner-qualified candidate limit exceeded", 503)
            ordered.append({"grant_id": evidence.grant_id, "route": route,
                            "evidence_digest": evidence_identity(evidence)})
    return ordered


def _read(platform, key):
    with platform.db.sessions() as session:
        row = session.get(MetadataRow, key)
        return row.value if row is not None else None


def _validate(record, key, proof, policy_id, review=None):
    if (type(record) is not dict or record.get("schema") != _SCHEMA or record.get("key") != key
            or record.get("lineage") != _lineage(proof) or record.get("policy_id") != policy_id
            or record.get("review_occurrence_digest") != (digest(review.occurrence) if review is not None else None)
            or type(record.get("candidates")) is not list or not record["candidates"]
            or type(record.get("candidate_index")) is not int
            or not 0 <= record["candidate_index"] <= len(record["candidates"])
            or record.get("state") not in {"ready", "reserve_pending", "reserve_uncertain", "held", "admitted", "refused"}):
        raise DispatchUncertain("Stored occurrence does not match the authenticated owner task")
    if (record["state"] == "refused") != (record["candidate_index"] == len(record["candidates"])):
        raise DispatchUncertain("Stored candidate index is invalid")


def _transition(platform, key, expected, state, **changes):
    allowed = {"ready": {"reserve_pending", "ready", "refused"}, "reserve_pending": {"reserve_uncertain", "held", "ready", "refused"},
               "reserve_uncertain": {"held", "ready", "refused"}, "held": set()}
    if state not in allowed.get(expected["state"], set()):
        raise DispatchUncertain("Non-monotonic occurrence transition rejected")
    if set(changes) - {"candidate_index", "reservation_id"}:
        raise DispatchUncertain("Occurrence identity mutation rejected")
    value = {**expected, **changes, "state": state}
    advancing = state in {"ready", "refused"}
    if (value["candidate_index"] != expected["candidate_index"] + int(advancing)
            or (expected["reservation_id"] is not None and value["reservation_id"] != expected["reservation_id"])):
        raise DispatchUncertain("Occurrence candidate or reservation mutation rejected")
    with platform.db.sessions.begin() as session:
        platform.db.authority_lock(session)
        row = session.get(MetadataRow, key)
        if row is None or row.value != expected:
            raise DispatchUncertain("Concurrent occurrence state change; reconcile original operation")
        row.value = value
    return value


def _advance_refused(platform, key, record):
    index = record["candidate_index"] + 1
    return _transition(platform, key, record,
        "ready" if index < len(record["candidates"]) else "refused", candidate_index=index)


def _candidate(record):
    return record["candidates"][record["candidate_index"]]


def _effect_keys(record):
    candidate = _candidate(record)
    key = "dispatch_" + digest({"occurrence": record["key"], "policy_revision": record["policy_revision"],
                               "index": record["candidate_index"], "candidate": candidate})
    return key + "_reserve", key + "_dispatch"


def _metadata(record):
    candidate = _candidate(record)
    value = {"key": record["key"], "policy_revision": record["policy_revision"],
            "route_id": candidate["route"]["id"], "grant_id": candidate["grant_id"],
            "evidence_digest": candidate["evidence_digest"]}
    if "review_occurrence_digest" in record:
        value["review_occurrence_digest"] = record["review_occurrence_digest"]
    return value


def _current_evidence(coordinator, proof, record, review=None):
    candidate = _candidate(record)
    evidence = _resolve(coordinator, proof, candidate["route"], candidate["grant_id"], review)
    if evidence is None or evidence_identity(evidence) != candidate["evidence_digest"]:
        raise DispatchUncertain("Exact owner route evidence is unavailable or changed")
    return evidence


def admit(coordinator, proof, task, *, review=None):
    _require_proof(coordinator, proof)
    platform = coordinator.platform
    try:
        valid_task = (type(task) is str and bool(task.strip())
                      and len(task.encode("utf-8")) <= platform.settings.max_request_bytes
                      and digest(task) == proof.task_digest)
    except (UnicodeError, ValueError):
        valid_task = False
    if not valid_task:
        raise PlatformError("dispatch_task_mismatch", "Task differs from authenticated occurrence", 403)
    if review is not None:
        from .review_dispatch import ReviewAdmission
        if type(review) is not ReviewAdmission or not review.matches(proof, coordinator) or review.task != task:
            raise PlatformError("review_dispatch_mismatch", "The exact enrolled review occurrence is required", 403)
    key = _key(proof, review)
    record = _read(platform, key)
    if record is None:
        policy = read_policy(platform, coordinator.policy_id)
        candidates = _select(coordinator, proof, policy, review)
        if not candidates:
            raise PlatformError("dispatch_route_unavailable", "No owner-qualified route is currently available", 503)
        _require_proof(coordinator, proof)
        selected = {"schema": _SCHEMA, "key": key, "lineage": _lineage(proof),
                    "policy_id": coordinator.policy_id, "policy_revision": policy["revision"],
                    "candidates": candidates, "candidate_index": 0, "state": "ready",
                    "reservation_id": None, "job_id": None, "created_at": coordinator.clock()}
        if review is not None:
            selected["review_occurrence_digest"] = digest(review.occurrence)
        with platform.db.sessions.begin() as session:
            platform.db.authority_lock(session)
            row = session.get(MetadataRow, key)
            if row is None:
                session.add(MetadataRow(key=key, value=selected))
                record = selected
            else:
                record = row.value
    _validate(record, key, proof, coordinator.policy_id, review)
    while record["state"] != "refused":
        if record["state"] == "admitted":
            with platform.db.sessions() as session:
                job = session.get(Job, record["job_id"])
                if job is None or not _job_matches(job, record):
                    raise DispatchUncertain("Admitted occurrence Job is unavailable or changed")
                return job
        if record["state"] == "ready" and trial_exclusion(_candidate(record)["route"], coordinator.clock(), proof) is not None:
            _require_proof(coordinator, proof)
            record = _advance_refused(platform, key, record)
            continue
        evidence = _current_evidence(coordinator, proof, record, review)
        reserve_key, _ = _effect_keys(record)
        if record["state"] == "ready":
            record = _transition(platform, key, record, "reserve_pending")
            _require_proof(coordinator, proof)
            # This invocation owns the pending transition and has made no
            # external reserve call. Expiry is a confirmed pre-effect skip.
            if trial_exclusion(_candidate(record)["route"], coordinator.clock(), proof) is not None:
                record = _advance_refused(platform, key, record)
                continue
            try:
                reservation = coordinator.budget.reserve(proof=proof, key=reserve_key, evidence=evidence)
            except DispatchRefused:
                record = _advance_refused(platform, key, record)
                continue
            except Exception:
                reservation = None
            record = _transition(platform, key, record,
                "held" if coordinator._reservation_valid(reservation) else "reserve_uncertain",
                reservation_id=reservation if coordinator._reservation_valid(reservation) else None)
        if record["state"] in {"reserve_pending", "reserve_uncertain"}:
            _require_proof(coordinator, proof)
            try:
                reservation = coordinator.budget.reconcile_reserve(proof=proof, key=reserve_key)
            except DispatchRefused:
                _require_proof(coordinator, proof)
                record = _advance_refused(platform, key, record)
                continue
            except Exception:
                reservation = None
            if not coordinator._reservation_valid(reservation):
                raise DispatchUncertain("Original occurrence reservation is uncertain")
            _current_evidence(coordinator, proof, record, review)
            record = _transition(platform, key, record, "held", reservation_id=reservation)
        _current_evidence(coordinator, proof, record, review)
        return platform.submit(_candidate(record)["grant_id"], task, proof.principal_id, key,
            proof.input_class, proof.is_operator, expected_generation=proof.generation,
            dispatch_occurrence=_metadata(record), operator_occurrence=review.occurrence if review is not None else None)
    raise PlatformError("dispatch_pre_dispatch_refused", "Every captured route expired or was positively refused before dispatch", 503)


def _job_matches(job, record):
    lineage = record["lineage"]
    return (job.id == record["job_id"] and job.caller == lineage["principal_id"]
            and job.generation == lineage["generation"] and job.grant_id == _candidate(record)["grant_id"]
            and job.resolved.get("input_class") == lineage["input_class"]
            and job.resolved.get("submission_role") == ("operator" if lineage["is_operator"] else "caller")
            and job.resolved.get("dispatch_occurrence") == _metadata(record)
            and _review_digest(job.resolved.get("operator_occurrence")) == record.get("review_occurrence_digest")
            and digest(job.task) == lineage["task_digest"])


def _review_digest(occurrence):
    return digest(occurrence) if occurrence is not None else None


def check_submission(session, metadata, *, task, caller, grant_id, input_class, generation, is_operator, key, operator_occurrence=None):
    """Called exclusively by the owning Job admission transaction under its lock."""
    row = session.get(MetadataRow, key)
    record = row.value if row else None
    if (type(record) is not dict or record.get("schema") != _SCHEMA or record.get("state") != "held"
            or record.get("key") != key or record.get("reservation_id") is None
            or metadata != _metadata(record) or grant_id != _candidate(record)["grant_id"]
            or _review_digest(operator_occurrence) != record.get("review_occurrence_digest")):
        raise PlatformError("dispatch_occurrence_required", "Current reserved owner occurrence is required", 403)
    lineage = record["lineage"]
    if (caller, input_class, generation, is_operator, digest(task)) != (
            lineage["principal_id"], lineage["input_class"], lineage["generation"],
            lineage["is_operator"], lineage["task_digest"]):
        raise PlatformError("dispatch_occurrence_mismatch", "Job differs from its reserved owner occurrence", 403)
    return row


def record_job(row, job):
    value = {**row.value, "state": "admitted", "job_id": job.id}
    if not _job_matches(job, value):
        raise DispatchUncertain("Admitted Job differs from the reserved occurrence")
    row.value = value


def _bound_record(session, job):
    metadata = job.resolved.get("dispatch_occurrence")
    key = metadata.get("key") if type(metadata) is dict else None
    row = session.get(MetadataRow, key) if type(key) is str else None
    record = row.value if row else None
    if (type(record) is not dict or record.get("schema") != _SCHEMA or record.get("state") != "admitted"
            or not _job_matches(job, record)):
        raise DispatchUncertain("Admitted Job occurrence binding is unavailable")
    return record


def check_run_binding(session, job, proof):
    record = _bound_record(session, job)
    lineage = record["lineage"]
    if _run_identity(proof) != lineage["run_identity_digest"]:
        raise DispatchUncertain("Run proof differs from the admitted owner occurrence")
    check_live_job_fence(session, job, proof)
    return record


def dispatch_binding(coordinator, job, proof):
    with coordinator.platform.db.sessions() as session:
        record = check_run_binding(session, job, proof)
    reserve_key, dispatch_key = _effect_keys(record)
    return {**_candidate(record), "policy_revision": record["policy_revision"],
        "reservation_id": record["reservation_id"], "reserve_key": reserve_key, "dispatch_key": dispatch_key}
