"""Dormant owner-transaction writers that keep Work projections in step.

The storage algorithms in ``program_ledger_core`` change only ledger rows. A
Work call also has a projection inside its Job JSON and a binding row holding
that projection's digest. The functions here change all of them in the caller's
one owner transaction, so a reader sees the complete call or none of it.

No product route imports this module. These functions check stored rows only:
they do not authenticate a policy, price, permit or receipt, and a created call
does not permit a provider request.
"""
from decimal import Decimal
import time

from sqlalchemy import Text, cast, insert, select, update

from .collection_transaction import _owner_transaction_is_active
from .db import Base, Job
from .program_ledger_core import _prepare_in_transaction, _record_known_in_transaction
from .provider_effects import micro_units
from .work_projection import (MAX_I64, SCHEMA_VERSION, WorkProjectionError,
                              _compare_actual_work_projection, _raw_job_object, lock_work_projection_set,
                              projection_digest, validate_payload, work_projections_from_job)

_ARRAY = "program_ledger_projections_v1"
_AMOUNTS = ("reserved_usd_micro", "reserved_allowance_micro", "actual_usd_micro", "actual_allowance_micro")


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _raw_job(session, job_id, *, lock):
    statement = select(cast(Job.resolved, Text)).where(Job.id == job_id)
    raw = session.execute(statement.with_for_update() if lock else statement).scalar_one_or_none()
    _need(type(raw) is str, "Work Job unavailable")
    return raw


def _projections(raw, job_id):
    try:
        run = _raw_job_object(raw).get("repository_run")
        _need(type(run) is dict, "Work projection unavailable")
        found = work_projections_from_job(raw, allow_absent=True)
    except WorkProjectionError:
        raise ValueError("Work projection unavailable") from None
    _need(all(item.work_job_id == job_id for item in found), "Work projection belongs to another Job")
    return found


def _call_row(session, table, projection):
    return session.execute(select(table).where(
        table.c.scope_id == projection.scope_id, table.c.call_id == projection.call_id,
    )).mappings().one_or_none()


def _text(value):
    return None if value is None else str(value)


def _check_bound(session, tables, job_id, projections):
    """Require every Work call of this Job to match its projection and binding.

    This does not need a live lease, so a late receipt can still be recorded
    after the attempt ended. Rows must already be locked by the caller.
    """
    intent_t, link_t = tables["program_call_intents"], tables["program_legacy_links"]
    def keys(table, *where):
        return set(session.execute(select(table.c.scope_id, table.c.call_id).where(*where)).tuples())
    expected = {(item.scope_id, item.call_id) for item in projections}
    legacy = keys(link_t, link_t.c.subject_id == job_id)
    _need(keys(intent_t, intent_t.c.work_job_id == job_id) - legacy == expected - legacy,
          "Work projection set mismatch")
    for item in projections:
        reservation = _call_row(session, tables["program_reservations"], item)
        slot = _call_row(session, tables["program_slots"], item)
        intent = _call_row(session, intent_t, item)
        binding = _call_row(session, tables["program_work_projection_bindings"], item)
        _need(all((reservation, slot, intent, binding)), "Work projection rows unavailable")
        sequence = int(item.audit_sequence)
        _need(dict(binding) == dict(
                  scope_id=item.scope_id, call_id=item.call_id, subject_id=item.subject_id, purpose="work",
                  work_job_id=item.work_job_id, attempt_id=item.attempt_id, slot_id=item.slot_id,
                  policy_revision=int(item.policy_revision), policy_digest=item.policy_digest,
                  projection_revision=int(item.projection_revision), projection_digest=projection_digest(item),
                  audit_sequence=sequence)
              and (reservation.state, slot.state, intent.state)
                  == (item.reservation_state, item.slot_state, item.intent_state)
              and reservation.audit_sequence == slot.audit_sequence == intent.audit_sequence == sequence
              and all(_text(reservation[name]) == getattr(item, name) for name in _AMOUNTS)
              and reservation.subject_id == slot.subject_id == intent.subject_id == item.subject_id
              and reservation.effect_key == intent.effect_key == item.effect_key
              and slot.slot_id == item.slot_id and intent.request_digest == item.request_digest
              and (intent.work_attempt_id, intent.work_lease_digest) == (item.attempt_id, item.lease_digest)
              and (intent.policy_revision, intent.policy_digest) == (int(item.policy_revision), item.policy_digest),
              "Work projection row mismatch")


def _store(session, job_id, payload):
    """Replace or add one projection in the Job JSON, keeping byte order."""
    job = session.get(Job, job_id, with_for_update=True, populate_existing=True)
    root = _raw_job_object(_raw_job(session, job_id, lock=True))
    run = root["repository_run"]
    key = (payload["scope_id"], payload["call_id"])
    entries = [entry for entry in run.get(_ARRAY, ()) if (entry["scope_id"], entry["call_id"]) != key]
    run[_ARRAY] = sorted([*entries, payload], key=lambda entry: entry["call_id"].encode("utf-8"))
    job.resolved = root
    job.updated_at = time.time()
    session.flush()
    # Reading it back applies the size and order limits that later readers use.
    return _projections(_raw_job(session, job_id, lock=True), job_id)


def _check_run_limits(run, projections, allowance_limit_micro):
    """Apply the run's own cost, concurrency and allowance limits to all its calls.

    Earlier legacy records still count. A repair shares limits with its parent
    runs, which are not combined here, so a repair run is refused.
    """
    _need("repair" not in run, "repair run limits are unavailable")
    maximum, concurrency = run.get("max_cost_usd"), run.get("concurrency")
    _need(type(maximum) in (int, float) and type(concurrency) is int, "Work run limits are unavailable")
    def owed(item, unit):
        reserved, actual = (int(getattr(item, f"{state}_{unit}_micro") or 0) for state in ("reserved", "actual"))
        return actual if item.reservation_state == "settled" else max(reserved, actual)
    def micro(value):
        return micro_units(Decimal(str(value)))
    legacy = run.get("budget_reservations", [])
    usd = sum(owed(item, "usd") for item in projections) + micro(run.get("usage_usd", 0)) + sum(
        micro(row["reserved_usd"]) for row in legacy if row["state"] != "settled")
    _need(Decimal(usd) <= Decimal(str(maximum)) * 1_000_000, "Work run cost limit exceeded")
    held = sum(item.slot_state != "released" for item in projections) + len(run.get("active_slots", []))
    _need(held <= concurrency, "Work run concurrency limit exceeded")
    if allowance_limit_micro is not None:
        quotas = [(row["state"], row["quota"]) for row in legacy if "quota" in row]
        allowance = sum(owed(item, "allowance") for item in projections) + sum(
            micro(quota["actual"] if state == "settled" else quota["reserved"]) for state, quota in quotas)
        _need(allowance <= allowance_limit_micro, "Work run allowance limit exceeded")


def _reserve_work_call_in_transaction(database, session, *, scope_id, job_id, attempt_id, lease_digest, call_id,
                                      run_allowance_limit_micro=None, **facts):
    """Create a reservation, slot and intent together with their projection.

    Returns the storage result and call ID. ``existing`` is for reconciliation
    only; it never means that a request may be sent again.
    """
    tables = Base.metadata.tables
    result, owned_call = _prepare_in_transaction(
        database, session, tables, scope_id=scope_id, subject_id=job_id, purpose="work", call_id=call_id,
        context={"attempt_id": attempt_id, "lease_digest": lease_digest}, lock_work_projections=True, **facts)
    if owned_call is None:
        return result, None
    projections = _projections(_raw_job(session, job_id, lock=True), job_id)
    if result == "created":
        reservation_t, slot_t = tables["program_reservations"], tables["program_slots"]
        intent_t, policy_t = tables["program_call_intents"], tables["program_policy_revisions"]
        def row(table):
            return session.execute(select(table).where(table.c.scope_id == scope_id,
                                                       table.c.call_id == owned_call)).mappings().one()
        reservation, slot, intent = row(reservation_t), row(slot_t), row(intent_t)
        policy = session.execute(select(policy_t).where(
            policy_t.c.scope_id == scope_id, policy_t.c.revision == intent.policy_revision)).mappings().one()
        checked = validate_payload({
            "schema_version": SCHEMA_VERSION, "scope_id": scope_id, "work_job_id": job_id, "subject_id": job_id,
            "attempt_id": intent.work_attempt_id, "call_id": owned_call, "slot_id": slot.slot_id,
            "effect_key": intent.effect_key, "purpose": "work", "lease_digest": intent.work_lease_digest,
            "request_digest": intent.request_digest, "policy_digest": intent.policy_digest,
            "policy_revision": str(intent.policy_revision), "allowance_unit": policy.allowance_unit,
            "period_start_ms": str(policy.window_start_ms), "period_end_ms": str(policy.window_end_ms),
            "projection_revision": "1", "audit_sequence": str(intent.audit_sequence),
            "receipt_id": None, "receipt_digest": None, "evidence_id": None,
            "intent_state": intent.state, "reservation_state": reservation.state, "slot_state": slot.state,
            **{name: _text(reservation[name]) for name in _AMOUNTS}})
        session.execute(insert(tables["program_work_projection_bindings"]), dict(
            scope_id=scope_id, call_id=owned_call, subject_id=job_id, purpose="work", work_job_id=job_id,
            attempt_id=checked.attempt_id, slot_id=checked.slot_id, policy_revision=intent.policy_revision,
            policy_digest=intent.policy_digest, projection_revision=1, projection_digest=projection_digest(checked),
            audit_sequence=intent.audit_sequence))
        projections = _store(session, job_id, checked.to_payload())
        run = _raw_job_object(_raw_job(session, job_id, lock=True))["repository_run"]
        _check_run_limits(run, projections, run_allowance_limit_micro)
    _check_bound(session, tables, job_id, projections)
    _compare_actual_work_projection(session, scope_id=scope_id, call_id=owned_call)
    return result, owned_call


def _record_work_known_in_transaction(database, session, *, scope_id, job_id, call_id, **receipt):
    """Record a known outcome and advance the matching projection with it.

    A result within the reservation settles the call and frees its slot. An
    overrun, or a result for a call already marked unknown, keeps the hold.
    Projection v1 has no field for overflow evidence. After an overflow the
    ledger keeps the exact amounts, and later projection comparison refuses
    the call until it is reconciled.
    """
    if not _owner_transaction_is_active(session):
        raise ValueError("owner transaction unavailable")
    tables = Base.metadata.tables
    raw = _raw_job(session, job_id, lock=False)
    projections = _projections(raw, job_id)
    current = [item for item in projections if (item.scope_id, item.call_id) == (scope_id, call_id)]
    _need(len(current) == 1, "Work projection unavailable")
    lock_work_projection_set(session, projections, expected_job_id=job_id)
    _need(_raw_job(session, job_id, lock=True) == raw, "Work Job changed")
    _check_bound(session, tables, job_id, projections)
    result, receipt_id = _record_known_in_transaction(
        database, session, tables, scope_id=scope_id, call_id=call_id, **receipt)
    if result == "existing":
        return result, receipt_id
    checked = current[0]
    _need(int(checked.projection_revision) < MAX_I64, "Work projection revision exhausted")
    reservation = _call_row(session, tables["program_reservations"], checked)
    slot = _call_row(session, tables["program_slots"], checked)
    intent = _call_row(session, tables["program_call_intents"], checked)
    representable = reservation.actual_usd_micro is not None
    revision = int(checked.projection_revision) + 1
    advanced = validate_payload({
        **checked.to_payload(), "projection_revision": str(revision), "audit_sequence": str(intent.audit_sequence),
        "receipt_id": receipt_id if representable else None,
        "receipt_digest": receipt["receipt_digest"] if representable else None,
        "intent_state": intent.state, "reservation_state": reservation.state, "slot_state": slot.state,
        **{name: _text(reservation[name]) for name in _AMOUNTS}})
    binding_t = tables["program_work_projection_bindings"]
    session.execute(update(binding_t).where(binding_t.c.scope_id == scope_id, binding_t.c.call_id == call_id).values(
        projection_revision=revision, projection_digest=projection_digest(advanced),
        audit_sequence=intent.audit_sequence))
    _check_bound(session, tables, job_id, _store(session, job_id, advanced.to_payload()))
    return result, receipt_id
