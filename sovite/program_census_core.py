"""Frozen census capture storage simulator for disposable owner tests.

This works with the dormant v10 relations and caller-supplied fixture bytes.
No product route imports it. It cannot authenticate source/price/permit facts,
attest custody, reconcile the monetary union, complete the v9 batch, or bind a
cutover gate. A complete stream means the fixture bytes were read back exactly.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import hashlib

from sqlalchemy import insert, select

from .collection_transaction import _owner_transaction_is_active
from .db import AuditEvent, Base, canonical, digest
from .program_ledger import _is_lower_hex


# These are the seven logical stream kinds already defined by schema v10.
_STREAM_RELATIONS = {
    "work_jobs": "jobs",
    "work_leases": "worker_execution_leases",
    "canonical_ledger": "program-ledger",
    "collection_sessions": "collection_sessions",
    "collection_state": "collection-state",
    "audit": "audit",
    "cross_scope": "cross-scope",
}
_PERIMETER_KINDS = frozenset({"provider_account", "credential_principal", "execution_route",
                              "target_boundary", "workload_principal", "logical_scope"})
_RELATIONSHIPS = frozenset({"included", "shared", "excluded_proven"})
_VERSION = "fixture-census/v1"
_MAX_PAGE = 128
_MAX_ROWS = 10000
_MAX_TOTAL_ROWS = 50000
_MAX_TOTAL_BYTES = 16 * 1024 * 1024
_MAX_OBJECT_BYTES = 1024 * 1024
_MAX_FIELD_BYTES = 65536


class CensusCaptureError(ValueError):
    """The supplied synthetic capture is incomplete, inconsistent or changed."""


def _need(value):
    if not value:
        raise CensusCaptureError("fixture census capture unavailable")


def _identifier(value):
    return type(value) is str and 1 <= len(value) <= 96 and all("!" <= char <= "~" for char in value)


def _uint(value):
    return type(value) is int and 0 <= value <= (1 << 63) - 1


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _row_frame(key, raw):
    _need(type(key) is bytes and 1 <= len(key) <= 512
          and type(raw) is bytes and 1 <= len(raw) <= _MAX_FIELD_BYTES)
    return len(key).to_bytes(4, "big") + key + len(raw).to_bytes(8, "big") + raw


@dataclass(frozen=True, slots=True)
class FixturePerimeterMember:
    kind: str
    member_digest: str
    relationship: str
    evidence: bytes


@dataclass(frozen=True, slots=True)
class FrozenFixtureCapture:
    scope_id: str
    batch_id: str
    snapshot_id: str
    census_generation: str
    policy_revision: int
    policy_digest: str
    snapshot_digest: str
    fence_digest: str
    owner_epoch: int
    observed_at_ms: int
    page_rows: int
    perimeter: tuple[FixturePerimeterMember, ...]
    # Each stream has ordered opaque primary-key bytes and its exact original
    # record representation. It is an independently retained fixture input,
    # not a scanner or a claim that the source is complete in a real estate.
    streams: tuple[tuple[str, tuple[tuple[bytes, bytes], ...]], ...]


@dataclass(frozen=True, slots=True)
class FixtureCaptureProgress:
    required_streams: int
    complete_streams: int
    source_rows_read_back: int
    pages_read_back: int
    cutover_ready: bool = field(default=False, init=False)


@dataclass(frozen=True)
class _ExpectedCapture:
    manifest: dict
    perimeter: dict
    streams: dict
    pages: dict
    objects: dict
    confirmations: dict
    states: dict


def _expected_capture(source):
    """Compute exact fixture object identities and page-chain commitments."""
    _need(type(source) is FrozenFixtureCapture and all(_identifier(value) for value in (
        source.scope_id, source.batch_id, source.snapshot_id))
        and _is_lower_hex(source.census_generation, 32)
        and all(_is_lower_hex(value, 64) for value in (
            source.policy_digest, source.snapshot_digest, source.fence_digest))
        and all(_uint(value) for value in (source.policy_revision, source.owner_epoch, source.observed_at_ms))
        and source.policy_revision > 0 and type(source.page_rows) is int and 1 <= source.page_rows <= _MAX_PAGE
        and type(source.perimeter) is tuple and 1 <= len(source.perimeter) <= 256
        and type(source.streams) is tuple and len(source.streams) == len(_STREAM_RELATIONS))
    binding = {name: getattr(source, name) for name in (
        "scope_id", "batch_id", "snapshot_id", "census_generation", "policy_revision", "policy_digest",
        "snapshot_digest", "fence_digest", "owner_epoch")}
    scope = {name: binding[name] for name in ("scope_id", "batch_id")}
    objects, confirmations, perimeter, streams, pages, summaries = {}, {}, {}, {}, {}, {}
    total_bytes = total_rows = source_bytes = 0
    states = {}

    def object_for(kind, subject_id, raw):
        nonlocal total_bytes
        _need(type(raw) is bytes and 1 <= len(raw) <= _MAX_OBJECT_BYTES)
        total_bytes += len(raw)
        _need(total_bytes <= _MAX_TOTAL_BYTES)
        confirmation_id = digest({"fixture": _VERSION, "binding": binding, "kind": kind, "subject": subject_id})
        ref = "fixture:" + confirmation_id
        _need(ref not in objects)
        objects[ref] = raw
        confirmations[(kind, subject_id)] = {**scope, "confirmation_id": confirmation_id,
            "subject_kind": kind, "subject_id": subject_id, "object_ref": ref, "object_digest": _sha(raw),
            "byte_count": len(raw), "representation_version": _VERSION,
            "verifier_identity_digest": digest({"fixture-verifier": _VERSION}),
            "result": "confirmed", "observed_at_ms": source.observed_at_ms}

    for member in source.perimeter:
        _need(type(member) is FixturePerimeterMember and type(member.kind) is str and member.kind in _PERIMETER_KINDS
              and type(member.relationship) is str and member.relationship in _RELATIONSHIPS and _is_lower_hex(member.member_digest, 64)
              and type(member.evidence) is bytes and 1 <= len(member.evidence) <= _MAX_OBJECT_BYTES)
        key = (member.kind, member.member_digest)
        _need(key not in perimeter)
        perimeter[key] = {**scope, "member_kind": member.kind, "member_digest": member.member_digest,
                          "relationship": member.relationship, "evidence_digest": _sha(member.evidence)}
        object_for("perimeter_member", digest(list(key)), member.evidence)
    _need({kind for kind, _ in perimeter} == _PERIMETER_KINDS)

    for stream in source.streams:
        _need(type(stream) is tuple and len(stream) == 2)
        kind, rows = stream
        _need(type(kind) is str and kind in _STREAM_RELATIONS and kind not in streams
              and type(rows) is tuple and len(rows) <= _MAX_ROWS)
        total_rows += len(rows)
        _need(total_rows <= _MAX_TOTAL_ROWS)
        streams[kind] = {**scope, "stream_id": kind, "stream_kind": kind,
                         "source_relation": _STREAM_RELATIONS[kind], "source_schema_version": "10",
                         "key_codec": _VERSION, "canonicalization_version": _VERSION,
                         "snapshot_id": source.snapshot_id, "required": 1}
        frames = []
        previous = None
        for row in rows:
            _need(type(row) is tuple and len(row) == 2)
            key, raw = row
            frame = _row_frame(key, raw)
            source_bytes += len(frame)
            _need(source_bytes <= _MAX_TOTAL_BYTES and (previous is None or previous < key))
            previous = key
            frames.append(frame)
        stream_hash = hashlib.sha256()
        cursor = previous_page = previous_chain = None
        byte_count = 0
        prefix_counts = [(0, 0)]
        for index in range(0, len(rows), source.page_rows):
            end = min(index + source.page_rows, len(rows))
            number = index // source.page_rows + 1
            _need(sum(len(frame) for frame in frames[index:end]) <= _MAX_OBJECT_BYTES)
            raw = b"".join(frames[index:end])
            stream_hash.update(raw)
            byte_count += len(raw)
            prefix_counts.append((end, byte_count))
            first_key, last_key = rows[index][0], rows[end - 1][0]
            page_digest = _sha(raw)
            chain = digest({"fixture": _VERSION, "binding": binding, "stream_id": kind,
                "page_number": number, "first_key": first_key.hex(), "last_key": last_key.hex(),
                "cursor_before": None if cursor is None else cursor.hex(), "row_count": end - index,
                "byte_count": len(raw), "page_digest": page_digest, "previous_page_digest": previous_page,
                "previous_chain_digest": previous_chain})
            pages[(kind, number)] = {**scope, "stream_id": kind, "page_number": number,
                "first_key": first_key, "last_key": last_key, "cursor_before": cursor, "cursor_after": last_key,
                "row_count": end - index, "byte_count": len(raw), "page_digest": page_digest,
                "previous_page_digest": previous_page, "chain_digest": chain,
                "canonicalization_version": _VERSION}
            object_for("page", f"{kind}:{number}", raw)
            cursor, previous_page, previous_chain = last_key, page_digest, chain
        summaries[kind] = {"row_count": len(rows), "byte_count": byte_count,
                           "page_count": (len(rows) + source.page_rows - 1) // source.page_rows,
                           "stream_digest": stream_hash.hexdigest()}
        for count, (row_count, captured_bytes) in enumerate(prefix_counts):
            complete = count == summaries[kind]["page_count"]
            states[(kind, count)] = {**scope, "stream_id": kind, "state": "complete" if complete else "scanning",
                "row_count": row_count, "page_count": count, "byte_count": captured_bytes,
                "stream_digest": summaries[kind]["stream_digest"] if complete else None,
                "last_page_number": count if complete else None}
        object_for("stream", kind, canonical({**streams[kind], **summaries[kind]}))
    _need(set(streams) == set(_STREAM_RELATIONS))
    manifest = {**binding, "perimeter_version": _VERSION,
        "perimeter_digest": digest([perimeter[key] for key in sorted(perimeter)]),
        "stream_set_version": _VERSION, "required_stream_digest": digest(sorted(streams)),
        "manifest_version": _VERSION}
    object_for("manifest", source.batch_id, canonical(manifest))
    # The v9 snapshot_digest remains the original legacy-baseline binding.
    # The separate source_snapshot confirmation holds the full stream summary.
    object_for("source_snapshot", source.snapshot_id, canonical({"manifest": manifest,
        "page_rows": source.page_rows, "streams": summaries}))
    return _ExpectedCapture(manifest, perimeter, streams, pages, objects, confirmations, states)


def _fixture_custody_objects(source):
    """Produce fixtures for a separate byte-retention/readback test lane."""
    return _expected_capture(source).objects


def _rows(session, table, scope, limit):
    rows = session.execute(select(table).where(*(table.c[name] == value for name, value in scope.items()))
                           .order_by(*table.primary_key.columns).limit(limit + 1).with_for_update()).mappings().all()
    _need(len(rows) <= limit)
    return rows


def _without_audit(row):
    return {name: value for name, value in row.items() if name not in {"audit_sequence", "created_audit_sequence"}}


def _indexed(rows, key):
    result = {key(row): _without_audit(row) for row in rows}
    _need(len(result) == len(rows))
    return result


def _prefixes(pages, expected):
    counts = dict.fromkeys(_STREAM_RELATIONS, 0)
    for kind, number in sorted(pages):
        _need((kind, number) in expected and number == counts[kind] + 1)
        counts[kind] = number
    return counts


def _manifest_state(expected, states):
    source_rows = sum(state["row_count"] for state in states.values())
    # Every captured source row is still pending a real union reconciliation.
    # No union amount or free-capacity claim is made by this fixture.
    return {"scope_id": expected.manifest["scope_id"], "batch_id": expected.manifest["batch_id"],
        "state": "scanning", "required_stream_count": len(states),
        "complete_stream_count": sum(state["state"] == "complete" for state in states.values()),
        "source_row_count": source_rows, "union_row_count": 0, "unmatched_count": source_rows,
        "union_usd_micro": 0, "union_allowance_micro": 0, "held_slots": 0, "reconciliation_digest": None}


def _state_payload(row):
    return {name: value for name, value in _without_audit(row).items() if name != "state_revision"}


def _verify_state_history(expected, stream_rows, manifest_rows, page_rows, created_audit, audits):
    """Reconstruct each append-only state transition in its actual audit order."""
    states_by_audit, pages_by_audit = defaultdict(list), defaultdict(list)
    for row in stream_rows:
        states_by_audit[row["audit_sequence"]].append(row)
    for row in page_rows:
        pages_by_audit[row["audit_sequence"]].append(row)
    counts = dict.fromkeys(_STREAM_RELATIONS, 0)
    latest = {}
    previous_audit = 0
    _need(len(audits) == len(manifest_rows))
    for revision, (row, audit) in enumerate(zip(manifest_rows, audits), 1):
        sequence = row["audit_sequence"]
        _need(row["state_revision"] == revision and sequence > previous_audit
              and (revision != 1 or sequence == created_audit))
        changed = set(_STREAM_RELATIONS) if revision == 1 else set()
        for page in sorted(pages_by_audit.pop(sequence, []), key=lambda page: (page["stream_id"], page["page_number"])):
            kind = page["stream_id"]
            _need(kind in counts and page["page_number"] == counts[kind] + 1)
            counts[kind] += 1
            changed.add(kind)
        state_rows = states_by_audit.pop(sequence, [])
        _need(bool(changed) and len(state_rows) == len(changed) and {state["stream_id"] for state in state_rows} == changed)
        for state in state_rows:
            kind = state["stream_id"]
            expected_revision = latest[kind]["state_revision"] + 1 if kind in latest else 1
            _need(state["state_revision"] == expected_revision
                  and _state_payload(state) == expected.states[(kind, counts[kind])])
            latest[kind] = state
        _need(_state_payload(row) == _manifest_state(expected, {kind: _state_payload(state) for kind, state in latest.items()})
              and audit.sequence == sequence and audit.detail == {
                  "scope_id": expected.manifest["scope_id"], "snapshot_id": expected.manifest["snapshot_id"],
                  "source_rows_read_back": row["source_row_count"], "pages_read_back": sum(counts.values())})
        previous_audit = sequence
    _need(bool(manifest_rows) and not states_by_audit and not pages_by_audit)
    return latest


def _stage_fixture_capture_in_transaction(database, session, source, readback):
    """Append a verified fixture prefix; exact retries do not write new rows.

    `readback` contains full immutable bytes read outside the transaction for
    every supplied custody object, including previously staged pages. Every
    required manifest/source/perimeter/stream object must be present. Pages may
    arrive as contiguous prefixes of their streams. No external I/O occurs
    while the existing owner transaction holds the audit lock.
    """
    _need(_owner_transaction_is_active(session))
    expected = _expected_capture(source)
    _need(type(readback) is dict and len(readback) <= len(expected.objects)
          and all(type(ref) is str and ref in expected.objects and type(raw) is bytes
                  and raw == expected.objects[ref] for ref, raw in readback.items()))
    present = {key: value for key, value in expected.confirmations.items() if value["object_ref"] in readback}
    _need(all(key in present for key in expected.confirmations if key[0] != "page"))
    supplied_pages = {key: page for key, page in expected.pages.items()
                      if ("page", f"{key[0]}:{key[1]}") in present}
    counts = _prefixes(supplied_pages, expected.pages)
    states = {kind: expected.states[(kind, count)] for kind, count in counts.items()}
    expected_manifest_state = _manifest_state(expected, states)
    tables = Base.metadata.tables
    scope = {"scope_id": source.scope_id, "batch_id": source.batch_id}
    scope_table = tables["program_budget_scopes"]
    scope_row = session.execute(select(scope_table).where(scope_table.c.id == source.scope_id)
                                .with_for_update()).mappings().one_or_none()
    _need(scope_row is not None and (scope_row["policy_revision"], scope_row["policy_digest"]) ==
          (source.policy_revision, source.policy_digest))
    gate = tables["program_gate_state"]
    gate_row = session.execute(select(gate).where(gate.c.scope_id == source.scope_id).with_for_update()).mappings().one_or_none()
    _need(gate_row is None or (gate_row["mode"] == "disabled" and gate_row["cutover_batch_id"] is None))
    policy = tables["program_policy_revisions"]
    policy_row = session.execute(select(policy).where(policy.c.scope_id == source.scope_id,
             policy.c.revision == source.policy_revision).with_for_update()).mappings().one_or_none()
    _need(policy_row is not None and policy_row["policy_digest"] == source.policy_digest)
    batch = tables["program_census_batches"]
    batch_row = _rows(session, batch, scope, 1)
    _need(len(batch_row) == 1 and batch_row[0]["state"] == "draft"
          and all(batch_row[0][field] == expected.manifest[field] for field in (
              "census_generation", "policy_revision", "policy_digest", "snapshot_digest", "fence_digest", "owner_epoch")))
    _need(not _rows(session, tables["program_census_gate_bindings"], scope, 0))

    manifest_table = tables["program_census_manifests"]
    perimeter_table = tables["program_census_perimeter_members"]
    streams_table = tables["program_census_streams"]
    pages_table = tables["program_census_pages"]
    confirmation_table = tables["program_census_confirmations"]
    stream_state_table = tables["program_census_stream_states"]
    manifest_state_table = tables["program_census_manifest_states"]
    manifests = _rows(session, manifest_table, scope, 1)
    raw_perimeter = _rows(session, perimeter_table, scope, len(expected.perimeter))
    raw_streams = _rows(session, streams_table, scope, len(expected.streams))
    raw_pages = _rows(session, pages_table, scope, len(expected.pages))
    raw_confirmations = _rows(session, confirmation_table, scope, len(expected.confirmations))
    perimeter_rows = _indexed(raw_perimeter, lambda row: (row["member_kind"], row["member_digest"]))
    stream_rows = _indexed(raw_streams, lambda row: row["stream_id"])
    page_rows = _indexed(raw_pages, lambda row: (row["stream_id"], row["page_number"]))
    confirmation_rows = _indexed(raw_confirmations, lambda row: (row["subject_kind"], row["subject_id"]))
    state_rows = _rows(session, stream_state_table, scope, len(expected.pages) + len(expected.streams))
    manifest_states = _rows(session, manifest_state_table, scope, len(expected.pages) + 1)
    audits = session.scalars(select(AuditEvent).where(AuditEvent.actor == "program-census-fixture",
        AuditEvent.action == "stage-capture", AuditEvent.target == source.batch_id,
        AuditEvent.detail["scope_id"].as_string() == source.scope_id).order_by(AuditEvent.sequence)
        .limit(len(expected.pages) + 2)).all()
    _need(len(audits) <= len(expected.pages) + 1)
    existing_counts = _prefixes(page_rows, expected.pages)
    page_audits = {("page", f"{row['stream_id']}:{row['page_number']}"): row["audit_sequence"] for row in raw_pages}
    existing_confirmations = {key: value for key, value in expected.confirmations.items()
                              if key[0] != "page" or key in page_audits}
    if manifests:
        _need(_without_audit(manifests[0]) == expected.manifest and perimeter_rows == expected.perimeter
              and stream_rows == expected.streams and confirmation_rows == existing_confirmations
              and all(key in supplied_pages and page == supplied_pages[key] for key, page in page_rows.items()))
        created = manifests[0]["created_audit_sequence"]
        _need(all(row["audit_sequence"] == created for row in [*raw_perimeter, *raw_streams])
              and all(row["audit_sequence"] == page_audits.get((row["subject_kind"], row["subject_id"]), created)
                      for row in raw_confirmations))
        latest = _verify_state_history(expected, state_rows, manifest_states, raw_pages, created, audits)
    else:
        _need(not any((perimeter_rows, stream_rows, page_rows, confirmation_rows, state_rows, manifest_states, audits)))
        latest = {}
    if not manifests or counts != existing_counts:
        audit = database.audit(session, "program-census-fixture", "stage-capture", source.batch_id,
            {"scope_id": source.scope_id, "snapshot_id": source.snapshot_id,
             "source_rows_read_back": expected_manifest_state["source_row_count"], "pages_read_back": sum(counts.values())})
        session.flush()
        sequence = audit.sequence
        if not manifests:
            session.execute(insert(manifest_table), {**expected.manifest, "created_audit_sequence": sequence})
            session.execute(insert(perimeter_table), [{**row, "audit_sequence": sequence} for row in expected.perimeter.values()])
            session.execute(insert(streams_table), [{**row, "audit_sequence": sequence} for row in expected.streams.values()])
        new_pages = [{**page, "audit_sequence": sequence} for key, page in supplied_pages.items() if key not in page_rows]
        if new_pages:
            session.execute(insert(pages_table), new_pages)
        new_confirmations = [{**value, "audit_sequence": sequence} for key, value in present.items() if key not in confirmation_rows]
        if new_confirmations:
            session.execute(insert(confirmation_table), new_confirmations)
        for kind, state in states.items():
            if kind not in latest or counts[kind] != existing_counts[kind]:
                revision = latest[kind]["state_revision"] + 1 if kind in latest else 1
                session.execute(insert(stream_state_table), {**state, "state_revision": revision, "audit_sequence": sequence})
        session.execute(insert(manifest_state_table), {**expected_manifest_state,
            "state_revision": len(manifest_states) + 1, "audit_sequence": sequence})
    return FixtureCaptureProgress(len(states), expected_manifest_state["complete_stream_count"],
                                  expected_manifest_state["source_row_count"], sum(counts.values()))
