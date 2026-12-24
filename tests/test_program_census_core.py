"""Disposable cross-dialect capture staging; no live census or gate authority."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import struct
from threading import Barrier

import pytest
from sqlalchemy import delete, func, insert, select, update

from sovite.census_report import _FIELDS, _capture_fixture_report, _scan_stream
from sovite.collection_transaction import owner_transaction
from sovite.db import Base, canonical, digest
from sovite.program_census_core import (
    CensusCaptureError,
    FixturePerimeterMember,
    FrozenFixtureCapture,
    _expected_capture,
    _fixture_custody_objects,
    _stage_fixture_capture_in_transaction,
)
from sovite.program_ledger_core import _baseline_payload
from test_census_report import _seed, db  # noqa: F401 - existing isolated dialect fixture


SCOPE = "private-scope-canary"
BATCH = "batch"
TABLES = Base.metadata.tables
KINDS = ("work_jobs", "work_leases", "canonical_ledger", "collection_sessions", "collection_state", "audit", "cross_scope")


def _rows(db, name):
    with db.sessions() as session:
        return [dict(row) for row in session.execute(select(TABLES[name]).order_by(*TABLES[name].primary_key.columns)).mappings()]


def _group_relation(name):
    if name == "jobs":
        return "work_jobs"
    if name == "worker_execution_leases":
        return "work_leases"
    if name.startswith("program_"):
        return "canonical_ledger"
    if name == "collection_sessions":
        return "collection_sessions"
    if name.startswith("collection_"):
        return "collection_state"
    return "audit"


def _source(db):
    """Independent selected-row fixture snapshot from one read-only transaction."""
    groups = {kind: [] for kind in KINDS}
    connection = db.engine.connect()
    try:
        dialect = connection.dialect.name
        if dialect == "sqlite":
            connection.exec_driver_sql("PRAGMA query_only=ON")
            connection.commit()
            connection.exec_driver_sql("BEGIN")
        else:
            connection = connection.execution_options(isolation_level="REPEATABLE READ")
            connection.begin()
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        for name, fields in _FIELDS.items():
            table = TABLES[name]
            count = connection.scalar(select(func.count()).select_from(table))
            rows, _, _ = _scan_stream(connection, table, fields, dialect, 2, count)
            for row in rows:
                key = canonical([name] + [row[column.name] for column in table.primary_key])
                raw = canonical(row)
                groups[_group_relation(name)].append((key, raw))
                # Independently enumerate cross-scope identities even when a
                # canonical ledger row already appears in another stream.
                if name in {"program_subject_registry", "program_budget_subjects", "collection_sessions"}:
                    groups["cross_scope"].append((key, raw))
        batch = connection.execute(select(TABLES["program_census_batches"])).mappings().one()
        connection.rollback()
    finally:
        if connection.dialect.name == "sqlite":
            connection.exec_driver_sql("PRAGMA query_only=OFF")
            connection.commit()
        connection.close()
    perimeter = tuple(FixturePerimeterMember(kind, digest({"fixture-member": kind}), "included",
            canonical({"fixture-evidence": kind})) for kind in (
                "provider_account", "credential_principal", "execution_route", "target_boundary", "workload_principal", "logical_scope"))
    return FrozenFixtureCapture(SCOPE, BATCH, "fixture-snapshot", batch["census_generation"], batch["policy_revision"],
        batch["policy_digest"], batch["snapshot_digest"], batch["fence_digest"], batch["owner_epoch"], 10, 2, perimeter,
        tuple((kind, tuple(sorted(groups[kind]))) for kind in KINDS))


@pytest.fixture
def capture(db):
    _seed(db)
    batch = TABLES["program_census_batches"]
    # The existing v9 snapshot/baseline is independent of the full selected
    # source-stream manifest. Bind both without changing its dormant state.
    links = _rows(db, "program_legacy_links")
    with owner_transaction(db) as session:
        audit = db.audit(session, "fixture", "frozen-baseline", BATCH)
        session.flush()
        session.execute(update(batch).values(snapshot_digest=digest([_baseline_payload(row) for row in links]),
                                        fence_digest="b" * 64, owner_epoch=7, audit_sequence=audit.sequence))
    source = _source(db)
    objects = _fixture_custody_objects(source)
    return db, source, objects


def _stage(db, source, readback):
    with owner_transaction(db) as session:
        return _stage_fixture_capture_in_transaction(db, session, source, readback)


def _prefix(source, objects, page_limit):
    expected = _expected_capture(source)
    refs = {value["object_ref"] for key, value in expected.confirmations.items()
            if key[0] != "page" or int(key[1].rsplit(":", 1)[1]) <= page_limit}
    return {ref: objects[ref] for ref in refs}


def _assert_inert(db):
    assert _rows(db, "program_census_batches")[0]["state"] == "draft"
    assert not _rows(db, "program_census_gate_bindings")
    assert not _rows(db, "program_gate_state")
    assert all(row["state"] == "scanning" and row["reconciliation_digest"] is None
               for row in _rows(db, "program_census_manifest_states"))


def _framed(rows):
    # Independent byte-format oracle. Avoid the composition helper so a bad
    # framing, digest or page-boundary implementation cannot verify itself.
    return b"".join(struct.pack(">I", len(key)) + key + struct.pack(">Q", len(raw)) + raw for key, raw in rows)


def test_frozen_census_resumes_and_replays_with_exact_custody(capture, tmp_path):
    db, source, objects = capture
    # Actual off-transaction retained bytes, read back independently. This is
    # a disposable local custody fixture, not an external custody verifier.
    for number, (ref, raw) in enumerate(objects.items()):
        (tmp_path / f"object-{number}").write_bytes(raw)
    readback = {ref: (tmp_path / f"object-{number}").read_bytes() for number, ref in enumerate(objects)}
    partial = _prefix(source, readback, 1)
    started = _stage(db, source, partial)
    assert started.required_streams == 7 and started.complete_streams < 7 and not started.cutover_ready
    before = len(_rows(db, "audit_events"))
    assert _stage(db, source, partial) == started
    assert len(_rows(db, "audit_events")) == before
    _assert_inert(db)
    completed = _stage(db, source, readback)
    assert completed.complete_streams == completed.required_streams == 7 and completed.cutover_ready is False
    assert completed.source_rows_read_back == sum(len(rows) for _, rows in source.streams)
    assert completed.pages_read_back == sum((len(rows) + 1) // 2 for _, rows in source.streams)
    pages = {(row["stream_id"], row["page_number"]): row for row in _rows(db, "program_census_pages")}
    latest = {row["stream_id"]: row for row in _rows(db, "program_census_stream_states")}
    proofs = {row["object_ref"]: row for row in _rows(db, "program_census_confirmations")}
    for kind, rows in source.streams:
        previous_digest = previous_cursor = None
        for index in range(0, len(rows), 2):
            number = index // 2 + 1
            page = pages[(kind, number)]
            page_rows = rows[index:index + 2]
            framed = _framed(page_rows)
            assert page["page_digest"] == hashlib.sha256(framed).hexdigest()
            assert page["row_count"] == len(page_rows) and page["byte_count"] == len(framed)
            assert (page["first_key"], page["cursor_after"]) == (page_rows[0][0], page_rows[-1][0])
            assert (page["previous_page_digest"], page["cursor_before"]) == (previous_digest, previous_cursor)
            previous_digest, previous_cursor = page["page_digest"], page["last_key"]
        assert latest[kind]["stream_digest"] == hashlib.sha256(_framed(rows)).hexdigest()
        assert latest[kind]["row_count"] == len(rows) and latest[kind]["state"] == "complete"
    source_receipt = next(row for row in proofs.values() if row["subject_kind"] == "source_snapshot")
    frozen_summary = json.loads(readback[source_receipt["object_ref"]])
    assert frozen_summary["manifest"]["snapshot_digest"] == source.snapshot_digest
    assert frozen_summary["manifest"]["fence_digest"] == source.fence_digest
    for kind, rows in source.streams:
        assert frozen_summary["streams"][kind] == {"row_count": len(rows), "byte_count": len(_framed(rows)),
            "page_count": (len(rows) + 1) // 2, "stream_digest": hashlib.sha256(_framed(rows)).hexdigest()}
    assert set(proofs) == set(readback)
    assert all(row["object_digest"] == hashlib.sha256(readback[ref]).hexdigest()
               and row["byte_count"] == len(readback[ref]) for ref, row in proofs.items())
    assert _rows(db, "program_census_manifest_states")[-1]["unmatched_count"] == completed.source_rows_read_back
    before = len(_rows(db, "audit_events"))
    assert _stage(db, source, readback) == completed and len(_rows(db, "audit_events")) == before
    _assert_inert(db)
    # The older diagnostic observes the real collection-only obligation and
    # one legacy link. The capture has deliberately made no union claim.
    diagnostics = _capture_fixture_report(db)["diagnostics"]
    assert diagnostics["canonical_obligations"] == 2 and diagnostics["deduplicated_work_matches"] == 1
    assert diagnostics["issues"]["collection_obligations_without_job"] == 1


@pytest.mark.parametrize("mutation", ["missing-source", "bad-readback", "page-gap", "extra-object", "missing-stream",
                                    "duplicate-key", "oversized-row", "wrong-fence", "missing-perimeter"])
def test_capture_rejects_incomplete_or_changed_frozen_source(capture, mutation):
    db, source, objects = capture
    expected = _expected_capture(source)
    if mutation == "missing-source":
        del objects[expected.confirmations[("source_snapshot", source.snapshot_id)]["object_ref"]]
    elif mutation == "bad-readback":
        ref = expected.confirmations[("page", "canonical_ledger:1")]["object_ref"]
        objects[ref] += b"bad"
    elif mutation == "page-gap":
        del objects[expected.confirmations[("page", "canonical_ledger:1")]["object_ref"]]
    elif mutation == "extra-object":
        objects["other"] = b"extra"
    elif mutation == "missing-stream":
        source = replace(source, streams=source.streams[:-1])
    elif mutation == "duplicate-key":
        kind, rows = next(item for item in source.streams if item[0] == "canonical_ledger")
        source = replace(source, streams=tuple((name, (rows[0], *rows) if name == kind else records)
                                                for name, records in source.streams))
    elif mutation == "oversized-row":
        kind, rows = next(item for item in source.streams if item[0] == "canonical_ledger")
        source = replace(source, streams=tuple((name, ((rows[0][0], b"x" * 65537), *rows[1:])
                    if name == kind else records) for name, records in source.streams))
    elif mutation == "wrong-fence":
        source = replace(source, fence_digest="f" * 64)
        objects = _fixture_custody_objects(source)
    else:
        source = replace(source, perimeter=source.perimeter[:-1])
    before = len(_rows(db, "audit_events"))
    with pytest.raises(CensusCaptureError):
        _stage(db, source, objects)
    assert not _rows(db, "program_census_manifests") and len(_rows(db, "audit_events")) == before
    _assert_inert(db)


def test_resume_requires_same_live_frozen_source_and_prior_readback(capture):
    db, source, objects = capture
    partial = _prefix(source, objects, 1)
    _stage(db, source, partial)
    persisted_audit = len(_rows(db, "audit_events"))
    # A new current source snapshot with the same snapshot_id is not a resume.
    with owner_transaction(db) as session:
        audit = db.audit(session, "fixture", "late-source-edit", BATCH)
        session.flush()
        session.execute(update(TABLES["jobs"]).values(status="completed"))
    changed = _source(db)
    assert changed.snapshot_id == source.snapshot_id and changed.streams != source.streams
    with pytest.raises(CensusCaptureError):
        _stage(db, changed, _fixture_custody_objects(changed))
    missing = _prefix(source, objects, 0)
    with pytest.raises(CensusCaptureError):
        _stage(db, source, missing)
    assert len(_rows(db, "audit_events")) == persisted_audit + 1
    assert _stage(db, source, objects).complete_streams == 7
    _assert_inert(db)


@pytest.mark.parametrize("table,values", [
    ("program_census_pages", {"chain_digest": "f" * 64}),
    ("program_census_pages", {"cursor_after": b"wrong"}),
    ("program_census_confirmations", {"object_digest": "f" * 64}),
    ("program_census_manifests", {"required_stream_digest": "f" * 64}),
    ("program_census_stream_states", {"byte_count": 999}),
    ("program_census_manifest_states", {"source_row_count": 999}),
])
def test_durable_capture_corruption_is_never_repaired_or_advanced(capture, table, values):
    db, source, objects = capture
    _stage(db, source, _prefix(source, objects, 1))
    selected = TABLES[table]
    target = _rows(db, table)[0]
    keys = [selected.c[column.name] == target[column.name] for column in selected.primary_key]
    with db.sessions.begin() as session:
        session.execute(update(selected).where(*keys).values(**values))
    before = len(_rows(db, "audit_events"))
    with pytest.raises(CensusCaptureError):
        _stage(db, source, objects)
    assert len(_rows(db, "audit_events")) == before
    _assert_inert(db)


def test_rolled_back_capture_rows_cannot_hide_committed_audit_history(capture):
    db, source, objects = capture
    _stage(db, source, _prefix(source, objects, 1))
    _stage(db, source, objects)
    last = _rows(db, "program_census_manifest_states")[-1]["audit_sequence"]
    with db.sessions.begin() as session:
        for name in ("program_census_manifest_states", "program_census_stream_states", "program_census_confirmations",
                     "program_census_pages"):
            table = TABLES[name]
            session.execute(delete(table).where(table.c.audit_sequence == last))
    before = len(_rows(db, "audit_events"))
    with pytest.raises(CensusCaptureError):
        _stage(db, source, objects)
    assert len(_rows(db, "audit_events")) == before
    _assert_inert(db)


def test_lost_reply_and_two_concurrent_fixture_writers_do_not_duplicate(capture):
    db, source, objects = capture
    partial = _prefix(source, objects, 1)
    _stage(db, source, partial)
    previous = len(_rows(db, "audit_events"))
    barrier = Barrier(2)
    def resume():
        barrier.wait(timeout=10)
        return _stage(db, source, objects)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: resume(), range(2)))
    assert results[0] == results[1] and results[0].complete_streams == 7
    assert len(_rows(db, "audit_events")) == previous + 1
    assert len(_rows(db, "program_census_manifest_states")) == 2
    _assert_inert(db)


def test_unowned_or_failed_transaction_cannot_leave_partial_capture(capture, monkeypatch):
    db, source, objects = capture
    with db.sessions.begin() as session:
        with pytest.raises(CensusCaptureError):
            _stage_fixture_capture_in_transaction(db, session, source, objects)
    before = len(_rows(db, "audit_events"))
    with pytest.raises(RuntimeError, match="injected after page insert"):
        with owner_transaction(db) as session:
            execute = session.execute
            def fail_after_pages(statement, *args, **kwargs):
                result = execute(statement, *args, **kwargs)
                if getattr(statement, "is_insert", False) and statement.table.name == "program_census_pages":
                    raise RuntimeError("injected after page insert")
                return result
            monkeypatch.setattr(session, "execute", fail_after_pages)
            _stage_fixture_capture_in_transaction(db, session, source, objects)
    assert len(_rows(db, "audit_events")) == before
    for name in ("program_census_manifests", "program_census_pages", "program_census_confirmations", "program_census_stream_states"):
        assert not _rows(db, name)
    assert _stage(db, source, objects).complete_streams == 7
    _assert_inert(db)


@pytest.mark.parametrize("blocked_by", ["gate", "batch"])
def test_gate_and_batch_state_cannot_enable_fixture_writer(capture, blocked_by):
    db, source, objects = capture
    gate = TABLES["program_gate_state"]
    with owner_transaction(db) as session:
        audit = db.audit(session, "fixture", "inhibited-gate-negative", BATCH)
        session.flush()
        if blocked_by == "gate":
            session.execute(insert(gate), dict(scope_id=SCOPE, policy_revision=source.policy_revision,
                        policy_digest=source.policy_digest, mode="inhibited", revision=1, audit_sequence=audit.sequence))
        else:
            session.execute(update(TABLES["program_census_batches"]).values(state="complete", audit_sequence=audit.sequence))
    with pytest.raises(CensusCaptureError):
        _stage(db, source, objects)
    assert not _rows(db, "program_census_manifests")


def test_existing_disabled_gate_is_never_mutated(capture):
    db, source, objects = capture
    gate = TABLES["program_gate_state"]
    with owner_transaction(db) as session:
        audit = db.audit(session, "fixture", "disabled-gate", BATCH)
        session.flush()
        session.execute(insert(gate), dict(scope_id=SCOPE, policy_revision=source.policy_revision,
                    policy_digest=source.policy_digest, mode="disabled", revision=1, audit_sequence=audit.sequence))
    before = _rows(db, "program_gate_state")
    assert _stage(db, source, objects).complete_streams == 7
    assert _rows(db, "program_gate_state") == before
    assert not _rows(db, "program_census_gate_bindings")
    assert _rows(db, "program_census_batches")[0]["state"] == "draft"
