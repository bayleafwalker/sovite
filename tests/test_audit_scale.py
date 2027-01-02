"""Run via ./dev pg resource-targets -- -k audit_scale -s."""
import asyncio
import os
import re
import statistics
import time
from pathlib import Path

import pytest

from fastapi.testclient import TestClient
from sqlalchemy import event, update

from sovite.api import create_app
from sovite.collection_transaction import owner_transaction
from sovite.db import MetadataRow, digest
from sovite.lease_service import ExecutionPrincipal
from sovite.remote_execution import RemoteExecution
from sovite.service import Platform
from sovite.settings import Settings
from sovite.worker import Worker
from test_migrations import postgres_roles
from test_resource_schema_v2 import schema6


def populate(db, count):
    with db.engine.begin() as conn:
        with conn.connection.driver_connection.cursor() as cur:
            with cur.copy(f'COPY "{db.schema}".audit_events FROM STDIN') as copy:
                previous = "0" * 64
                for sequence in range(1, count + 1):
                    body = dict(sequence=sequence, created_at=1., actor="worker", action="pull",
                                target="idle", detail={}, previous_hash=previous)
                    current = digest(body)
                    copy.write_row((sequence, 1., "worker", "pull", "idle", "{}", previous, current))
                    previous = current
            cur.execute(f'''INSERT INTO "{db.schema}".worker_execution_operations
                SELECT 'worker', 'instance', i::text, 'pull', repeat('0',64), NULL, NULL,
                       '{{}}'::json, 1, 1 FROM generate_series(1, %s) i''', (count,))
        conn.execute(update(MetadataRow).where(MetadataRow.key == "audit_head")
                     .values(value=dict(sequence=count, hash=previous)))


def bounded(sql, params):
    sql = " ".join(sql.lower().replace('"', '').split())
    if not re.search(r'\b(from|join)\b', sql):
        return
    assert " or " not in sql and " union " not in sql and " join " not in sql, sql
    if "worker_execution_operations" in sql:
        for column in ("workload_id", "instance_id", "operation_id"):
            assert f"worker_execution_operations.{column} = %(" in sql, sql
    if "audit_events" in sql:
        if "audit_events.sequence = %(" in sql:
            return
        limit = re.search(r' limit %\((\w+)\)', sql)
        assert limit and 0 < params[limit[1]] <= 1000 and 'offset' not in sql, sql
        assert re.search(r"order by [\w.]*audit_events.sequence( desc)? limit ", sql), sql
        if " where " in sql:
            assert re.search(r" where [\w.]*audit_events.sequence <= %\(\w+\)s(::\w+)? order by ", sql), sql


@pytest.mark.parametrize("sql", [
    "SELECT * FROM audit_events ORDER BY sequence",
    "SELECT count(*) FROM audit_events",
    "SELECT * FROM audit_events ORDER BY audit_events.sequence LIMIT %(huge)s",
    "SELECT * FROM worker_execution_operations WHERE workload_id = %(w)s",
])
def test_audit_scale_rejects_unbounded_sql(sql):
    with pytest.raises(AssertionError):
        bounded(sql, {"huge": 1000000})


def measure(results, name, operation, repeat=1):
    # Linux resets this process's RSS high-water mark to current RSS.
    Path("/proc/self/clear_refs").write_text("5")
    times = []
    for _ in range(repeat):
        start = time.perf_counter()
        operation()
        times.append(time.perf_counter() - start)
    # The median ignores one pause on a shared machine, but not a slow operation.
    # Peak memory and the captured query plans still cover every call.
    elapsed = statistics.median(times)
    peak = int(re.search(r"VmHWM:\s+(\d+)", Path("/proc/self/status").read_text())[1]) / 1024
    results[name] = elapsed, peak
    print(f"{name}: {elapsed * 1000:.2f} ms, peak {peak:.1f} MiB", flush=True)


def exercise(runtime, tmp_path):
    token = "operator-test-token-0000000000000000"
    settings = Settings(database_url=runtime.engine.url.render_as_string(hide_password=False),
                        database_schema=runtime.schema, require_qualification=False,
                        artifact_path=str(tmp_path), operator_token=token,
                        public_origin="http://testserver", secure_cookies=False)
    platform = Platform(settings)
    platform.db.engine.dispose()
    platform.db = runtime
    worker = Worker(platform)
    results = {}
    captured = []

    def capture(conn, cursor, statement, params, context, many):
        if "audit_events" in statement or "worker_execution_operations" in statement:
            captured.append((statement, params))

    def owner():
        with owner_transaction(runtime):
            pass

    def lifecycle():
        job = platform.submit("incident-forensics", "test", "cloud-codex", "lifecycle")
        assert asyncio.run(worker.run_once())
        assert platform.get_job(job.id).status == "completed"

    event.listen(runtime.engine, "before_cursor_execute", capture)
    try:
        with TestClient(create_app(settings, platform)) as client:
            def get(path):
                response = client.get(path, headers={"Authorization": f"Bearer {token}"})
                assert response.status_code == 200
                return response.json()

            assert get("/health/ready")["status"] == "ready"
            assert client.get("/").status_code == 200
            remote = RemoteExecution(platform)
            request = dict(principal=ExecutionPrincipal("actual-workload", settings.compute_id),
                           instance_id="instance-1", operation_id="pull-1")
            remote.leases.reserve(**request)
            remote.lookup(**request)
            measure(results, "owner", owner)
            measure(results, "lifecycle", lifecycle)
            job = platform.submit("incident-forensics", "test", "cloud-codex", "sweep")
            assert worker.claim().id == job.id
            measure(results, "recovery", worker.recover_expired)
            assert platform.get_job(job.id).status == "running"

            def overview():
                assert get("/api/overview")["audit"]["valid"]

            def listing():
                assert get("/api/audit")["verification"]["valid"]

            measure(results, "overview", overview, repeat=3)
            measure(results, "listing", listing, repeat=3)
    finally:
        event.remove(runtime.engine, "before_cursor_execute", capture)
    for table in ("audit_events", "worker_execution_operations"):
        assert any(table in sql and "SELECT" in sql for sql, _ in captured)
    for sql, params in captured:
        bounded(sql, params)
    return results


def test_index_build_keeps_the_callers_statement_timeout(postgres_roles):
    # The version 7 step lowers the limit to five seconds for its transaction.
    # A build over a long audit history needs more than that.
    _, scoped, schema, _, migration, _ = postgres_roles
    owner = scoped(migration, schema)
    schema6(owner)
    seen = []

    def capture(conn, cursor, sql, params, context, many):
        if sql.startswith("CREATE INDEX IF NOT EXISTS ix_audit_action_target_sequence"):
            cursor.execute("SELECT current_setting('statement_timeout'), current_setting('max_parallel_maintenance_workers')")
            seen.append(tuple(cursor.fetchone()))

    @event.listens_for(owner.engine, "begin")
    def limit(conn):
        conn.exec_driver_sql("SET LOCAL statement_timeout = '47s'")

    event.listen(owner.engine, "before_cursor_execute", capture)
    owner.migrate()
    assert seen == [("47s", "0")]


def test_audit_scale(postgres_roles, tmp_path):
    admin, scoped, schema, _, migration, runtime = postgres_roles
    owner = scoped(migration, schema)
    reader = scoped(runtime, schema)
    large = int(os.environ.get("AUDIT_SCALE_ROWS", "20000"))
    assert large > 10000
    for size in (10000, large):
        print(f"rows={size}", flush=True)
        if size == 10000:
            schema6(owner)
        else:
            with admin.begin() as conn:
                conn.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
                conn.exec_driver_sql(f'CREATE SCHEMA "{schema}" AUTHORIZATION "{migration}"')
                conn.exec_driver_sql(f'GRANT USAGE ON SCHEMA "{schema}" TO "{runtime}"')
                conn.exec_driver_sql(f'ALTER DEFAULT PRIVILEGES FOR ROLE "{migration}" IN SCHEMA "{schema}" GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "{runtime}"')
            owner.migrate()
            with owner.engine.begin() as conn:
                conn.exec_driver_sql(f'DROP INDEX "{schema}".ix_audit_action_target_sequence')
        populate(owner, size)
        start = time.perf_counter()
        owner.migrate()
        print(f"migration {time.perf_counter()-start:.2f}s", flush=True)
        start = time.perf_counter()
        verified = reader.verify_audit()
        assert verified["valid"] and verified["events"] == size
        print(f"verification {time.perf_counter()-start:.2f}s", flush=True)
        results = exercise(reader, tmp_path / str(size))
        if size == 10000:
            baseline = results
        else:
            for name, (elapsed, peak) in results.items():
                assert peak < 384 and peak < 2 * baseline[name][1]
                assert elapsed < 5 * baseline[name][0] + .05
