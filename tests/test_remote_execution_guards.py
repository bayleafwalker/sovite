"""Each owner guard of a remote lease mutation, forced to be the one that refuses.

test_remote_execution_races lets the competing change finish first or commits it
between two transactions. Here a completion reaches its final lock while the
change is still uncommitted, expiry recovery takes part in the races, status is
read under contention, and gateway jobs are included.
"""
from __future__ import annotations

from dataclasses import replace
import socket
import threading
import time

import httpx
import pytest
from sqlalchemy import select, text
import uvicorn

from sovite.api import create_app
from sovite.db import BindingState, ExecutionAuthority, GrantState, Job, WorkerExecutionLease
from sovite.execution_client import ExecutionClient, ExecutionContext as ClientContext, ExecutionOutcomeUnknown
from sovite.lease_service import LeaseService
from sovite.remote_execution import RemoteExecution
from sovite.service import PlatformError
from test_execution_leases import _pg_race, owner, pull, snapshot, start, submit  # noqa: F401
from test_migrations import database  # noqa: F401
from test_policy_v1alpha2 import bundle as gateway_bundle  # noqa: F401
from test_remote_execution_races import (
    FINAL, assert_one_terminal_transition, cancel, complete, context, handback, inhibit, interleave, renew, rows,
    split, started)  # noqa: F401

DIRECT = pytest.mark.parametrize("owner", ["direct"], indirect=True)
GATEWAY = pytest.mark.parametrize("owner", ["gateway"], indirect=True)
POSTGRESQL = pytest.mark.parametrize("database", ["postgresql"], indirect=True)
TOKEN = "synthetic-guard-token-000000000000000"


def fail(owner, operation="fail"):  # noqa: F811
    return complete(owner, operation, outcome="failed", error="execution_failed")


def refused_unchanged(owner, call, code="execution_fenced"):  # noqa: F811
    before = snapshot(owner.platform)
    with pytest.raises(PlatformError) as caught:
        call()
    assert caught.value.code == code
    assert snapshot(owner.platform) == before


def expire_for_recovery(owner):  # noqa: F811
    """Move only the recovery clock past the lease; remote calls use real time."""
    owner.clock[0] = rows(owner)[1].lease_until + 1


def recover(owner):  # noqa: F811
    return LeaseService(owner.platform, "sweeper", {}).recover_expired()


# Completion waiting on its final lock.

def finish_against(owner, monkeypatch, competitor, *, hold_on=1, call=complete):  # noqa: F811
    """Run ``call`` so that its final transaction waits for ``competitor``.

    The competitor starts after the artifact write, and is held inside its own
    transaction, before it changes anything, until PostgreSQL reports that the
    completion is waiting for a lock.
    """
    database, store = owner.platform.db, owner.platform.store
    lock, put = database.authority_lock, store.put
    held, release, seen, outcome = threading.Event(), threading.Event(), {}, []
    main = threading.current_thread()

    def locked(session):
        if threading.current_thread() is main and "stored" in seen:
            seen["pid"] = session.execute(text("SELECT pg_backend_pid()")).scalar_one()
        lock(session)
        if threading.current_thread().name == "competitor":
            seen["locks"] = seen.get("locks", 0) + 1
            if seen["locks"] == hold_on:
                held.set()
                assert release.wait(10)

    def compete():
        try:
            outcome.append(competitor())
        except Exception as error:
            outcome.append(error)

    def watch():
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and "waited" not in seen:
                if "pid" in seen:
                    with database.engine.connect() as connection:
                        if connection.execute(text("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=:pid AND NOT granted)"),
                                              {"pid": seen["pid"]}).scalar_one():
                            seen["waited"] = True
                time.sleep(.01)
        finally:
            release.set()

    threads = [threading.Thread(target=compete, name="competitor", daemon=True),
               threading.Thread(target=watch, name="watcher", daemon=True)]

    def stored(job_id, value):
        result = put(job_id, value)
        seen["stored"] = True
        threads[0].start()
        assert held.wait(5), "the competing transaction did not take its lock"
        threads[1].start()
        return result

    monkeypatch.setattr(database, "authority_lock", locked)
    monkeypatch.setattr(store, "put", stored)
    try:
        result = call(owner)
    except PlatformError as error:
        result = error
    finally:
        release.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(10)
    assert seen.get("waited"), "the completion never waited for a PostgreSQL lock"
    assert len(outcome) == 1 and not isinstance(outcome[0], Exception), outcome
    return result, outcome[0]


@DIRECT
@POSTGRESQL
@pytest.mark.parametrize("control", [cancel, inhibit])
def test_pg_completion_waiting_on_its_final_lock_sees_the_control_change(started, monkeypatch, control):
    result, _ = finish_against(started, monkeypatch, lambda: control(started))
    assert result["state"] in {"cancelled", "blocked"} and "artifact_sha256" not in result
    job, _lease, _journal, actions = rows(started)
    assert job.artifact_sha256 is None and job.public_projection is None
    assert "result.release_authorized" not in actions


@DIRECT
@POSTGRESQL
@pytest.mark.parametrize("winner", ["handback", "failure", "recovery"])
def test_pg_completion_waiting_on_its_final_lock_is_fenced_by_another_ending(started, monkeypatch, winner):
    if winner == "recovery":
        expire_for_recovery(started)
    competitor = {"handback": handback, "failure": fail, "recovery": recover}[winner]
    # Recovery checks the schema in one transaction and closes the job in the next.
    result, _ = finish_against(started, monkeypatch, lambda: competitor(started),
                               hold_on={"handback": 1, "failure": FINAL, "recovery": 2}[winner])
    assert isinstance(result, PlatformError) and result.code == "execution_fenced"
    job, lease, journal, actions = rows(started)
    assert "complete" not in journal and lease.phase == "finished"
    assert job.status != "completed" and job.artifact_sha256 is None
    assert "result.release_authorized" not in actions


@DIRECT
@POSTGRESQL
def test_pg_completion_waits_for_a_writer_that_holds_only_the_job_row(started, monkeypatch):
    # Some owner writes lock the Job row without the authority lock.
    database, waited = started.platform.db, []
    writer = database.sessions()

    def commit_when_waited_for():
        try:
            pid = writer.execute(text("SELECT pg_backend_pid()")).scalar_one()
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and not waited:
                with database.engine.connect() as connection:
                    if connection.execute(text("SELECT EXISTS(SELECT 1 FROM pg_stat_activity "
                                               "WHERE :pid = ANY(pg_blocking_pids(pid)))"), {"pid": pid}).scalar_one():
                        waited.append(True)
                time.sleep(.01)
        finally:
            writer.commit()

    thread = threading.Thread(target=commit_when_waited_for, daemon=True)

    def hold_row():
        writer.execute(select(Job).where(Job.id == started.job_id).with_for_update()).scalar_one().cancel_requested = True
        writer.flush()
        thread.start()

    interleave(started, monkeypatch, hold_row)
    try:
        result = complete(started)
    finally:
        thread.join(10)
        writer.close()
    assert waited, "the completion never waited for the row"
    assert result["state"] == "cancelled" and rows(started)[0].artifact_sha256 is None


# Expiry recovery against renewal and completion.

@DIRECT
@POSTGRESQL
@pytest.mark.parametrize("operation", [renew, handback])
def test_pg_recovery_first_fences_the_worker(started, monkeypatch, operation):
    expire_for_recovery(started)
    accepted, refusals = split(_pg_race(started, monkeypatch, lambda: recover(started),
        lambda: operation(started), allow_refusal=True, hold_on=2))
    assert [item.code for item in refusals] == ["execution_fenced"] and accepted[0]["retired"] == 1
    job, lease, journal, _actions = rows(started)
    assert (job.status, job.error_code, lease.phase) == ("blocked", "execution_uncertain", "finished")
    assert operation.__name__ not in journal


@DIRECT
@POSTGRESQL
def test_pg_renewal_first_keeps_the_attempt_from_recovery(started, monkeypatch):
    with started.platform.db.sessions.begin() as session:
        soon = time.time() + 10
        session.get(Job, started.job_id).lease_until = soon
        session.get(WorkerExecutionLease, started.job_id).lease_until = soon
    expire_for_recovery(started)
    results = _pg_race(started, monkeypatch, lambda: renew(started), lambda: recover(started))
    assert next(item for item in results if "retired" in item)["retired"] == 0
    job, lease, journal, _actions = rows(started)
    assert job.status == "running" and lease.phase == "started" and "renew" in journal
    assert job.lease_until == lease.lease_until > started.clock[0]


@DIRECT
@POSTGRESQL
def test_pg_completion_first_is_kept_by_recovery(started, monkeypatch):
    expire_for_recovery(started)
    results = _pg_race(started, monkeypatch, lambda: complete(started), lambda: recover(started), hold_on=FINAL)
    assert next(item for item in results if "retired" in item)["retired"] == 0
    assert rows(started)[0].status == "completed"
    assert_one_terminal_transition(started)


# Status under contention.

@DIRECT
@POSTGRESQL
@pytest.mark.parametrize("change,state,job_status", [
    (renew, "current", "running"), (cancel, "superseded", "running"), (inhibit, "superseded", "running"),
    (handback, "finished", "blocked"), (complete, "finished", "completed")])
def test_pg_status_waits_and_reports_the_committed_change(started, monkeypatch, change, state, job_status):
    before = rows(started)[1].lease_until
    observed = []

    def status():
        observed.append(started.remote.status(started.principal, context(started, "status")))
        return observed[0]

    _pg_race(started, monkeypatch, lambda: change(started), status, hold_on=FINAL if change is complete else 1)
    job, lease, _journal, _actions = rows(started)
    assert (observed[0]["state"], observed[0]["job_status"]) == (state, job_status)
    assert (observed[0]["job_status"], observed[0]["phase"], observed[0]["lease_until"]) == (
        job.status, lease.phase, lease.lease_until)
    if change is renew:
        # The fixture reserves on a clock one second ahead, so compare for change only.
        assert observed[0]["lease_until"] != before


# One guard at a time.

@DIRECT
@pytest.mark.parametrize("operation", [renew, handback, complete, fail])
def test_another_fence_is_refused(started, operation):
    current = started.attempt["fence"]
    started.attempt["fence"] = ("0" if current[0] != "0" else "1") + current[1:]
    refused_unchanged(started, lambda: operation(started))


@DIRECT
@pytest.mark.parametrize("operation", [renew, handback, complete, fail])
def test_a_job_owned_by_another_worker_is_refused(started, operation):
    with started.platform.db.sessions.begin() as session:
        session.get(Job, started.job_id).lease_owner = "another-owner"
    refused_unchanged(started, lambda: operation(started))


@DIRECT
def test_a_job_that_changes_owner_during_the_artifact_write_is_not_completed(started, monkeypatch):
    def change():
        with started.platform.db.sessions.begin() as session:
            session.get(Job, started.job_id).lease_owner = "another-owner"

    interleave(started, monkeypatch, change)
    with pytest.raises(PlatformError) as caught:
        complete(started)
    assert caught.value.code == "execution_fenced" and rows(started)[0].status == "running"


@DIRECT
@pytest.mark.parametrize("field", ["lease_until", "execution_deadline"])
def test_an_expired_attempt_cannot_be_handed_back(started, field):
    with started.platform.db.sessions.begin() as session:
        past = time.time() - 1
        setattr(session.get(WorkerExecutionLease, started.job_id), field, past)
        if field == "lease_until":
            session.get(Job, started.job_id).lease_until = past
    refused_unchanged(started, lambda: handback(started))


@DIRECT
def test_renewal_needs_current_authority(started):
    # Revoke only the grant row: platform.inhibit would also request cancellation.
    with started.platform.db.sessions.begin() as session:
        grant_id = session.get(Job, started.job_id).grant_id
        session.merge(GrantState(id=grant_id, inhibited=True, reason="guard fixture", updated_at=time.time()))
    refused_unchanged(started, lambda: renew(started), code="grant_inhibited")


# Gateway jobs.

@pytest.fixture
def gateway_started(owner):  # noqa: F811
    """A started gateway job. Its internal worker uses the same owner rows."""
    submit(owner)
    held = pull(owner)
    assert start(owner, held)["state"] == "started"
    owner.remote = RemoteExecution(owner.platform)
    owner.job_id = held["job"]["job_id"]
    owner.attempt = {"instance_id": owner.instance,
                     **{key: held["job"][key] for key in ("job_id", "generation", "fence")}}
    return owner


def set_authority(owner, **values):  # noqa: F811
    with owner.platform.db.sessions.begin() as session:
        row = session.get(ExecutionAuthority, owner.job_id)
        for name, value in values.items():
            setattr(row, name, value)


@GATEWAY
def test_gateway_renewal_extends_the_provider_authority(gateway_started):
    # Well under the full authority lifetime, but long enough for a slow machine.
    set_authority(gateway_started, expires_at=time.time() + 20)
    with gateway_started.platform.db.sessions() as session:
        before = session.get(ExecutionAuthority, gateway_started.job_id).expires_at
    assert renew(gateway_started)["state"] == "renewed"
    with gateway_started.platform.db.sessions() as session:
        assert session.get(ExecutionAuthority, gateway_started.job_id).expires_at > before


@GATEWAY
@pytest.mark.parametrize("change", [{"expires_at": 1.0}, {"fence": "0" * 32}, {"context": {}}])
def test_gateway_renewal_needs_a_current_provider_authority(gateway_started, change):
    set_authority(gateway_started, **change)
    refused_unchanged(gateway_started, lambda: renew(gateway_started))


@GATEWAY
@pytest.mark.parametrize("change", [{"expires_at": 1.0}, {"fence": "0" * 32}, {"context": {}}])
def test_gateway_authority_lost_during_the_artifact_write_prevents_release(gateway_started, monkeypatch, change):
    interleave(gateway_started, monkeypatch, lambda: set_authority(gateway_started, **change))
    with pytest.raises(PlatformError) as caught:
        complete(gateway_started)
    assert caught.value.code == "execution_fenced"
    job, lease, journal, actions = rows(gateway_started)
    assert job.status == "running" and job.artifact_sha256 is None and lease.phase == "started"
    assert "complete" not in journal and "result.release_authorized" not in actions


@GATEWAY
def test_gateway_failure_report_needs_a_current_binding(gateway_started):
    # A failure is authorized only as an observation, so the binding check decides.
    with gateway_started.platform.db.sessions.begin() as session:
        binding = session.get(Job, gateway_started.job_id).resolved["model"]["id"]
        session.merge(BindingState(id=binding, inhibited=True, reason="guard fixture", updated_at=time.time()))
    refused_unchanged(gateway_started, lambda: fail(gateway_started))


# A response lost with its TCP connection.

class DroppingRelay:
    """Relay one HTTP request, then close the client connection without a reply."""

    def __init__(self, port):
        self.port, self.reply = port, b""
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(10)
        self.address = self.listener.getsockname()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        with self.listener, self.listener.accept()[0] as client, \
                socket.create_connection(("127.0.0.1", self.port), timeout=10) as server:
            client.settimeout(10)
            request = b""
            while b"\r\n\r\n" not in request:
                request += client.recv(65536)
            head, _, body = request.partition(b"\r\n\r\n")
            length = next(int(line.split(b":")[1]) for line in head.split(b"\r\n")
                          if line.lower().startswith(b"content-length:"))
            while len(body) < length:
                body += client.recv(65536)
            server.sendall(head + b"\r\n\r\n" + body)
            # The owner has committed before the first response byte.
            self.reply = server.recv(65536)


class Loopback(httpx.HTTPTransport):
    """Send the client's HTTPS request to a loopback port over plain TCP."""

    def __init__(self, port):
        super().__init__()
        self.port = port

    def handle_request(self, request):
        url = request.url.copy_with(scheme="http", host="127.0.0.1", port=self.port)
        return super().handle_request(httpx.Request(request.method, url, headers=request.headers,
                                                    stream=request.stream, extensions=request.extensions))


@pytest.fixture
def served(started):  # noqa: F811
    settings = replace(started.platform.settings, execution_tokens={"actual-workload": TOKEN})
    listener = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(create_app(settings=settings, platform=started.platform),
                                           log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(.01)
    assert server.started
    started.port = listener.getsockname()[1]
    yield started
    server.should_exit = True
    thread.join(10)
    listener.close()
    assert not thread.is_alive()


@DIRECT
@pytest.mark.parametrize("operation,state", [("renew", "renewed"), ("handback", "handed_back"),
                                             ("complete", "completed")])
def test_response_lost_with_its_connection_is_unknown_and_then_reconciled(served, operation, state):
    def send(port):
        client = ExecutionClient("https://execution.example", TOKEN, transport=Loopback(port))
        call = ClientContext(operation_id="lost", **served.attempt)
        values = {"outcome": "completed", "result": {"output": "synthetic"}} if operation == "complete" else {}
        return getattr(client, operation)(call, **values)

    relay = DroppingRelay(served.port)
    with pytest.raises(ExecutionOutcomeUnknown) as caught:
        send(relay.address[1])
    relay.thread.join(10)
    assert not relay.thread.is_alive() and relay.reply.startswith(b"HTTP/1.1 200")
    assert (caught.value.instance_id, caught.value.operation_id) == (served.instance, "lost")
    committed = snapshot(served.platform)
    assert "lost" in rows(served)[2], "the owner must have committed the operation"
    # The exact key finds the committed operation, and a repeat changes nothing.
    direct = ExecutionClient("https://execution.example", TOKEN, transport=Loopback(served.port))
    found = direct.lookup(served.instance, "lost")
    assert (found["operation_kind"], found["result_state"]) == (operation, state)
    assert send(served.port)["state"] == state
    assert snapshot(served.platform) == committed
