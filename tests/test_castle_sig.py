"""Castle owner composition and durable conditional SIG guest lifecycle."""
# ruff: noqa: F811 - imported pytest fixtures are injected by parameter name.

import asyncio
import sqlite3
import time
import uuid

import pytest
import test_castle_recipient as castle_tests
import test_direct_c0 as direct_tests
from test_castle_recipient import (  # noqa: F401
    _intent,
    composition,
    post_recipient,
    wait_for,
)
from test_direct_c0 import direct  # noqa: F401
from test_interactive_sessions import BASE, HEADERS, opened, transition
from test_operator_recipes import installed  # noqa: F401

from sovite import castle_sig
from sovite.castle_protocol import identity
from sovite.castle_recipient import Journal, create_recipient_app
from sovite.castle_sig import SigGuest, SigJournal, SigProfile, SigRecipient
from sovite.db import Job, MetadataRow, WorkerExecutionLease
from sovite.interactive_sessions import _session_key
from sovite.runtime_pilot import sig

PROFILE = SigProfile(
    "registry.example.invalid/pilot/guest@sha256:" + "a" * 64,
    str(uuid.UUID(int=1)),
    str(uuid.UUID(int=2)),
    30,
)


class FakeRuntime:
    """Independent API state, persists across recipient restarts."""

    def __init__(self):
        self.resources = {}
        self.creates = self.deletes = self.probes = 0
        self.lose_create = False

    def __call__(self, profile, run_id, expires, guard):
        runtime = self

        class Driver:
            _uid = None
            _run = run_id

            @property
            def owner_uid(self):
                return self._uid

            def verify_profile(self):
                assert profile == PROFILE

            def create_claim(self):
                guard()
                assert run_id not in runtime.resources
                uid, box, pod = (str(uuid.uuid4()) for _ in range(3))
                runtime.resources[run_id] = {
                    "uid": uid,
                    "box": box,
                    "pod": pod,
                    "count": 0,
                }
                runtime.creates += 1
                if runtime.lose_create:
                    raise RuntimeError("lost create response")
                self._uid = uid
                return uid

            def await_ready(self):
                guard()
                row = runtime.resources[run_id]
                assert row["uid"] == self._uid
                return row["box"], row["pod"]

            def observe_ready(self):
                guard()
                return runtime.resources.get(run_id, {}).get("uid") == self._uid

            def probe(self, op, boot=None, count=0):
                guard()
                assert self.observe_ready() and op in {"analyze", "tick"}
                row = runtime.resources[run_id]
                assert row["count"] == count and boot in (None, "d" * 32)
                row["count"] += 1
                runtime.probes += 1
                return "d" * 32, row["count"]

            def absent(self):
                return run_id not in runtime.resources

            def cleanup(self):
                if self._uid is None:
                    return time.time() >= expires and self.absent()
                row = runtime.resources.get(run_id)
                if row is not None:
                    if row["uid"] != self._uid:
                        raise RuntimeError("foreign UID")
                    del runtime.resources[run_id]
                    runtime.deletes += 1
                return self.absent()

        return Driver()


@pytest.fixture(autouse=True)
def backend(monkeypatch):
    runtime = FakeRuntime()
    monkeypatch.setattr(castle_sig, "SigGuest", runtime)

    def recipient_app(**kwargs):
        return create_recipient_app(**kwargs, sig_profile=PROFILE)

    monkeypatch.setattr(castle_tests, "create_recipient_app", recipient_app)
    monkeypatch.setattr(direct_tests, "create_recipient_app", recipient_app)
    return runtime


def test_castle_owner_attach_turn_close_on_one_sig_guest(composition, backend):
    platform, owner, scope, args, _, _, transport, owner_transport, directory = (
        composition
    )
    row = opened(owner, platform, args)
    active = transition(owner, platform, row, "attach")
    assert active["state"] == "active" and active["runtime_observation"] == "resident"
    assert backend.creates == backend.probes == 1
    assert transition(owner, platform, row, "attach")["state"] == "active"
    assert backend.creates == 1
    with platform.db.sessions() as db:
        record = db.get(MetadataRow, _session_key("operator", row["id"])).value
    ref = scope.prepare(
        record | {"session_id": row["id"]},
        receipt_id="c0-receipt",
        kind="turn-input",
        attempt_id=active["attempt_id"],
        operation_id=None,
        data_class="C0",
    )
    turned = transition(owner, platform, active, "turn", input_receipt=ref)
    assert turned["state"] == "active" and turned["runtime_observation"] == "resident"
    assert backend.creates == 1 and backend.probes == 2
    closed = transition(owner, platform, turned, "close")
    assert closed["state"] == "closed" and closed["runtime_observation"] == "absent"
    assert backend.deletes == 1 and not backend.resources
    assert len(transport.operations) == 3
    assert all(
        b"C0-content-canary" not in request for request in owner_transport.checks
    )
    with sqlite3.connect(directory / "recipient.db") as journal:
        assert journal.execute("SELECT state,counter FROM sig_guests").fetchone() == (
            "absent",
            2,
        )
    assert b"C0-content-canary" not in (directory / "recipient.db").read_bytes()
    assert platform.db.verify_audit()["valid"]


def test_direct_c0_occurrence_retires_only_after_sig_absence(direct, backend):
    platform, profile, owner, api, _, _ = direct
    opened = api.post(
        BASE + "/direct-c0", headers=HEADERS, json=direct_tests.start_body(profile)
    )
    assert opened.status_code == 200
    session = opened.json()["session"]
    active = direct_tests.move(api, session, "attach", "attach")
    assert active["state"] == "active" and backend.creates == 1
    ref = api.post(
        BASE + f"/{active['id']}/fixture-input",
        headers=HEADERS,
        json={
            "expected_revision": active["revision"],
            "idempotency_key": "fixture-input",
        },
    )
    assert ref.status_code == 200
    turned = direct_tests.move(api, active, "turn", "turn", ref.json())
    assert turned["state"] == "active" and backend.probes == 2
    closed = direct_tests.move(api, turned, "close", "close")
    assert closed["state"] == "closed" and closed["runtime_observation"] == "absent"
    owner.tick()
    owner.tick()
    with platform.db.sessions() as db:
        job = db.get(Job, session["job_id"])
        lease = db.get(WorkerExecutionLease, job.id)
        assert (
            job.status == "completed"
            and job.attempts == 1
            and lease.phase == "finished"
        )
    assert backend.creates == backend.deletes == 1 and not backend.resources


def test_owner_partition_stops_known_guest_and_never_reattaches(composition, backend):
    platform, owner, _, args, _, recipient, _, owner_transport, _ = composition
    row = opened(owner, platform, args)
    intent = _intent(platform, owner, row)
    acknowledgement = post_recipient(recipient, "transition", intent).json()
    owner._complete(platform, "operator", intent, acknowledgement)
    subject = identity(intent)
    assert post_recipient(recipient, "resident", subject).json()["status"] == "resident"
    owner_transport.partition = True
    wait_for(
        lambda: (
            post_recipient(recipient, "resident", subject).json()["status"] == "absent"
        ),
        seconds=5,
    )
    owner_transport.partition = False
    assert post_recipient(recipient, "reconcile", intent).json() is None
    assert backend.creates == backend.deletes == 1 and not backend.resources


def test_lost_create_stays_unknown_and_cannot_adopt_or_delete(composition, backend):
    platform, owner, _, args, _, recipient, _, _, directory = composition
    row = opened(owner, platform, args)
    intent = _intent(platform, owner, row)
    backend.lose_create = True
    response = post_recipient(recipient, "transition", intent)
    assert response.status_code == 503
    assert post_recipient(recipient, "transition", intent).json() is None
    assert post_recipient(recipient, "reconcile", intent).json() is None
    assert (
        post_recipient(recipient, "resident", identity(intent)).json()["status"]
        == "unknown"
    )
    assert backend.creates == 1 and backend.deletes == 0
    with sqlite3.connect(directory / "recipient.db") as journal:
        assert journal.execute("SELECT claim_uid,state FROM sig_guests").fetchone() == (
            None,
            "unknown",
        )


def test_foreign_replacement_never_deleted_or_observed_as_resident(
    composition, backend
):
    platform, owner, _, args, _, recipient, _, _, _ = composition
    row = opened(owner, platform, args)
    intent = _intent(platform, owner, row)
    acknowledgement = post_recipient(recipient, "transition", intent).json()
    owner._complete(platform, "operator", intent, acknowledgement)
    next(iter(backend.resources.values()))["uid"] = str(uuid.uuid4())
    assert (
        post_recipient(recipient, "resident", identity(intent)).json()["status"]
        == "unknown"
    )
    assert post_recipient(recipient, "reconcile", intent).json() is None
    active = owner.read(platform, principal_id="operator", session_id=row["id"])
    closed = transition(owner, platform, active, "close")
    assert closed["state"] == "unknown" and backend.deletes == 0


def test_restart_cleans_only_confirmed_uid_and_does_not_resume(tmp_path, backend):
    async def run():
        subject = {
            "session_id": "is_" + "a" * 40,
            "principal_id": "operator",
            "attempt_id": "attempt_fixture",
            "binding_digest": "sha256:" + "b" * 64,
        }
        run_id = "a" * 32
        expires = int(time.time()) + 30
        directory = tmp_path / "journal"
        journal = SigJournal(directory, PROFILE)
        journal.reserve(subject, run_id, expires)
        driver = backend(PROFILE, run_id, expires, lambda: None)
        journal.claim(run_id, driver.create_claim())
        # Simulate recipient crash after the confirmed create, with no shutdown.
        journal.close()
        assert backend.creates == 1 and backend.deletes == 0
        with pytest.raises(ValueError, match="profile changed"):
            Journal(directory)
        journal = SigJournal(directory, PROFILE)
        recipient = SigRecipient(journal, None, PROFILE, driver_factory=backend)
        try:
            await recipient.startup()
            assert await recipient.observe(subject) == "absent"
            assert backend.creates == backend.deletes == 1 and not backend.resources
        finally:
            await recipient.shutdown()
            journal.close()

    asyncio.run(run())


def guest_spec():
    return {
        "containers": [
            {
                "name": "probe",
                "image": PROFILE.guest_image,
                "ports": [{"containerPort": 8080, "name": "http", "protocol": "TCP"}],
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65532,
                    "readOnlyRootFilesystem": True,
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["ALL"]},
                },
                "volumeMounts": [{"name": "scratch", "mountPath": "/tmp"}],
                "resources": {
                    "requests": {
                        "cpu": "250m",
                        "memory": "256Mi",
                        "ephemeral-storage": "32Mi",
                    },
                    "limits": {
                        "cpu": "500m",
                        "memory": "512Mi",
                        "ephemeral-storage": "256Mi",
                    },
                },
            }
        ],
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "runtimeClassName": "sovite-pilot-gvisor",
        "serviceAccountName": "sovite-probe",
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 65532,
            "runAsGroup": 65532,
            "fsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "volumes": [{"name": "scratch", "emptyDir": {"sizeLimit": "64Mi"}}],
    }


@pytest.mark.parametrize(
    "change",
    [
        {"automountServiceAccountToken": True},
        {"enableServiceLinks": True},
        {"shareProcessNamespace": True},
        {"volumes": [{"name": "secret", "secret": {"secretName": "owner"}}]},
    ],
)
def test_guest_profile_refuses_authority_or_identity_injection(change):
    driver = SigGuest(PROFILE, "a" * 32, int(time.time()) + 30, lambda: None)
    driver._guest(guest_spec())
    with pytest.raises(RuntimeError):
        driver._guest(guest_spec() | change)
    modified = guest_spec()
    modified["containers"][0]["env"] = [{"name": "OWNER_TOKEN", "value": "synthetic"}]
    with pytest.raises(RuntimeError):
        driver._guest(modified)


def test_profile_uid_mismatch_blocks_create_before_write(monkeypatch):
    driver = SigGuest(PROFILE, "a" * 32, int(time.time()) + 30, lambda: None)
    calls = []

    def api(path, method="GET", body=None, **kwargs):
        calls.append(method)
        kind = "SandboxWarmPool" if "warmpools" in path else "SandboxTemplate"
        return {
            "apiVersion": sig._EXT,
            "kind": kind,
            "metadata": {
                "name": sig._PROFILE,
                "namespace": sig._NS,
                "uid": str(uuid.UUID(int=9)),
            },
            "spec": {},
        }

    monkeypatch.setattr(sig, "_api", api)
    with pytest.raises(RuntimeError):
        driver.create_claim()
    assert calls == ["GET", "GET"]


def test_exact_observed_image_id_and_pod_restart_are_checked(monkeypatch):
    profile = SigProfile(
        PROFILE.guest_image,
        PROFILE.template_uid,
        PROFILE.pool_uid,
        30,
        "sha256:" + "b" * 64,
    )
    driver = SigGuest(profile, "a" * 32, int(time.time()) + 30, lambda: None)
    driver._box_uid = str(uuid.UUID(int=3))
    driver._pod_uid = str(uuid.UUID(int=4))
    status = {
        "name": "probe",
        "ready": True,
        "restartCount": 0,
        "imageID": "registry.example.invalid/image@" + profile.image_id_digest,
        "state": {"running": {}},
    }
    pod = {
        "metadata": {
            "uid": driver._pod_uid,
            "ownerReferences": [
                {
                    "controller": True,
                    "kind": "Sandbox",
                    "apiVersion": sig._SIG,
                    "name": driver._name,
                    "uid": driver._box_uid,
                }
            ],
        },
        "status": {"containerStatuses": [status]},
    }
    monkeypatch.setattr(sig.SigBackend, "_ready", lambda self: True)
    monkeypatch.setattr(sig, "_api", lambda path: pod)
    assert driver._ready()
    status["imageID"] = PROFILE.guest_image
    with pytest.raises(RuntimeError, match="unreviewed or restarted"):
        driver._ready()
    status["imageID"] = "registry.example.invalid/image@" + profile.image_id_digest
    status["restartCount"] = 1
    with pytest.raises(RuntimeError, match="unreviewed or restarted"):
        driver._ready()
    status["restartCount"] = 0
    status["ready"] = False
    assert driver._ready() is False
