"""Disposable SIG C0 qualification using the real local Keep/Job/Castle owners.

Run inside the reviewed pilot runner identity with an explicit SIG profile and
synthetic bundle. Owner/recipient HTTP transport is ASGI-local to this fixture;
the actual Kubernetes API and separate guest are used for placement and effects.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import ssl
import time
from copy import deepcopy
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from sovite.api import create_app
from sovite.castle_client import CastleOwnerPermitClient, CastleSupervisorClient
from sovite.castle_protocol import PREFIX, identity
from sovite.castle_recipient import create_recipient_app
from sovite.castle_sig import SigProfile
from sovite.interactive_sessions import InteractiveSessionOwner
from sovite.keep_owner import KeepScopeOwner
from sovite.policy import load_bundle
from sovite.runtime_pilot import sig
from sovite.service import Platform
from sovite.settings import Settings
from sovite.worker import Worker

OWNER = "synthetic-castle-owner-permit-dedicated"
RECIPIENT = "synthetic-castle-recipient-token-dedicated"
OPERATOR = "synthetic-castle-operator-token-dedicated"


class RecipientTransport(httpx.BaseTransport):
    def __init__(self):
        self.operations = []
        self.client = None

    def handle_request(self, request):
        if request.url.path == PREFIX + "/transition":
            self.operations.append(json.loads(request.content))
        reply = self.client.post(
            request.url.path, content=request.content, headers=request.headers
        )
        return httpx.Response(
            reply.status_code, headers=reply.headers, content=reply.content
        )


class OwnerTransport(httpx.AsyncBaseTransport):
    def __init__(self, app):
        self.app = app
        self.checks = 0

    async def handle_async_request(self, request):
        self.checks += 1
        return await httpx.ASGITransport(app=self.app).handle_async_request(request)


def emit(phase, **data):
    print(json.dumps({"phase": phase, **data}, sort_keys=True), flush=True)


def compose(root, profile, bundle_path, *, create):
    root.mkdir(mode=0o700, exist_ok=True)
    settings = Settings(
        database_url=f"sqlite:///{root / 'control.db'}",
        bundle_path=str(bundle_path),
        artifact_path=str(root / "artifacts"),
        operator_token=OPERATOR,
        require_qualification=False,
    )
    platform = Platform(settings)
    if create:
        platform.db.migrate()
        platform.initialize()
        bundle, _ = load_bundle(bundle_path)
        grant = deepcopy(
            next(g for g in bundle["grants"] if g["id"] == "change-assessment")
        )
        grant.update(
            id="castle-sig-probe",
            input_class="C0",
            output_class="C0",
            telemetry_class="C0",
            receipt_class="C0",
        )
        bundle["grants"].append(grant)
        platform.activate(platform.compile(bundle))
    keep = KeepScopeOwner(
        platform, owner_id="synthetic-keep", target_id="sig-guest-target"
    )
    os.environ["SOVITE_CASTLE_OWNER_TOKEN"] = OWNER
    os.environ["SOVITE_CASTLE_RECIPIENT_TOKEN"] = RECIPIENT
    recipient_transport = RecipientTransport()
    verify = ssl.create_default_context()
    supervisor = CastleSupervisorClient(
        "https://castle.fixture.invalid",
        RECIPIENT,
        verify=verify,
        transport=recipient_transport,
        transition_timeout=30,
    )
    owner = InteractiveSessionOwner(supervisor, keep)
    owner_transport = OwnerTransport(
        create_app(settings, platform, interactive_session_owner=owner)
    )
    permits = CastleOwnerPermitClient(
        "https://owner.fixture.invalid", OWNER, verify=verify, transport=owner_transport
    )
    recipient = create_recipient_app(
        directory=root / "journal",
        recipient_token=RECIPIENT,
        owner=permits,
        sig_profile=profile,
    )
    return platform, keep, owner, recipient_transport, owner_transport, recipient


def provision(platform, keep, owner, key):
    platform.submit(
        "castle-sig-probe",
        "public synthetic fixed probe input canary",
        "operator",
        key,
        is_operator=True,
        input_class="C0",
    )
    job = Worker(platform).claim()
    assert job is not None
    scope = keep.enroll(
        principal_id="operator",
        job_id=job.id,
        expected_generation=job.generation,
        expected_attempt=job.attempts,
        ttl_seconds=300,
    )
    row = owner.open(
        platform,
        principal_id="operator",
        idempotency_key=key,
        job_id=job.id,
        target_id=scope["target_id"],
        enrollment_revision=scope["enrollment_revision"],
        expected_generation=job.generation,
        expected_attempt=job.attempts,
    )
    return scope, row


def transition(owner, platform, row, name, **kwargs):
    return owner.transition(
        platform,
        principal_id="operator",
        session_id=row["id"],
        expected_revision=row["revision"],
        operation=name,
        idempotency_key=name,
        **kwargs,
    )


def guest_identity(root, session_id):
    with sqlite3.connect(root / "journal" / "recipient.db") as journal:
        row = journal.execute(
            "SELECT run_id,claim_uid,box_uid,pod_uid,state,counter FROM sig_guests WHERE session_id=?",
            (session_id,),
        ).fetchone()
    assert row is not None
    return dict(
        zip(("run_id", "claim_uid", "box_uid", "pod_uid", "state", "counter"), row)
    )


def wait_absent(client, subject, seconds):
    started = time.monotonic()
    while time.monotonic() - started < seconds:
        reply = client.post(
            PREFIX + "/resident",
            json=subject,
            headers={"Authorization": "Bearer " + RECIPIENT},
        )
        if reply.status_code == 200 and reply.json()["status"] == "absent":
            return int((time.monotonic() - started) * 1000)
        time.sleep(0.25)
    raise RuntimeError("actual runtime absence was not observed")


def run(root, profile, bundle_path, mode):
    platform, keep, owner, transport, owner_transport, recipient = compose(
        root, profile, bundle_path, create=mode != "recover"
    )
    with TestClient(recipient) as client:
        transport.client = client
        if mode == "recover":
            saved = json.loads((root / "abandoned.json").read_text())
            elapsed = wait_absent(client, saved["subject"], 10)
            result = client.post(
                PREFIX + "/reconcile",
                json=saved["operation"],
                headers={"Authorization": "Bearer " + RECIPIENT},
            )
            assert result.status_code == 200 and result.json() is None
            emit(
                "restart-cleanup",
                guest=guest_identity(root, saved["subject"]["session_id"]),
                absence_ms=elapsed,
                replay_denied=True,
                provider_calls=0,
            )
            return
        scope, row = provision(platform, keep, owner, "sig-probe-" + mode)
        if mode == "lost-create":
            original = sig._api

            def lost(path, method="GET", body=None, **kwargs):
                reply = original(path, method, body, **kwargs)
                if method == "POST":
                    raise RuntimeError("synthetic lost create acknowledgement")
                return reply

            sig._api = lost
        active = transition(owner, platform, row, "attach")
        subject = identity(transport.operations[-1])
        if mode == "lost-create":
            sig._api = original
            assert active["state"] == "unknown"
            guest = guest_identity(root, row["id"])
            assert guest["claim_uid"] is None
            emit("unconfirmed-create", guest=guest)
            assert (
                client.post(
                    PREFIX + "/reconcile",
                    json=transport.operations[-1],
                    headers={"Authorization": "Bearer " + RECIPIENT},
                ).json()
                is None
            )
            elapsed = wait_absent(client, subject, profile.lifetime_seconds + 20)
            emit(
                "unconfirmed-expiry-absence",
                guest=guest_identity(root, row["id"]),
                absence_ms=elapsed,
                provider_calls=0,
            )
            return
        assert (
            active["state"] == "active" and active["runtime_observation"] == "resident"
        ), active["state"]
        emit("resident", guest=guest_identity(root, row["id"]))
        if mode == "abandon":
            (root / "abandoned.json").write_text(
                json.dumps({"subject": subject, "operation": transport.operations[-1]})
            )
            # Drop the recipient process without lifespan cleanup; its known
            # guest UID remains durably journaled for exact restart cleanup.
            os._exit(0)
        if mode == "revoke":
            keep.withdraw_scope(scope["scope_id"], revoke=True)
            elapsed = wait_absent(client, subject, 15)
            emit(
                "owner-revocation-absence",
                guest=guest_identity(root, row["id"]),
                absence_ms=elapsed,
                provider_calls=0,
            )
            return
        reference = keep.issue_fixture_input(
            session_id=row["id"],
            expected_revision=active["revision"],
            idempotency_key="fixture-receipt",
        )
        active = transition(owner, platform, active, "turn", input_receipt=reference)
        assert (
            active["state"] == "active"
            and guest_identity(root, row["id"])["counter"] == 2
        )
        closed = transition(owner, platform, active, "close")
        assert (
            closed["state"] == "closed" and closed["runtime_observation"] == "absent"
        ), closed["state"]
        assert platform.db.verify_audit()["valid"]
        assert (
            b"public synthetic fixed probe input canary"
            not in (root / "journal" / "recipient.db").read_bytes()
        )
        emit(
            "closed",
            guest=guest_identity(root, row["id"]),
            owner_checks=owner_transport.checks,
            provider_calls=0,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument(
        "--mode",
        choices=("exercise", "abandon", "recover", "revoke", "lost-create"),
        required=True,
    )
    args = parser.parse_args()
    run(args.directory, SigProfile.from_file(args.profile), args.bundle, args.mode)
