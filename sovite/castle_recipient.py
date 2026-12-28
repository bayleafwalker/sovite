"""Independent Castle C0 recipient with a durable no-redelivery operation journal.

The deliberately synthetic resident is process-local. No provider, PTY, task
content or checkpoint is opened. Replacing it requires a separately qualified
runtime whose cleanup survives supervisor death.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .castle_client import CastleOwnerPermitClient, pinned_ca
from .castle_protocol import (ACK_FIELDS, CAPABILITY, MAX_MESSAGE, PREFIX, identity, token_pair,
                              valid_identity, valid_operation)
from .hosting import bounded_json
from .interactive_sessions import _hash


class RecipientConflict(Exception):
    pass


class Journal:
    """One exclusive, private recipient per journal; restart never resumes a resident."""
    def __init__(self, directory, *, profile="process-local-c0-v1"):
        path = Path(directory)
        path.mkdir(mode=0o700, parents=False, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Castle journal requires an owner-only directory")
        self.lock = os.open(path / "recipient.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fd = os.open(path / "recipient.db", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise ValueError("Castle journal database requires owner-only access")
            finally:
                os.close(fd)
            self.db = sqlite3.connect(path / "recipient.db", timeout=0.1)
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS operations (
                    id TEXT PRIMARY KEY, digest TEXT NOT NULL, acknowledgement TEXT
                );
                CREATE TABLE IF NOT EXISTS residents (
                    session_id TEXT PRIMARY KEY, identity_digest TEXT NOT NULL,
                    handle TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('resident','absent'))
                );
                CREATE TABLE IF NOT EXISTS journal_profile (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), profile TEXT NOT NULL
                );
            """)
            with self.db:
                stored = self.db.execute("SELECT profile FROM journal_profile WHERE singleton=1").fetchone()
                if stored is None:
                    if profile != "process-local-c0-v1" and self.db.execute("SELECT EXISTS(SELECT 1 FROM operations) OR EXISTS(SELECT 1 FROM residents)").fetchone()[0]:
                        raise ValueError("An external Castle runtime requires a separate journal")
                    self.db.execute("INSERT INTO journal_profile VALUES (1,?)", (profile,))
                elif stored != (profile,):
                    raise ValueError("Castle journal profile changed")
                if profile == "process-local-c0-v1":
                    # Only process-local residents die with this process.
                    self.db.execute("UPDATE residents SET state='absent' WHERE state='resident'")
        except BaseException:
            if hasattr(self, "db"):
                self.db.close()
            os.close(self.lock)
            raise

    def close(self):
        self.db.close()
        os.close(self.lock)

    def prior(self, operation):
        row = self.db.execute("SELECT digest, acknowledgement FROM operations WHERE id=?",
                              (operation["operation_id"],)).fetchone()
        if row is not None and row[0] != _hash(operation):
            raise RecipientConflict()
        return row

    def intent(self, operation):
        # Single event loop plus exclusive process lock. No await between this
        # commit and the caller registering the immutable operation as issued.
        with self.db:
            self.db.execute("INSERT INTO operations (id,digest) VALUES (?,?)",
                            (operation["operation_id"], _hash(operation)))

    def resident(self, subject):
        row = self.db.execute("SELECT identity_digest, handle, state FROM residents WHERE session_id=?",
                              (subject["session_id"],)).fetchone()
        if row is not None and row[0] != _hash(subject):
            raise RecipientConflict()
        return row

    def _acknowledge(self, operation, ack):
        updated = self.db.execute("UPDATE operations SET acknowledgement=? WHERE id=? AND digest=? AND acknowledgement IS NULL",
                                  (json.dumps(ack, separators=(",", ":"), sort_keys=True),
                                   operation["operation_id"], _hash(operation)))
        if updated.rowcount != 1:
            raise RecipientConflict()

    def confirm(self, operation, ack, subject, handle):
        with self.db:
            if operation["operation"] == "attach" and operation["runtime_handle"] is None:
                self.db.execute("INSERT INTO residents VALUES (?,?,?,'resident')",
                                (subject["session_id"], _hash(subject), handle))
            elif operation["operation"] == "close" and handle is not None:
                self.db.execute("UPDATE residents SET state='absent' WHERE session_id=? AND identity_digest=?",
                                (subject["session_id"], _hash(subject)))
            self._acknowledge(operation, ack)

    def stopped(self, subject):
        with self.db:
            self.db.execute("UPDATE residents SET state='absent' WHERE session_id=? AND identity_digest=?",
                            (subject["session_id"], _hash(subject)))


@dataclass
class Resident:
    subject: dict
    handle: str
    deadline: float
    watchdog: asyncio.Task | None = None


class Recipient:
    """A bounded C0 lifecycle recipient. Its only effect is a synthetic resident."""
    def __init__(self, journal, owner):
        self.journal, self.owner = journal, owner
        self.residents: dict[str, Resident] = {}
        self.watchdogs: set[asyncio.Task] = set()
        self.closed = False

    def live(self, subject):
        resident = self.residents.get(subject["session_id"])
        if (not self.closed and resident is not None and resident.subject == subject
                and asyncio.get_running_loop().time() < resident.deadline):
            return resident
        return None

    def stop(self, resident):
        # The synthetic backend has no subprocess to drain. Drop its exact
        # in-memory resource synchronously, even when persistence fails.
        sid = resident.subject["session_id"]
        if self.residents.get(sid) is resident:
            del self.residents[sid]
            if resident.watchdog is not None and resident.watchdog is not asyncio.current_task():
                resident.watchdog.cancel()
            try:
                self.journal.stopped(resident.subject)
            except sqlite3.Error:
                # The process-local resource is already gone. Treat a failed
                # durable cleanup record as a recipient-wide hold.
                self.closed = True

    async def watch(self, resident):
        try:
            while not self.closed:
                remaining = resident.deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(0.25, remaining / 2))
                resident.deadline = await self.owner.deadline(resident.subject, previous=resident.deadline)
        except (Exception, asyncio.CancelledError):
            pass
        finally:
            self.stop(resident)

    async def observe(self, subject):
        if self.live(subject) is not None:
            return "resident"
        if subject["session_id"] in self.residents:
            return "unknown"
        row = self.journal.resident(subject)
        return "absent" if row is not None else "unknown"

    async def reconcile(self, operation):
        prior = self.journal.prior(operation)
        if prior is None or prior[1] is None:
            return None
        reply = json.loads(prior[1])
        if reply["state"] == "active":
            resident = self.live(identity(operation))
            if resident is None or resident.handle != reply["runtime_handle"]:
                return None
        return reply

    async def transition(self, operation):
        prior = self.journal.prior(operation)
        if prior is not None:
            # Historical or uncertain result only. Never invoke an effect again.
            return await self.reconcile(operation)
        self.journal.intent(operation)
        subject = identity(operation)
        deadline = await self.owner.deadline(subject, operation)
        if self.closed or asyncio.get_running_loop().time() >= deadline:
            return None
        name, requested = operation["operation"], operation["runtime_handle"]
        row = self.journal.resident(subject)
        resident = self.live(subject)
        created = None
        if name == "attach" and requested is None:
            # Existing, expired and uncertain resident identity all prevent a
            # second creation; an owner restart cannot reattach a dead handle.
            if row is not None or subject["session_id"] in self.residents or len(self.residents) >= 128:
                return None
            created = Resident(subject, "c0_" + secrets.token_hex(16), deadline)
            self.residents[subject["session_id"]] = created
            handle = created.handle
        elif name == "close":
            if (row is None and requested is not None) or (row is not None and row[1] != requested):
                return None
            handle = requested
            existing = self.residents.get(subject["session_id"])
            if existing is not None:
                if existing.subject != subject or existing.handle != requested:
                    return None
                self.stop(existing)
        else:
            if resident is None or resident.handle != requested:
                return None
            # A C0 turn admits the owner-issued receipt metadata only. The
            # synthetic backend has no input reader, model or execution effect.
            handle = resident.handle
        ack = {key: operation[key] for key in ACK_FIELDS}
        ack.update(state="closed" if name == "close" else "active",
                   runtime_handle=None if name == "close" else handle, checkpoint=None)
        try:
            self.journal.confirm(operation, ack, subject, handle)
        except BaseException:
            if created is not None:
                self.stop(created)
            elif resident is not None:
                self.stop(resident)
            raise
        if created is not None:
            created.watchdog = asyncio.create_task(self.watch(created))
            self.watchdogs.add(created.watchdog)
            created.watchdog.add_done_callback(self.watchdogs.discard)
            if self.live(subject) is None:
                self.stop(created)
                return None
        elif name != "close" and self.live(subject) is None:
            self.stop(resident)
            return None
        return ack

    async def shutdown(self):
        self.closed = True
        tasks = list(self.watchdogs)
        for resident in list(self.residents.values()):
            self.stop(resident)
        await asyncio.gather(*tasks, return_exceptions=True)


def create_recipient_app(*, directory, recipient_token, owner, sig_profile=None):
    # The two credentials are deployment-owned and intentionally distinct.
    token_pair(recipient_token, owner.headers["Authorization"].removeprefix("Bearer "))
    expected = ("Bearer " + recipient_token).encode()

    @asynccontextmanager
    async def lifespan(app):
        if sig_profile is None:
            journal = Journal(directory)
            recipient = Recipient(journal, owner)
        else:
            from .castle_sig import SigJournal, SigRecipient
            journal = SigJournal(directory, sig_profile)
            recipient = SigRecipient(journal, owner, sig_profile)
        app.state.recipient = recipient
        try:
            if sig_profile is not None:
                await recipient.startup()
            yield
        finally:
            try:
                await recipient.shutdown()
            finally:
                journal.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.post(PREFIX + "/{action}", include_in_schema=False)
    async def request_action(action: str, request: Request):
        headers = {"Cache-Control": "no-store"}
        def denied(status=403):
            return JSONResponse({"code": "castle_unavailable"}, status_code=status, headers=headers)
        authorization = request.headers.getlist("authorization")
        if (len(authorization) != 1 or not secrets.compare_digest(authorization[0].encode(), expected)
                or request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json"):
            return denied()
        try:
            raw = bytearray()
            async with asyncio.timeout(1.0):
                async for part in request.stream():
                    if len(raw) + len(part) > MAX_MESSAGE:
                        return denied()
                    raw.extend(part)
            value = bounded_json(bytes(raw), MAX_MESSAGE)
            recipient = app.state.recipient
            if recipient.closed:
                return denied(503)
            if action == "capability" and value == {}:
                result = CAPABILITY
            elif action == "resident" and valid_identity(value):
                result = {"status": await recipient.observe(value)}
            elif action in {"transition", "reconcile"} and valid_operation(value):
                result = await recipient.transition(value) if action == "transition" else await recipient.reconcile(value)
            else:
                return denied()
            return JSONResponse(result, headers=headers)
        except RecipientConflict:
            return denied(409)
        except Exception:
            return denied(503)

    return app


def main():
    """Explicit private C0 process; a single ASGI worker owns the journal."""
    import uvicorn

    owner_token = os.environ["SOVITE_CASTLE_OWNER_TOKEN"]
    owner = CastleOwnerPermitClient(os.environ["SOVITE_CASTLE_OWNER_ORIGIN"], owner_token,
                                   verify=pinned_ca(os.environ["SOVITE_CASTLE_OWNER_CA"]))
    profile_path = os.getenv("SOVITE_CASTLE_SIG_PROFILE")
    sig_profile = None
    if profile_path:
        from .castle_sig import SigProfile
        sig_profile = SigProfile.from_file(profile_path)
    app = create_recipient_app(directory=os.environ["SOVITE_CASTLE_JOURNAL"],
                               recipient_token=os.environ["SOVITE_CASTLE_RECIPIENT_TOKEN"], owner=owner,
                               sig_profile=sig_profile)
    uvicorn.run(app, host=os.getenv("SOVITE_CASTLE_BIND", "127.0.0.1"), port=8443, workers=1,
                ssl_certfile=os.environ["SOVITE_CASTLE_TLS_CERT"], ssl_keyfile=os.environ["SOVITE_CASTLE_TLS_KEY"],
                access_log=False)


if __name__ == "__main__":
    main()
