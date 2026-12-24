"""Fixed synthetic C0 Castle guest on the reviewed SIG sandbox pilot profile.

Only the recipient holds the owner permit, journal and Kubernetes identity.
A guest executes the existing closed probe protocol, never task or receipt content.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from .castle_protocol import ACK_FIELDS, identity
from .castle_recipient import Journal, RecipientConflict
from .hosting import bounded_json
from .interactive_sessions import _hash
from .runtime_pilot import sig
from .runtime_pilot.contract import JOB_UID, pinned
from .runtime_pilot.guest import analyze

SCHEMA = "sovite.castle-sig-c0/v1"
MAX_GUESTS = 5
MAX_LIFETIME = 120


@dataclass(frozen=True)
class SigProfile:
    guest_image: str
    template_uid: str
    pool_uid: str
    lifetime_seconds: int
    image_id_digest: str | None = None

    def __post_init__(self):
        if (
            type(self.guest_image) is not str
            or not pinned(self.guest_image)
            or not all(
                type(uid) is str and JOB_UID.fullmatch(uid)
                for uid in (self.template_uid, self.pool_uid)
            )
            or type(self.lifetime_seconds) is not int
            or not 10 <= self.lifetime_seconds <= MAX_LIFETIME
        ):
            raise ValueError("Invalid reviewed Castle SIG C0 profile")
        expected = (
            self.guest_image.rsplit("@", 1)[1]
            if self.image_id_digest is None
            else self.image_id_digest
        )
        if (
            type(expected) is not str
            or len(expected) != 71
            or not expected.startswith("sha256:")
            or any(c not in "0123456789abcdef" for c in expected[7:])
        ):
            raise ValueError("Invalid reviewed guest image ID digest")
        object.__setattr__(self, "image_id_digest", expected)

    @classmethod
    def from_file(cls, path):
        with open(path, "rb") as stream:
            data = bounded_json(stream.read(4097), 4096)
        if (
            type(data) is not dict
            or set(data)
            != {
                "schema",
                "guest_image",
                "template_uid",
                "pool_uid",
                "lifetime_seconds",
                "image_id_digest",
            }
            or data.pop("schema") != SCHEMA
            or type(data["image_id_digest"]) is not str
        ):
            raise ValueError("Invalid Castle SIG C0 profile")
        return cls(**data)

    @property
    def revision(self):
        return _hash({"schema": SCHEMA, **asdict(self)})


def _timestamp(expires):
    return datetime.fromtimestamp(expires, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class SigGuest(sig.SigBackend):
    """The existing conditional UID chain, with an enrolled template and finite claim."""

    def __init__(self, profile, run_id, expires, guard):
        super().__init__(run_id, guest_image=profile.guest_image, guard=guard)
        self.profile, self.expires = profile, expires

    def _guest(self, spec):
        super()._guest(spec)
        pod_context = spec.get("securityContext", {})
        container = spec["containers"][0]
        context = container.get("securityContext", {})
        volumes = spec.get("volumes", [])
        mounts = container.get("volumeMounts", [])
        sig._require(
            spec.get("enableServiceLinks") is False
            and not spec.get("shareProcessNamespace")
            and pod_context.get("runAsNonRoot") is True
            and pod_context.get("runAsUser") == 65532
            and pod_context.get("runAsGroup") == 65532
            and pod_context.get("fsGroup") == 65532
            and pod_context.get("seccompProfile") == {"type": "RuntimeDefault"}
            and len(volumes) == 1
            and volumes[0] == {"name": "scratch", "emptyDir": {"sizeLimit": "64Mi"}}
            and mounts == [{"name": "scratch", "mountPath": "/tmp"}]
            and not any(
                container.get(name)
                for name in ("volumeDevices", "lifecycle", "stdin", "tty")
            )
            and context.get("runAsNonRoot") is True
            and context.get("readOnlyRootFilesystem") is True
            and context.get("allowPrivilegeEscalation") is False
            and not context.get("privileged")
            and context.get("capabilities") == {"drop": ["ALL"]}
            and container.get("resources")
            == {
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
            }
            and container.get("ports")
            == [{"containerPort": 8080, "name": "http", "protocol": "TCP"}],
            "unexpected credential-free C0 guest profile",
        )

    def verify_profile(self):
        pool = sig._api(f"{sig._EXT_ROOT}/sandboxwarmpools/{sig._PROFILE}")
        template = sig._api(f"{sig._EXT_ROOT}/sandboxtemplates/{sig._PROFILE}")
        for resource, kind in (
            (pool, "SandboxWarmPool"),
            (template, "SandboxTemplate"),
        ):
            sig._require(
                resource.get("apiVersion") == sig._EXT
                and resource.get("kind") == kind
                and resource["metadata"]["name"] == sig._PROFILE
                and resource["metadata"]["namespace"] == sig._NS
            )
        sig._require(
            pool["metadata"]["uid"] == self.profile.pool_uid
            and template["metadata"]["uid"] == self.profile.template_uid
            and not pool["metadata"].get("deletionTimestamp")
            and not template["metadata"].get("deletionTimestamp")
            and pool["spec"]["replicas"] == 0
            and pool["spec"]["sandboxTemplateRef"]["name"] == sig._PROFILE
        )
        spec = template["spec"]
        sig._require(
            spec["service"] is True
            and spec["networkPolicyManagement"] == "Unmanaged"
            and spec["envVarsInjectionPolicy"] == "Disallowed"
            and spec["volumeClaimTemplatesPolicy"] == "Disallowed"
            and not spec.get("volumeClaimTemplates")
        )
        self._guest(spec["podTemplate"]["spec"])

    def create_claim(self):
        sig._require(self._state == "new")
        self.verify_profile()
        self._guard()
        self._state = "creating"
        claim = sig._api(
            sig._CLAIMS,
            "POST",
            {
                "apiVersion": sig._EXT,
                "kind": "SandboxClaim",
                "metadata": {
                    "namespace": sig._NS,
                    "name": self._name,
                    "labels": {sig._LABEL: self._run},
                },
                "spec": {
                    "warmPoolRef": {"name": sig._PROFILE},
                    "lifecycle": {
                        "shutdownTime": _timestamp(self.expires),
                        "shutdownPolicy": "DeleteForeground",
                    },
                },
            },
        )
        sig._require(
            claim.get("kind") == "SandboxClaim" and claim.get("apiVersion") == sig._EXT
        )
        self._uid = self._check_claim(claim)
        sig._require(JOB_UID.fullmatch(self._uid))
        return self._uid

    def _check_claim(self, claim):
        uid = super()._check_claim(claim)
        spec = claim["spec"]
        sig._require(
            spec["lifecycle"]
            == {
                "shutdownTime": _timestamp(self.expires),
                "shutdownPolicy": "DeleteForeground",
            }
            and not any(
                spec.get(name)
                for name in ("env", "additionalPodMetadata", "volumeClaimTemplates")
            )
        )
        return uid

    def _ready(self):
        if not super()._ready():
            return False
        pod = sig._api(self._pod)
        sig._owner(pod, "Sandbox", self._name, self._box_uid)
        sig._require(
            pod["metadata"]["uid"] == self._pod_uid
            and not pod["metadata"].get("deletionTimestamp"),
            "SIG guest UID changed",
        )
        statuses = pod.get("status", {}).get("containerStatuses", [])
        if not statuses or not statuses[0].get("ready"):
            return False
        status = statuses[0]
        sig._require(
            len(statuses) == 1
            and status["name"] == "probe"
            and type(status.get("restartCount")) is int
            and status["restartCount"] == 0
            and type(status.get("imageID")) is str
            and status["imageID"].rsplit("@", 1)[-1] == self.profile.image_id_digest
            and "running" in status.get("state", {}),
            "unreviewed or restarted SIG guest image",
        )
        self._guard()
        return True

    def await_ready(self):
        sig._require(self._uid is not None)
        sig._wait(self._ready)
        self._state = "running"
        sig._require(
            all(JOB_UID.fullmatch(uid or "") for uid in (self._box_uid, self._pod_uid))
        )
        return self._box_uid, self._pod_uid

    def observe_ready(self):
        return self._state == "running" and self._ready()

    def probe(self, op, boot=None, count=0):
        nonce = secrets.token_hex(16)
        raw = self.exchange(
            json.dumps({"op": op, "session": self._run, "nonce": nonce}).encode()
        )
        reply = bounded_json(raw, 4096)
        sig._require(
            type(reply) is dict
            and set(reply) == {"nonce", "boot", "count", "scratch", "edges"}
            and reply["nonce"] == nonce
            and type(reply["boot"]) is str
            and len(reply["boot"]) == 32
            and all(c in "0123456789abcdef" for c in reply["boot"])
            and (boot is None or boot == reply["boot"])
            and type(reply["count"]) is int
            and reply["count"] == count + 1
            and reply["scratch"] is True
            and reply["edges"] == (analyze() if op == "analyze" else [])
        )
        return reply["boot"], reply["count"]

    def absent(self):
        return all(
            sig._api(path, missing_ok=True) is None
            for path in (self._claim, self._box, self._service, self._pod)
        )

    def cleanup(self):
        if self._uid is None:
            # A lost create response does not confer ownership. Observe bounded
            # expiry/absence only, never adopt or delete a claim by name.
            return time.time() >= self.expires and self.absent()
        self._state = "closing"
        self.close()
        return self.absent()


@dataclass(frozen=True)
class GuestRecord:
    identity_digest: str
    run_id: str
    expires: int
    claim_uid: str | None
    box_uid: str | None
    pod_uid: str | None
    boot: str | None
    counter: int
    state: str

    @property
    def handle(self):
        return "sig_" + self.run_id


class SigJournal(Journal):
    """The same no-redelivery operation journal, with durable external identities."""

    def __init__(self, directory, profile):
        super().__init__(directory, profile="sig-c0:" + profile.revision)
        try:
            self.db.execute("""CREATE TABLE IF NOT EXISTS sig_guests (
                session_id TEXT PRIMARY KEY, identity_digest TEXT NOT NULL, run_id TEXT NOT NULL UNIQUE,
                expires INTEGER NOT NULL, claim_uid TEXT, box_uid TEXT, pod_uid TEXT,
                boot TEXT, counter INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL CHECK(state IN ('intent','claim','ready','unknown','absent'))
            )""")
        except BaseException:
            self.close()
            raise

    def guest(self, subject):
        row = self.db.execute(
            "SELECT identity_digest,run_id,expires,claim_uid,box_uid,pod_uid,boot,counter,state FROM sig_guests WHERE session_id=?",
            (subject["session_id"],),
        ).fetchone()
        if row is None:
            return None
        record = GuestRecord(*row)
        if record.identity_digest != _hash(subject):
            raise RecipientConflict()
        return record

    def reserve(self, subject, run_id, expires):
        with self.db:
            if (
                self.guest(subject) is not None
                or self.db.execute(
                    "SELECT count(*) FROM sig_guests WHERE state!='absent'"
                ).fetchone()[0]
                >= MAX_GUESTS
            ):
                raise RecipientConflict()
            self.db.execute(
                "INSERT INTO sig_guests(session_id,identity_digest,run_id,expires,state) VALUES (?,?,?,?,'intent')",
                (subject["session_id"], _hash(subject), run_id, expires),
            )

    def claim(self, run_id, uid):
        with self.db:
            result = self.db.execute(
                "UPDATE sig_guests SET state='claim',claim_uid=? WHERE run_id=? AND claim_uid IS NULL AND state='intent'",
                (uid, run_id),
            )
            if result.rowcount != 1:
                raise RecipientConflict()

    def confirmed(
        self,
        operation,
        ack,
        run_id=None,
        *,
        box=None,
        pod=None,
        boot=None,
        counter=None,
    ):
        with self.db:
            if (
                operation["operation"] != "close"
                and run_id is not None
                and counter is not None
            ):
                updated = self.db.execute(
                    "UPDATE sig_guests SET state='ready',box_uid=?,pod_uid=?,boot=?,counter=? WHERE run_id=? AND state IN ('claim','ready') AND counter=?",
                    (box, pod, boot, counter, run_id, counter - 1),
                )
                if updated.rowcount != 1:
                    raise RecipientConflict()
            self._acknowledge(operation, ack)

    def stopped(self, run_id, absent):
        with self.db:
            self.db.execute(
                "UPDATE sig_guests SET state=? WHERE run_id=? AND state!='absent'",
                ("absent" if absent else "unknown", run_id),
            )

    def unsettled(self):
        return self.db.execute(
            "SELECT run_id,expires,claim_uid FROM sig_guests WHERE state!='absent'"
        ).fetchall()


@dataclass
class Resident:
    subject: dict
    run_id: str
    deadline: float
    expires: int
    driver: SigGuest | None = None
    revoked: bool = False
    lock: asyncio.Lock | None = None

    def current(self):
        return (
            not self.revoked
            and time.monotonic() < self.deadline
            and time.time() < self.expires
        )

    def guard(self):
        if not self.current():
            raise RecipientConflict()


async def _thread(call, *args):
    # Cancellation of an asyncio waiter does not cancel a Kubernetes HTTP
    # request. Drain the actual effect before any cleanup can start.
    work = asyncio.create_task(asyncio.to_thread(call, *args))
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        while not work.done():
            try:
                await asyncio.shield(work)
            except (asyncio.CancelledError, Exception):  # noqa: S110, BLE001 - drain a possibly applied effect.
                pass
        if not work.cancelled():
            work.exception()
        raise


class SigRecipient:
    def __init__(self, journal, owner, profile, *, driver_factory=None):
        self.journal, self.owner, self.profile = journal, owner, profile
        self.driver_factory = driver_factory or SigGuest
        self.residents = {}
        self.watchdogs = set()
        self.closed = False

    def driver(self, run_id, expires, guard=lambda: None, uid=None):
        driver = self.driver_factory(self.profile, run_id, expires, guard)
        driver._uid = uid
        return driver

    async def startup(self):
        # External residents do not die with the supervisor. Clean confirmed
        # UIDs before admitting a new effect; never resume a prior resident.
        for run_id, expires, uid in self.journal.unsettled():
            await self.cleanup(self.driver(run_id, expires, uid=uid))
        await _thread(
            self.driver(
                secrets.token_hex(16), int(time.time()) + self.profile.lifetime_seconds
            ).verify_profile
        )
        self.spawn(self.reap())

    def spawn(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.watchdogs.add(task)
        task.add_done_callback(self.watchdogs.discard)

    async def cleanup(self, driver):
        try:
            absent = await _thread(driver.cleanup)
        except Exception:  # noqa: BLE001 - API failures cannot establish absence.
            absent = False
        try:
            self.journal.stopped(driver._run, absent)
        except Exception:
            self.closed = True
            raise
        return absent

    async def stop(self, resident):
        resident.revoked = True
        async with resident.lock:
            if self.residents.get(resident.subject["session_id"]) is not resident:
                return
            try:
                row = self.journal.guest(resident.subject)
                if resident.driver.owner_uid is not None and row.claim_uid is None:
                    self.journal.claim(resident.run_id, resident.driver.owner_uid)
            except Exception:
                # A confirmed in-memory UID still permits safety cleanup when
                # local persistence fails. Refuse all further recipient effects.
                self.closed = True
                raise
            finally:
                try:
                    await self.cleanup(resident.driver)
                finally:
                    self.residents.pop(resident.subject["session_id"], None)

    async def watch(self, resident):
        try:
            while not self.closed and resident.current():
                await asyncio.sleep(
                    min(0.25, max(0, resident.deadline - time.monotonic()) / 2)
                )
                if self.closed or not resident.current():
                    break
                resident.deadline = await self.owner.deadline(
                    resident.subject, previous=resident.deadline
                )
        except (Exception, asyncio.CancelledError):  # noqa: S110, BLE001 - revoke on any permit failure.
            pass
        finally:
            await self.stop(resident)

    async def reap(self):
        # Retry only conditional cleanup of already recorded UIDs; unconfirmed
        # creation remains read-only. The controller's shutdown time is an
        # independent backstop when this recipient is unreachable.
        while not self.closed:
            await asyncio.sleep(0.5)
            active = {resident.run_id for resident in self.residents.values()}
            for run_id, expires, uid in self.journal.unsettled():
                if run_id not in active:
                    await self.cleanup(self.driver(run_id, expires, uid=uid))

    async def observe(self, subject):
        row = self.journal.guest(subject)
        if row is None:
            return "unknown"
        resident = self.residents.get(subject["session_id"])
        try:
            if resident is not None and resident.current() and row.state == "ready":
                async with resident.lock:
                    if (
                        resident.current()
                        and await _thread(resident.driver.observe_ready)
                        and resident.current()
                    ):
                        return "resident"
            can_observe_absence = row.state == "absent" or (
                resident is None
                and (row.claim_uid is not None or time.time() >= row.expires)
            )
            if can_observe_absence and await _thread(
                self.driver(row.run_id, row.expires, uid=row.claim_uid).absent
            ):
                self.journal.stopped(row.run_id, True)
                return "absent"
        except Exception:  # noqa: BLE001 - failed observation remains unknown.
            return "unknown"
        return "unknown"

    @staticmethod
    def ack(operation, handle=None):
        return {
            **{key: operation[key] for key in ACK_FIELDS},
            "state": "closed" if operation["operation"] == "close" else "active",
            "runtime_handle": None if operation["operation"] == "close" else handle,
            "checkpoint": None,
        }

    async def reconcile(self, operation):
        prior = self.journal.prior(operation)
        if prior is None:
            return None
        subject = identity(operation)
        row = self.journal.guest(subject)
        if operation["operation"] == "close":
            requested = operation["runtime_handle"]
            if (row is None and requested is None) or (
                row is not None
                and requested == row.handle
                and await self.observe(subject) == "absent"
            ):
                if prior[1] is None:
                    ack = self.ack(operation)
                    self.journal.confirmed(operation, ack)
                    return ack
                return json.loads(prior[1])
            return None
        if (
            prior[1] is not None
            and row is not None
            and await self.observe(subject) == "resident"
        ):
            reply = json.loads(prior[1])
            if reply["runtime_handle"] == row.handle:
                return reply
        return None

    async def transition(self, operation):
        prior = self.journal.prior(operation)
        if prior is not None:
            return await self.reconcile(operation)
        self.journal.intent(operation)
        subject = identity(operation)
        deadline = await self.owner.deadline(subject, operation)
        if self.closed or time.monotonic() >= deadline:
            return None
        name, requested = operation["operation"], operation["runtime_handle"]
        row = self.journal.guest(subject)
        if name == "close":
            if (row is None and requested is not None) or (
                row is not None and requested != row.handle
            ):
                return None
            resident = self.residents.get(subject["session_id"])
            if resident is not None:
                await self.stop(resident)
            if row is not None and await self.observe(subject) != "absent":
                return None
            await self.owner.deadline(subject, operation)
            ack = self.ack(operation)
            self.journal.confirmed(operation, ack)
            return ack
        if name == "attach" and requested is None:
            if row is not None:
                return None
            run_id, expires = (
                secrets.token_hex(16),
                int(time.time()) + self.profile.lifetime_seconds,
            )
            self.journal.reserve(subject, run_id, expires)
            resident = Resident(subject, run_id, deadline, expires, lock=asyncio.Lock())
            resident.driver = self.driver(run_id, expires, resident.guard)
            self.residents[subject["session_id"]] = resident
            self.spawn(self.watch(resident))
            try:
                async with resident.lock:
                    uid = await _thread(resident.driver.create_claim)
                    self.journal.claim(run_id, uid)
                    box, pod = await _thread(resident.driver.await_ready)
                    boot, counter = await _thread(resident.driver.probe, "analyze")
                    resident.guard()
                    ack = self.ack(operation, "sig_" + run_id)
                    self.journal.confirmed(
                        operation,
                        ack,
                        run_id,
                        box=box,
                        pod=pod,
                        boot=boot,
                        counter=counter,
                    )
                    return ack
            except BaseException:
                await self.stop(resident)
                raise
        resident = self.residents.get(subject["session_id"])
        if (
            resident is None
            or row is None
            or requested != row.handle
            or row.state != "ready"
            or not resident.current()
        ):
            return None
        try:
            async with resident.lock:
                resident.guard()
                # Bind the actual guest request to a fresh effect permit as
                # well as the independently renewed resident deadline.
                resident.deadline = await self.owner.deadline(
                    subject, operation, previous=resident.deadline
                )
                resident.guard()
                ack = self.ack(operation, requested)
                if name == "turn":
                    boot, counter = await _thread(
                        resident.driver.probe, "tick", row.boot, row.counter
                    )
                    resident.guard()
                    self.journal.confirmed(
                        operation,
                        ack,
                        resident.run_id,
                        box=row.box_uid,
                        pod=row.pod_uid,
                        boot=boot,
                        counter=counter,
                    )
                else:
                    sig._require(await _thread(resident.driver.observe_ready))
                    resident.guard()
                    self.journal.confirmed(operation, ack)
                return ack
        except BaseException:
            await self.stop(resident)
            raise

    async def shutdown(self):
        self.closed = True
        for resident in list(self.residents.values()):
            resident.revoked = True
        await asyncio.gather(
            *[self.stop(resident) for resident in list(self.residents.values())],
            return_exceptions=True,
        )
        await asyncio.gather(*list(self.watchdogs), return_exceptions=True)
