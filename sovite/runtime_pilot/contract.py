"""Admission and exact, single-session trial parameters owned by the pilot controller."""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

from sovite.runtime_boundary import CONTROL_OR_STORE_ENV

PERMIT = Path("/var/run/pilot/permit.json")
DEFAULTS = {"repository": 0, "overnight": 28800, "density": 15, "density-20": 15,
        "revocation": 1,
            "worker-loss": 120, "service": 0}
BACKENDS = ("sig", "substrate")
POPULATION = {"density": 5, "density-20": 20}
HOST = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
ATOM = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
IMAGE = re.compile(rf"(?:{HOST}\.)+{HOST}(?::([1-9][0-9]{{0,4}}))?(?:/{ATOM})+@sha256:[0-9a-f]{{64}}")
JOB_UID = re.compile("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def pinned(image: str):
    match = IMAGE.fullmatch(image)
    return match and len(image.split("@")[0]) <= 254 and int(match.group(1) or "443") <= 65535


class Backend(Protocol):
    @property
    def identity(self) -> str: ...
    def create(self) -> None: ...
    def suspend(self) -> None: ...
    def resume(self) -> None: ...
    def exchange(self, payload: bytes) -> bytes: ...
    def close(self) -> None: ...


class Inhibited(Exception):
    """No new work or release. Cleanup remains allowed for owned resources."""


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


@dataclass(frozen=True)
class Plan:
    backend: str
    case: str
    guest_image: str
    runner_image: str
    idle_seconds: int

    def __post_init__(self):
        if self.backend not in BACKENDS or self.case not in DEFAULTS:
            raise ValueError("unknown backend or case")
        if not all(pinned(image) for image in (self.guest_image, self.runner_image)):
            raise ValueError("use image references pinned by sha256")
        if self.guest_image == self.runner_image:
            raise ValueError("runner and guest must use separate images")
        if type(self.idle_seconds) is not int or not (
            1 <= self.idle_seconds <= 43200 if DEFAULTS[self.case] else self.idle_seconds == 0
        ):
            raise ValueError("invalid idle duration")


class Permit:
    """An installed, revocable upper bound. An in-process trial lease can only narrow it."""
    def __init__(self, plan: Plan, path: Path = PERMIT):
        self.plan, self.path = plan, path
        self._revoked = set()
        self._job = os.environ.get("PILOT_JOB_UID", "")
        self._expires = None

    @property
    def job_uid(self) -> str:
        if not JOB_UID.fullmatch(self._job):
            raise Inhibited
        return self._job

    def revoke(self, session: str):
        self._revoked.add(session)

    def check(self, session: str | None = None):
        if not JOB_UID.fullmatch(self._job) or session in self._revoked:
            raise Inhibited
        try:
            raw = self.path.read_bytes()
            if len(raw) > 4096:
                raise Inhibited
            current = json.loads(raw, object_pairs_hook=unique_object)
            if (not isinstance(current, dict) or current.get("enabled") is not True
                    or type(current.get("idle_seconds")) is not int
                    or type(current.get("expires_at")) is not int):
                raise Inhibited
            expires = current["expires_at"]
            if (not 0 < expires - time.time() <= self.plan.idle_seconds + 10800
                    or self._expires not in (None, expires)
                    or current != dict(asdict(self.plan), enabled=True, job_uid=self._job, expires_at=expires)):
                raise Inhibited
            self._expires = expires
        except (OSError, ValueError, RecursionError):
            raise Inhibited from None


def installed_backend(plan: Plan):
    # Reuse the production execution boundary. A guest or pilot must not inherit
    # authority to the control database, private artifact store or caller credentials.
    if any(key in os.environ for key in (*CONTROL_OR_STORE_ENV, "SOVITE_NATIVE_PERMIT_TOKEN",
                                        "SOVITE_HARNESS_TOKEN", "SOVITE_EXECUTION_TOKEN",
                                        "SOVITE_COLLECTION_CREDENTIALS")):
        raise Inhibited
    if plan.backend == "sig":
        from .sig import SigBackend
        return SigBackend
    if plan.backend == "substrate":
        from .substrate import SubstrateBackend
        return SubstrateBackend
    raise Inhibited
