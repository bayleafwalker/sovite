"""One bounded, sequential comparison trial. No implicit retries or backend switching."""
from __future__ import annotations

import json
import re
import secrets
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable

from .contract import POPULATION, Backend, Inhibited, Permit, Plan, unique_object


def utc():
    return datetime.now(timezone.utc).isoformat()


def elapsed(start):
    return (time.monotonic_ns() - start) // 1_000_000


@dataclass
class Session:
    key: str
    driver: Backend
    sample: dict
    boot: str = ""
    closed: bool = False


class Trial:
    def __init__(self, plan: Plan, permit: Permit, factory: Callable, emit: Callable, *, sleep=time.sleep):
        if permit.plan != plan:
            raise Inhibited
        self.plan, self.permit, self.factory = plan, permit, factory
        self.emit, self.sleep = emit, sleep
        self.sessions: list[Session] = []
        self.trial = secrets.token_hex(16)
        self.stage = "admission"
        self.used = False

    def event(self, phase: str, item: Session | None = None):
        identity = item.driver.identity if item else None
        if phase == "started":
            # Correlate with the suspended Job reviewed before dispatch.
            # Keep the random attempt ID to detect duplicate starts.
            identity = "job/" + self.permit.job_uid
        if item and getattr(item.driver, "owner_uid", None):
            identity += "@" + item.driver.owner_uid
        self.emit(dict(schema="sovite.pilot-event/v1", trial=self.trial, at=utc(),
                       backend=self.plan.backend, case=self.plan.case, phase=phase,
                       session=item.key if item else None, identity=identity))

    def invoke(self, item, operation):
        self.stage = operation
        self.permit.check(item.key)
        if item.closed:
            raise RuntimeError
        getattr(item.driver, operation)()

    def probe(self, item, op):
        self.stage = "exchange"
        nonce = secrets.token_hex(16)
        body = json.dumps(dict(session=item.key, op=op, nonce=nonce)).encode()
        self.permit.check(item.key)
        raw = item.driver.exchange(body)
        self.permit.check(item.key)
        self.stage = "validate"
        if not isinstance(raw, bytes) or len(raw) > 4096:
            raise ValueError
        response = json.loads(raw, object_pairs_hook=unique_object)
        expected = [["calculator.py", "decimal"], ["checks.py", "decimal"],
                    ["checks.py", "invoice"], ["invoice.py", "calculator"],
                    ["invoice.py", "decimal"]] if op == "analyze" else []
        if (type(response) is not dict or set(response) != {"nonce", "count", "scratch", "boot", "edges"}
                or response["nonce"] != nonce or response["edges"] != expected
                or type(response["count"]) is not int or type(response["scratch"]) is not bool
                or not re.fullmatch("[a-f0-9]{32}", response["boot"])):
            raise ValueError
        return response

    def start(self):
        key = secrets.token_hex(16)
        self.stage = "construct"
        self.permit.check(key)
        driver = self.factory(key, guest_image=self.plan.guest_image, guard=lambda: self.permit.check(key))
        sample = dict(session=key, start_ms=None, resume_ms=None, outcome="pending",
                      memory="unobserved", scratch="unobserved")
        item = Session(key, driver, sample)
        self.sessions.append(item)
        self.event("allocating", item)
        start = time.monotonic_ns()
        self.invoke(item, "create")
        first = self.probe(item, "analyze" if self.plan.case == "repository" else "tick")
        sample["start_ms"] = elapsed(start)
        if first["count"] != 1 or not first["scratch"]:
            raise ValueError
        item.boot = first["boot"]
        self.event("ready", item)
        return item

    def enter_idle(self, item):
        self.event("suspending", item)
        self.invoke(item, "suspend")
        self.event("suspended", item)

    def hold(self):
        for _ in range(self.plan.idle_seconds):
            self.permit.check()
            self.sleep(1)
        self.permit.check()

    def recover(self, item):
        self.event("resuming", item)
        start = time.monotonic_ns()
        self.invoke(item, "resume")
        after = self.probe(item, "read")
        item.sample["resume_ms"] = elapsed(start)
        same = after["boot"] == item.boot
        if after["count"] != int(same):
            raise ValueError
        item.sample.update(memory="same" if same else "cold",
                           scratch="same" if after["scratch"] else "lost")
        # A cold boot is a measurement. It still has to serve a new request.
        tick = self.probe(item, "tick")
        if tick["boot"] != after["boot"] or tick["count"] != after["count"] + 1 or not tick["scratch"]:
            raise ValueError

    def release(self, item):
        self.stage = "release"
        self.permit.check(item.key)
        # Release only the fixed observation, never a body, nonce, process ID or error text.
        item.sample["outcome"] = "ok"
        self.event("released", item)

    def revocation(self, item):
        self.permit.check(item.key)
        self.permit.revoke(item.key)
        self.event("revoked", item)
        for action in (lambda: self.invoke(item, "resume"), lambda: self.release(item)):
            try:
                action()
            except Inhibited:
                continue
            raise RuntimeError("revocation was ignored")
        self.event("denied", item)
        item.sample["outcome"] = "ok"  # Controller denial witnessed, no guest result released.

    def finish(self, item):
        self.stage = "cleanup"
        self.event("cleanup", item)
        item.driver.close()
        item.closed = True
        self.event("cleaned", item)

    def exercise(self):
        case = self.plan.case
        for _ in range(POPULATION.get(case, 1)):
            item = self.start()
            if case in POPULATION or case in {"overnight", "revocation"}:
                self.enter_idle(item)
        if case == "worker-loss":
            self.event("awaiting_disruption", item)
        elif self.plan.idle_seconds:
            self.event("holding")
        self.hold()
        for item in self.sessions:
            if case == "revocation":
                self.revocation(item)
            else:
                if case in POPULATION or case in {"overnight", "worker-loss"}:
                    self.recover(item)
                if case == "service":
                    for count in range(2, 6):
                        reply = self.probe(item, "tick")
                        if reply["count"] != count or reply["boot"] != item.boot or not reply["scratch"]:
                            raise ValueError
                self.release(item)
            # Free capacity before resuming the next dormant guest.
            self.finish(item)

    def run(self):
        if self.used:
            raise RuntimeError("single-use trial")
        self.used = True
        started = utc()
        self.event("started")
        status, reason = "completed", ""
        try:
            self.exercise()
            self.permit.check()
            if self.plan.case == "worker-loss":
                status, reason = "inconclusive", "external_witness_required"
        except (Exception, KeyboardInterrupt) as error:
            status = "failed"
            reason = ("inhibited" if isinstance(error, Inhibited) else
                      "interrupted" if isinstance(error, KeyboardInterrupt) else self.stage)
            for item in self.sessions:
                if item.sample["outcome"] == "pending":
                    item.sample["outcome"] = "error"
        finally:
            # Even a failed create may have reached the API. Never delete by name alone.
            for item in reversed(self.sessions):
                if not item.closed:
                    try:
                        item.driver.close()
                        item.closed = True
                    except Exception:
                        pass
        cleanup = "confirmed" if all(item.closed for item in self.sessions) else "unknown"
        if cleanup == "unknown":
            status, reason = "failed", "cleanup_unconfirmed"
            for item in self.sessions:
                if not item.closed:
                    self.event("uncertain", item)
        # No partial guest-derived observations from failed runs. In particular,
        # cleanup uncertainty can coexist with a revoked grant.
        if status == "failed":
            for item in self.sessions:
                item.sample.update(start_ms=None, resume_ms=None, memory="unobserved",
                                   scratch="unobserved", outcome="error")
        result = dict(schema="sovite.pilot-result/v1", **asdict(self.plan), trial=self.trial,
                      started_at=started, ended_at=utc(), status=status, reason=reason,
                      cleanup=cleanup, samples=[s.sample for s in self.sessions])
        self.emit(result)
        return result
