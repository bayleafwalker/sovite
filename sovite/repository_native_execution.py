"""Closed execution types for the shared native transport, relay and Git parser.

The mechanisms take one of these objects instead of a deadline and a callback,
so a caller has to say which kind of run it is acting for. The object carries
the owner's existing check to each effect boundary. It is not proof of
authority: the check it holds still asks the owner every time.
"""
from __future__ import annotations

import asyncio
import math
import time

from .adapters import RuntimeFailure

SEED, EXEC, QUIESCE, EXPORT = 'seed-v1', 'exec-v1', 'quiesce-v1', 'export-v1'


def _refuse(code='native_execution_unavailable'):
    raise RuntimeFailure(code)


def _named(source, *names):
    for name in names:
        value = getattr(source, name, None)
        if type(value) is not str or not value:
            _refuse()


class _NativeExecution:
    """Shared deadline and owner check. Only the final types below are accepted."""
    __slots__ = ('deadline', '_owner_check')
    verbs = frozenset()

    def _bind(self, deadline, owner_check):
        if type(deadline) not in {int, float} or not math.isfinite(deadline) or not callable(owner_check):
            _refuse()
        self.deadline, self._owner_check = deadline, owner_check

    def authorize(self):
        """Ask the owner whether this run is still current."""
        self._owner_check()

    def check(self):
        self.authorize()
        if not time.time() < self.deadline:
            _refuse('execution_timeout')

    def remaining(self):
        return max(.001, self.deadline-time.time())

    async def watch(self, interval):
        """Repeat the check until it refuses. The caller cancels it when done."""
        while True:
            await asyncio.sleep(interval)
            self.check()


class WorkExecution(_NativeExecution):
    """The running attempt of one started Work lease."""
    __slots__ = ()
    verbs = frozenset({SEED, EXEC, QUIESCE, EXPORT})

    def __init__(self, context, owner_check):
        _named(context, 'job_id', 'attempt_id', 'fence')
        self._bind(context.deadline, owner_check)


class WorkRecovery(_NativeExecution):
    """Capture of an interrupted attempt. It can never start guest work."""
    __slots__ = ()
    verbs = frozenset({QUIESCE, EXPORT})

    def __init__(self, packet, deadline, owner_check):
        _named(packet, 'job_id', 'attempt_id', 'fence')
        self._bind(deadline, owner_check)


class CollectionExecution(_NativeExecution):
    """Reserved for the operator collection session; it cannot be created yet.

    Collection needs its own session, epoch, operation and enrollment authority.
    Until that exists, nothing may stand in for it, least of all a Work lease.
    """
    __slots__ = ()

    def __new__(cls, *_args, **_kwargs):
        _refuse('collection_execution_unavailable')


def require_execution(value):
    """Accept only the exact types above, not a subclass or a lookalike."""
    if type(value) not in {WorkExecution, WorkRecovery}:
        _refuse()
    return value
