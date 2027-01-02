"""Bounded local checks and a durable backward walk, serialized by audit_head."""
from __future__ import annotations

import asyncio
import logging
from contextlib import contextmanager

from sqlalchemy import select

from .db import AuditEvent, MetadataRow, digest

PAGE = 256
TAIL = 32
CURSOR = "audit_reverse_cursor"
ZERO = "0" * 64


def _check(rows, sequence, expected):
    for row in rows:
        body = {name: getattr(row, name) for name in
                ("sequence", "created_at", "actor", "action", "target", "detail", "previous_hash")}
        if row.sequence != sequence or row.hash != expected or digest(body) != row.hash:
            return None
        sequence, expected = sequence - 1, row.previous_hash
    if sequence < 0 or (sequence == 0 and expected != ZERO):
        return None
    return {"sequence": sequence, "hash": expected}


def _point(value):
    return (isinstance(value, dict) and set(value) == {"sequence", "hash"}
            and type(value["sequence"]) is int and value["sequence"] >= 0
            and isinstance(value["hash"], str) and len(value["hash"]) == 64)


def inspect_chain(session, *, advance=False, listing=0):
    """Use a stable read snapshot or hold the authority lock through commit."""
    head = session.get(MetadataRow, "audit_head")
    point = head.value if head else None
    cursor = session.get(MetadataRow, CURSOR)
    newest = select(AuditEvent).order_by(AuditEvent.sequence.desc())
    rows = session.scalars(newest.limit(max(listing, TAIL))).all()
    result = {"valid": False, "events": point["sequence"] if _point(point) else None,
              "scope": "window", "limitation": "Checks the tail and one rotating page. "
              "Run sovite audit verify for a complete snapshot."}
    answer = result, rows[:listing]
    if not _point(point) or len(rows) != min(point["sequence"], max(listing, TAIL)):
        return answer
    if _check(rows, point["sequence"], point["hash"]) is None:
        return answer
    if cursor:
        saved = cursor.value
        if not isinstance(saved, dict) or set(saved) != {"point", "checksum"}:
            return answer
        start = saved["point"]
        if (not _point(start) or saved["checksum"] != digest(start)
                or not 0 < start["sequence"] < point["sequence"]):
            return answer
        successor = session.scalar(select(AuditEvent.previous_hash).where(
            AuditEvent.sequence == start["sequence"] + 1))
        if successor != start["hash"]:
            return answer
    else:
        start = point
    if start == point and len(rows) == point["sequence"]:
        following = {"sequence": 0, "hash": ZERO}
    else:
        page = session.scalars(newest.where(AuditEvent.sequence <= start["sequence"]).limit(PAGE)).all()
        if len(page) != min(PAGE, start["sequence"]):
            return answer
        following = _check(page, start["sequence"], start["hash"])
        if following is None:
            return answer
    if following["sequence"] == 0:
        if session.scalar(select(AuditEvent.sequence).order_by(AuditEvent.sequence).limit(1)) != (1 if rows else None):
            return answer
        if advance and cursor:
            session.delete(cursor)
    elif advance:
        value = {"point": following, "checksum": digest(following)}
        if cursor:
            cursor.value = value
        else:
            session.add(MetadataRow(key=CURSOR, value=value))
    result.update(valid=True, head=point["hash"], checked_from=following["sequence"] + 1,
                  checked_through=start["sequence"])
    return answer


@contextmanager
def snapshot(database):
    with database.sessions() as session:
        if database.engine.dialect.name == "postgresql":
            session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        else:
            session.connection().exec_driver_sql("BEGIN")
        yield session


def status(database):
    with snapshot(database) as session:
        return inspect_chain(session)[0]


async def patrol(database, stop):
    from .collection_transaction import owner_transaction

    def step():
        with owner_transaction(database):
            pass

    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=1)
        except TimeoutError:
            try:
                await asyncio.to_thread(step)
            except Exception:
                logging.getLogger(__name__).exception("Audit patrol failed")
