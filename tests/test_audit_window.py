import pytest
from sqlalchemy import update

from sovite.audit_window import CURSOR, PAGE, status
from sovite.collection_transaction import owner_transaction
from sovite.db import AuditEvent, Database, MetadataRow, digest


@pytest.fixture
def chain(tmp_path):
    db = Database(f"sqlite:///{tmp_path}/chain.db")
    db.migrate()
    previous = "0" * 64
    events = []
    for i in range(1, PAGE * 2 + 1):
        body = dict(sequence=i, created_at=1., actor="a", action="b", target="c",
                    detail={}, previous_hash=previous)
        previous = digest(body)
        events.append(dict(body, hash=previous))
    with db.engine.begin() as conn:
        conn.execute(AuditEvent.__table__.insert(), events)
        conn.execute(update(MetadataRow).where(MetadataRow.key == "audit_head")
                     .values(value=dict(sequence=len(events), hash=previous)))
    yield db
    db.engine.dispose()


def refused(db):
    assert not status(db)["valid"]
    with pytest.raises(ValueError, match="audit unavailable"):
        with owner_transaction(db):
            pytest.fail("acted on invalid chain")


@pytest.mark.parametrize("damage", ["head", "tail", "delete", "cursor", "anchor"])
def test_damage_before_action(chain, damage):
    with owner_transaction(chain):
        pass
    with chain.sessions.begin() as session:
        if damage == "head":
            session.get(MetadataRow, "audit_head").value = dict(sequence=2*PAGE, hash="a"*64)
        elif damage == "tail":
            session.get(AuditEvent, 2*PAGE).detail = {"changed": True}
        elif damage == "delete":
            session.delete(session.get(AuditEvent, 2*PAGE))
        elif damage == "cursor":
            session.get(MetadataRow, CURSOR).value = {}
        else:
            point = dict(sequence=PAGE, hash="0"*64)
            session.get(MetadataRow, CURSOR).value = dict(point=point, checksum=digest(point))
    refused(chain)


def test_old_damage_after_page_checked_and_cursor_rolled_back(chain):
    with owner_transaction(chain):
        pass
    with chain.sessions.begin() as session:
        saved = session.get(MetadataRow, CURSOR).value
        session.get(AuditEvent, PAGE + 9).actor = "changed"
    with owner_transaction(chain) as session:
        chain.audit(session, "writer", "append", "x")
    with chain.sessions.begin() as session:
        session.add(MetadataRow(key=CURSOR, value=saved))
    chain.engine.dispose()
    with owner_transaction(chain):
        pass
    refused(chain)
    assert not chain.verify_audit()["valid"]
