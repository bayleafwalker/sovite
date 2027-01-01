"""Serialized owner transaction boundary for dormant collection state."""
from __future__ import annotations

from contextlib import contextmanager

from .audit_window import inspect_chain


_OWNER_TRANSACTION_INFO_KEY = "sovite.collection_owner_transaction"


def _owner_transaction_is_active(session):
    """Return whether *session* is currently yielded by owner_transaction."""
    transaction = session.get_transaction()
    return (transaction is not None and transaction.is_active
            and not session.in_nested_transaction()
            and session.info.get(_OWNER_TRANSACTION_INFO_KEY) is transaction)


def _verify_audit(session):
    if not inspect_chain(session, advance=True)[0]["valid"]:
        raise ValueError("collection audit unavailable")


@contextmanager
def owner_transaction(database):
    """Acquire the global audit authority lock before reading owner state.

    SQLite requires a write transaction before any read. PostgreSQL uses the
    existing audit-head row update as the first lock. Callers must take any
    scope, subject, session and obligation locks in that order after this one.
    """
    with database.sessions() as session:
        try:
            if database.engine.dialect.name == "sqlite":
                session.connection().exec_driver_sql("BEGIN IMMEDIATE")
            elif database.engine.dialect.name != "postgresql":
                raise ValueError("unsupported collection database")
            database.authority_lock(session)
            _verify_audit(session)
            session.info[_OWNER_TRANSACTION_INFO_KEY] = session.get_transaction()
            try:
                yield session
                if not _owner_transaction_is_active(session):
                    raise RuntimeError("owner transaction was replaced or nested")
            finally:
                session.info.pop(_OWNER_TRANSACTION_INFO_KEY, None)
            session.commit()
        except BaseException:
            session.rollback()
            raise
