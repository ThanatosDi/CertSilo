"""At most one issuance per certificate at a time, across all worker processes."""

import logging
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

log = logging.getLogger(__name__)


def _lock_key(certificate_id: uuid.UUID) -> int:
    # Advisory locks take a signed 64-bit key. The UUIDv4 version digit is among these bytes,
    # so the key can never equal ``certsilo.migrate._LOCK_KEY``, which has another digit there.
    return int.from_bytes(certificate_id.bytes[:8], signed=True)


@contextmanager
def issuance_lock(engine: Engine, certificate_id: uuid.UUID) -> Iterator[bool]:
    """Yield whether the lock was obtained; never waits for it.

    A PostgreSQL advisory lock rather than a row lock, so the certificate can still be edited
    and deleted while lego runs. It belongs to the database session: it needs its own
    connection (the task's session returns its connection at every commit), and PostgreSQL
    releases it when the worker dies.
    """
    if engine.dialect.name != "postgresql":  # SQLite in unit tests
        yield True
        return

    params = {"k": _lock_key(certificate_id)}
    with engine.connect() as conn:
        locked = conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), params)
        conn.commit()  # keeps the lock, but does not stay "idle in transaction"
        try:
            yield locked
        finally:
            if locked:
                try:
                    conn.execute(text("SELECT pg_advisory_unlock(:k)"), params)
                    conn.commit()
                except DBAPIError:
                    # Must not hide the result of the task. Closing the connection for real,
                    # instead of returning it to the pool, releases the lock too.
                    log.warning("could not release the lock of certificate %s", certificate_id)
                    conn.invalidate()
