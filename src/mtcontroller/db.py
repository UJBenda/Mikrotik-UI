"""PostgreSQL access and the tenant context for row-level security.

The interface is deliberately small (transaction → fetchall/fetchone/execute) so tests can replace it with a
driver talking directly to the test Postgres.

SQL parameters: `%(name)s`. dict/list values are sent as jsonb.
Select inet/cidr columns as text (`host(x)`, `x::text`) so you always get str.

Every transaction that touches tenant data must run in `tenant_scope`.
The context is set via SET LOCAL, so it does not leak through the pool into another request. Without a context
RLS returns nothing.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from typing import Any, Iterator, Mapping, Protocol

Params = Mapping[str, Any] | None
Row = dict[str, Any]


class DatabaseError(Exception):
    def __init__(self, sqlstate: str | None, message: str) -> None:
        super().__init__(f"[{sqlstate}] {message}")
        self.sqlstate = sqlstate
        self.message = message

    @property
    def is_unique_violation(self) -> bool:
        return self.sqlstate == "23505"


class Tx(Protocol):
    def fetchall(self, sql: str, params: Params = None) -> list[Row]: ...
    def fetchone(self, sql: str, params: Params = None) -> Row | None: ...
    def execute(self, sql: str, params: Params = None) -> int: ...


class Database(Protocol):
    def transaction(self) -> "contextmanager[Tx]": ...


# --- psycopg ---------------------------------------------------------------


class PsycopgDatabase:
    def __init__(self, conninfo: str) -> None:
        import psycopg  # noqa: F401  (an import error must come right at startup)

        self._conninfo = conninfo

    @contextmanager
    def transaction(self) -> Iterator[Tx]:
        import psycopg
        from psycopg.rows import dict_row

        try:
            conn = psycopg.connect(self._conninfo, row_factory=dict_row)
        except psycopg.Error as e:
            raise DatabaseError(getattr(e, "sqlstate", None), str(e)) from e
        try:
            with conn:  # commit on success, rollback on an exception
                yield _PsycopgTx(conn)
        except psycopg.Error as e:
            raise DatabaseError(e.sqlstate, str(e)) from e
        finally:
            conn.close()


class _PsycopgTx:
    def __init__(self, conn: Any) -> None:
        self._conn = conn

    @staticmethod
    def _adapt(params: Params) -> Params:
        if not params:
            return params
        from psycopg.types.json import Jsonb

        return {k: Jsonb(v) if isinstance(v, (dict, list)) else v for k, v in params.items()}

    def _run(self, sql: str, params: Params, fetch: str) -> Any:
        import psycopg

        # convert SQL errors right away so `except DatabaseError` (e.g. a unique name) works
        # inside a transaction the same as in the test driver
        try:
            with self._conn.cursor() as cur:
                cur.execute(sql, self._adapt(params))
                if fetch == "all":
                    return list(cur.fetchall())
                if fetch == "one":
                    return cur.fetchone()
                return cur.rowcount
        except psycopg.Error as e:
            raise DatabaseError(e.sqlstate, str(e)) from e

    def fetchall(self, sql: str, params: Params = None) -> list[Row]:
        return self._run(sql, params, "all")

    def fetchone(self, sql: str, params: Params = None) -> Row | None:
        return self._run(sql, params, "one")

    def execute(self, sql: str, params: Params = None) -> int:
        return self._run(sql, params, "count")


# --- scope ------------------------------------------------------------------


@contextmanager
def tenant_scope(db: Database, tenant_id: uuid.UUID | str) -> Iterator[Tx]:
    """A transaction limited to one tenant."""
    with db.transaction() as tx:
        tx.execute("SELECT set_config('app.tenant_id', %(t)s, true)", {"t": str(tenant_id)})
        yield tx


@contextmanager
def operator_scope(db: Database) -> Iterator[Tx]:
    """A transaction across all tenants – only for the operator and internal services
    (worker, finding a device by its check-in key). The caller must have verified permissions beforehand."""
    with db.transaction() as tx:
        tx.execute("SELECT set_config('app.operator', 'on', true)")
        yield tx


_db: Database | None = None


def get_db() -> Database:
    global _db
    if _db is None:
        from .config import get_settings

        _db = PsycopgDatabase(get_settings().database.dsn)
    return _db


def set_db(db: Database | None) -> None:
    """For tests and the CLI (migrations run with another role)."""
    global _db
    _db = db
