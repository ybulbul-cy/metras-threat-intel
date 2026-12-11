"""PostgreSQL access: one pool per service, its own role and schema, prepared statements only."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import check_identifier

_pool: ConnectionPool | None = None


def init_pool(dsn: str, schema: str, *, min_size: int = 1, max_size: int = 12,
              statement_timeout_ms: int = 8000) -> ConnectionPool:
    global _pool
    schema = check_identifier(schema)
    options = f"-c search_path={schema} -c statement_timeout={statement_timeout_ms} -c timezone=UTC"
    _pool = ConnectionPool(dsn, min_size=min_size, max_size=max_size, open=True,
                           kwargs={"options": options, "row_factory": dict_row, "autocommit": False},
                           timeout=10)
    return _pool


def pool() -> ConnectionPool:
    if _pool is None:
        raise RuntimeError("database pool not initialised")
    return _pool


def has_pool() -> bool:
    return _pool is not None


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def tx() -> Iterator[psycopg.Connection]:
    """A transaction: commits on success, rolls back on any exception."""
    with pool().connection() as conn:
        with conn.transaction():
            yield conn


def one(conn: psycopg.Connection, sql: str, params: tuple | dict = ()) -> dict | None:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone()


def all_rows(conn: psycopg.Connection, sql: str, params: tuple | dict = ()) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def execute(conn: psycopg.Connection, sql: str, params: tuple | dict = ()) -> int:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.rowcount


def ping() -> bool:
    try:
        with pool().connection() as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:  # noqa: BLE001 - readiness reports, never raises
        return False
