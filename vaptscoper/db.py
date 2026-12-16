"""SQLite storage. Only sanitized derived evidence is persisted; original
captures stay under the analyst's control and are never copied into the DB."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    canonical_url TEXT NOT NULL,
    host TEXT NOT NULL,
    environment TEXT NOT NULL,
    owner_team TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    expected_roles TEXT NOT NULL DEFAULT '[]',
    scope_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE (canonical_url, environment)
);

CREATE TABLE IF NOT EXISTS captures (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,                 -- har | dom | openapi | notes
    journey TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    captured_at TEXT NOT NULL DEFAULT '',
    source_label TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL,               -- imported | failed | duplicate
    error TEXT NOT NULL DEFAULT '',
    warnings TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL DEFAULT '{}',
    first_party_hosts TEXT NOT NULL DEFAULT '[]',
    third_party_hosts TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    UNIQUE (app_id, sha256)
);

CREATE TABLE IF NOT EXISTS evidence (
    app_id TEXT NOT NULL,
    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    item_key TEXT NOT NULL,             -- dedupe key within one capture
    payload TEXT NOT NULL,              -- sanitized JSON
    PRIMARY KEY (app_id, capture_id, category, item_key)
);

CREATE TABLE IF NOT EXISTS review_flags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    item_type TEXT NOT NULL,
    item_ref TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_versions (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    snapshot TEXT NOT NULL,             -- full analysis snapshot (JSON)
    PRIMARY KEY (app_id, version)
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def new_id() -> str:
    return uuid.uuid4().hex[:12]


class Database:
    def __init__(self, path: str):
        self.path = path
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)

    @contextmanager
    def transaction(self):
        """All-or-nothing block: rolls back every write on any exception."""
        try:
            yield self._conn
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self._conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        return self._conn.execute(sql, params).fetchone()

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        cur = self._conn.execute(sql, params)
        self._conn.commit()
        return cur

    def close(self) -> None:
        self._conn.close()


def row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    for key in ("expected_roles", "warnings", "summary", "first_party_hosts", "third_party_hosts"):
        if key in d and isinstance(d[key], str):
            try:
                d[key] = json.loads(d[key])
            except json.JSONDecodeError:
                pass
    return d


def register_app(db: Database, *, name: str, canonical_url: str, environment: str,
                 owner_team: str = "", description: str = "",
                 expected_roles: list[str] | None = None,
                 scope_note: str = "") -> str:
    from urllib.parse import urlsplit
    canonical_url = canonical_url.strip()
    if "://" not in canonical_url:
        # accept a bare domain such as "example.com"
        canonical_url = "https://" + canonical_url.lstrip("/")
    host = urlsplit(canonical_url).netloc.lower()
    if not host:
        raise ValueError(f"canonical URL has no host: {canonical_url!r}")
    app_id = new_id()
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO apps (id, name, canonical_url, host, environment, owner_team,"
            " description, expected_roles, scope_note, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (app_id, name, canonical_url, host, environment.lower(), owner_team,
             description, json.dumps(expected_roles or []), scope_note, utcnow()),
        )
    return app_id


def delete_app(db: Database, app_id: str) -> None:
    """Remove an app with all captures, evidence, flags and report versions."""
    with db.transaction() as conn:
        conn.execute("DELETE FROM apps WHERE id = ?", (app_id,))
