"""SQLite catalog, authenticated users and append-only application audit API."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import sqlite3


SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('viewer','operator','approver','admin'))
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username),
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS login_failures (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL, ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_time ON login_failures(ts);
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY, branch TEXT NOT NULL, kind TEXT NOT NULL,
    earliest_at TEXT NOT NULL, latest_at TEXT NOT NULL, status TEXT NOT NULL,
    revision INTEGER NOT NULL, simulated INTEGER NOT NULL, opened_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS branch_open_incident ON incidents(branch) WHERE status='OPEN';
CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY, branch TEXT NOT NULL, captured_at TEXT NOT NULL,
    size INTEGER NOT NULL, manifest TEXT NOT NULL, digest TEXT NOT NULL,
    provider TEXT NOT NULL, status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS backups_branch_time ON backups(branch, captured_at DESC);
CREATE TABLE IF NOT EXISTS backup_decisions (
    id TEXT PRIMARY KEY, branch TEXT NOT NULL, actor TEXT NOT NULL, created_at TEXT NOT NULL,
    request_key TEXT, source_event TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL,
    backup_id TEXT REFERENCES backups(id), decision TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS backup_decision_request ON backup_decisions(actor,request_key) WHERE request_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS backup_decision_recent ON backup_decisions(branch,created_at DESC);
CREATE TABLE IF NOT EXISTS investigative_captures (
    id TEXT PRIMARY KEY, decision_id TEXT NOT NULL UNIQUE REFERENCES backup_decisions(id),
    size INTEGER NOT NULL, manifest TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cyber_observations (
    id INTEGER PRIMARY KEY, branch TEXT NOT NULL, observed_at TEXT NOT NULL,
    actor TEXT NOT NULL, details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cyber_observation_recent ON cyber_observations(branch,id DESC);
CREATE TABLE IF NOT EXISTS plans (
    id TEXT PRIMARY KEY, branch TEXT NOT NULL, incident_id TEXT NOT NULL REFERENCES incidents(id),
    incident_revision INTEGER NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL,
    selected_backup_id TEXT REFERENCES backups(id), selected_digest TEXT,
    state TEXT NOT NULL, policy_version TEXT NOT NULL, details TEXT NOT NULL,
    created_at TEXT NOT NULL, created_by TEXT NOT NULL, stage_actor TEXT,
    stage_seconds REAL, target TEXT NOT NULL, approval TEXT, restore_key TEXT,
    restore_actor TEXT, started_at TEXT, report TEXT
);
CREATE INDEX IF NOT EXISTS plans_created ON plans(created_at DESC);
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY, branch TEXT NOT NULL, observed_at TEXT NOT NULL,
    source TEXT NOT NULL, details TEXT NOT NULL, snapshot TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS telemetry_branch_time ON telemetry(branch, id DESC);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL,
    action TEXT NOT NULL, subject TEXT, detail TEXT NOT NULL
);
"""


def utc_now():
    return datetime.now(timezone.utc)


def timestamp(instant=None):
    return (instant or utc_now()).astimezone(timezone.utc).isoformat(timespec="microseconds")


def parse_utc(value):
    if not isinstance(value, str) or len(value) > 40 or "T" not in value or not value.endswith(("Z", "+00:00")):
        raise ValueError("Supply a UTC date and time")
    try:
        instant = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("Supply a UTC date and time") from error
    if instant.utcoffset() != timezone.utc.utcoffset(instant):
        raise ValueError("UTC offset is required")
    return instant


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def decode(value):
    return json.loads(value) if value is not None else None


class Database:
    def __init__(self, path):
        self.path = path

    def _connect(self, *, readonly=False):
        if readonly:
            conn = sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, timeout=15)
        else:
            conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self, mode, provider, store_identity):
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
        finally:
            conn.close()
        with self.write() as conn:
            for key, value in {"mode": mode, "provider": provider, "store_identity": store_identity}.items():
                conn.execute("INSERT OR IGNORE INTO metadata VALUES (?, ?)", (key, value))
                current = conn.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
                if current["value"] != value:
                    raise ValueError(f"The runtime directory has a different {key} configuration")

    @contextmanager
    def write(self):
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def rows(self, sql, params=()):
        conn = self._connect(readonly=True)
        try:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def one(self, sql, params=()):
        return next(iter(self.rows(sql, params)), None)

    @staticmethod
    def audit(conn, actor, action, subject=None, detail=None):
        conn.execute(
            "INSERT INTO audit(ts,actor,action,subject,detail) VALUES(?,?,?,?,?)",
            (timestamp(), actor, action, subject, encode(detail or {})),
        )
