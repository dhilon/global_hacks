"""SQLite persistence for SecScope: scans, findings, tool_runs, jobs, logs.

Stdlib sqlite3 only. WAL mode + a short busy timeout so the Flask threads and
the job reader threads can write concurrently without tripping over each other.
"""
import json
import sqlite3
import threading
import time

import config

_local = threading.local()


def get_conn():
    """One connection per thread (sqlite3 connections aren't thread-safe to share)."""
    conn = getattr(_local, "conn", None)
    if conn is None:
        conn = sqlite3.connect(config.DB_PATH, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        _local.conn = conn
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    target_url  TEXT NOT NULL,
    mode        TEXT NOT NULL,
    score       INTEGER,
    grade       TEXT,
    status      TEXT NOT NULL DEFAULT 'running',
    summary_json TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    severity    TEXT NOT NULL,
    category    TEXT NOT NULL,
    title       TEXT NOT NULL,
    detail      TEXT,
    evidence    TEXT,
    tool_ref    TEXT
);

CREATE TABLE IF NOT EXISTS tool_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    tool        TEXT NOT NULL,
    input_json  TEXT,
    output_json TEXT,
    status      TEXT NOT NULL DEFAULT 'ok',
    duration_ms INTEGER
);

CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    ended_at    TEXT,
    kind        TEXT NOT NULL,
    pid         INTEGER,
    status      TEXT NOT NULL DEFAULT 'running',
    supervised  TEXT NOT NULL DEFAULT 'app',
    target      TEXT,
    cmd_json    TEXT,
    meta_json   TEXT
);

CREATE TABLE IF NOT EXISTS logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    scan_id     INTEGER,
    tool_run_id INTEGER,
    job_id      INTEGER,
    level       TEXT NOT NULL DEFAULT 'info',
    message     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_id ON logs(id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


def init_db():
    conn = get_conn()
    conn.executescript(SCHEMA)
    conn.commit()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


# ---- generic helpers -------------------------------------------------------

def insert(table, **fields):
    cols = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    conn = get_conn()
    cur = conn.execute(
        f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(fields.values())
    )
    conn.commit()
    return cur.lastrowid


def update(table, row_id, **fields):
    sets = ", ".join(f"{k}=?" for k in fields)
    conn = get_conn()
    conn.execute(
        f"UPDATE {table} SET {sets} WHERE id=?", (*fields.values(), row_id)
    )
    conn.commit()


def query(sql, params=()):
    return [dict(r) for r in get_conn().execute(sql, params).fetchall()]


def query_one(sql, params=()):
    row = get_conn().execute(sql, params).fetchone()
    return dict(row) if row else None


def j(value):
    """JSON-encode for *_json columns, tolerant of odd types."""
    return json.dumps(value, default=str)
