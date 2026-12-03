"""Verbose logging: every log line goes to the `logs` table AND data/secscope.log.

The DB rows feed the live console in the UI (polled via /api/logs); the file is a
durable, grep-able mirror (what pageDOM.sh does for loot.log, but for the whole app).
"""
import threading

import config
import db

_file_lock = threading.Lock()

LEVELS = ("debug", "info", "warn", "error", "hydra", "collector", "listener", "ngrok", "hashcat")


def log(level, message, *, scan_id=None, tool_run_id=None, job_id=None):
    """Write one log line. Never raise — logging must not break a request."""
    ts = db.now()
    try:
        db.insert(
            "logs",
            created_at=ts,
            scan_id=scan_id,
            tool_run_id=tool_run_id,
            job_id=job_id,
            level=level,
            message=message,
        )
    except Exception as e:  # pragma: no cover - defensive
        message = f"{message}  [db-log-failed: {e}]"
    ctx = ""
    if scan_id:
        ctx += f" scan={scan_id}"
    if tool_run_id:
        ctx += f" tool_run={tool_run_id}"
    if job_id:
        ctx += f" job={job_id}"
    line = f"{ts} [{level.upper()}]{ctx} {message}\n"
    try:
        with _file_lock:
            with open(config.LOG_PATH, "a") as f:
                f.write(line)
    except Exception:
        pass


class RunLogger:
    """Convenience wrapper binding a context (scan/tool_run/job) to every call."""

    def __init__(self, **ctx):
        self.ctx = {k: v for k, v in ctx.items() if v is not None}

    def __call__(self, level, message):
        log(level, message, **self.ctx)

    def info(self, m):
        self("info", m)

    def debug(self, m):
        self("debug", m)

    def warn(self, m):
        self("warn", m)

    def error(self, m):
        self("error", m)


def logs_since(cursor=0, scan_id=None, tool_run_id=None, job_id=None, limit=1000):
    """Return log rows with id > cursor, optionally filtered. Used by /api/logs."""
    clauses = ["id > ?"]
    params = [cursor]
    if scan_id is not None:
        clauses.append("scan_id = ?")
        params.append(scan_id)
    if tool_run_id is not None:
        clauses.append("tool_run_id = ?")
        params.append(tool_run_id)
    if job_id is not None:
        clauses.append("job_id = ?")
        params.append(job_id)
    where = " AND ".join(clauses)
    params.append(limit)
    return db.query(
        f"SELECT * FROM logs WHERE {where} ORDER BY id ASC LIMIT ?", tuple(params)
    )
