"""Process/job manager for long-lived tools (hydra, collector, ngrok).

Long-lived processes must not live inside a Flask request, so they are launched
in their own process group (start_new_session=True) and tracked in the `jobs`
table by PID. A daemon reader thread pumps each stdout line into the `logs` table
(tagged job_id) so the UI streams live output. On startup, reap() re-adopts jobs
whose PID is still alive and marks the rest exited.
"""
import os
import signal
import subprocess
import threading

import db
import logging_util as L

# Live Popen handles for jobs this process launched (keyed by job id).
_PROCS = {}
_LOCK = threading.Lock()


def _pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _reader(job_id, proc, kind):
    """Pump child output into logs until it exits, then finalize the row."""
    level = kind if kind in L.LEVELS else "info"
    try:
        for line in iter(proc.stdout.readline, ""):
            if line == "":
                break
            L.log(level, line.rstrip("\n"), job_id=job_id)
    except Exception as e:  # pragma: no cover
        L.log("error", f"reader thread error: {e}", job_id=job_id)
    finally:
        code = proc.wait()
        status = "exited" if code == 0 else ("stopped" if code and code < 0 else "failed")
        db.update("jobs", job_id, status=status, ended_at=db.now())
        L.log(level, f"[job {job_id}] process ended (exit={code}, status={status})", job_id=job_id)
        with _LOCK:
            _PROCS.pop(job_id, None)


def start(kind, cmd, *, cwd=None, target=None, meta=None, env=None):
    """Launch a tracked background process. Returns the job row id."""
    job_id = db.insert(
        "jobs", created_at=db.now(), kind=kind, status="running",
        supervised="app", target=target, cmd_json=db.j(cmd), meta_json=db.j(meta or {}),
    )
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1, start_new_session=True, env=full_env,
    )
    db.update("jobs", job_id, pid=proc.pid)
    with _LOCK:
        _PROCS[job_id] = proc
    L.log(kind if kind in L.LEVELS else "info",
          f"[job {job_id}] started pid={proc.pid}: {' '.join(cmd)}", job_id=job_id)
    threading.Thread(target=_reader, args=(job_id, proc, kind), daemon=True).start()
    return job_id


def stop(job_id):
    """Terminate a job's process group (SIGTERM, then SIGKILL)."""
    row = db.query_one("SELECT * FROM jobs WHERE id=?", (job_id,))
    if not row:
        return {"error": "no such job"}
    pid = row["pid"]
    with _LOCK:
        proc = _PROCS.get(job_id)
    killed = False
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if not _pid_alive(pid):
            break
        try:
            os.killpg(os.getpgid(pid), sig)  # whole group (start_new_session)
            killed = True
        except ProcessLookupError:
            break
        except Exception:
            try:
                os.kill(pid, sig)
                killed = True
            except Exception:
                pass
        import time as _t
        _t.sleep(0.4)
    if proc:
        try:
            proc.wait(timeout=1)
        except Exception:
            pass
    db.update("jobs", job_id, status="stopped", ended_at=db.now())
    L.log("info", f"[job {job_id}] stop requested (killed={killed})", job_id=job_id)
    return {"job_id": job_id, "status": "stopped", "killed": killed}


def status(job_id):
    row = db.query_one("SELECT * FROM jobs WHERE id=?", (job_id,))
    if not row:
        return None
    alive = _pid_alive(row["pid"])
    if row["status"] == "running" and not alive:
        db.update("jobs", job_id, status="exited", ended_at=db.now())
        row["status"] = "exited"
    row["alive"] = alive
    return row


def list_jobs():
    rows = db.query("SELECT * FROM jobs ORDER BY id DESC LIMIT 200")
    for r in rows:
        r["alive"] = _pid_alive(r["pid"])
        if r["status"] == "running" and not r["alive"]:
            db.update("jobs", r["id"], status="exited", ended_at=db.now())
            r["status"] = "exited"
    return rows


def find_running(kind):
    """Return the running job row for a kind, if any (used by exfil services)."""
    for r in db.query("SELECT * FROM jobs WHERE kind=? AND status='running' ORDER BY id DESC", (kind,)):
        if _pid_alive(r["pid"]):
            return r
        db.update("jobs", r["id"], status="exited", ended_at=db.now())
    return None


def running_of(kind):
    """find_running + a derived command_str, for tabs reattaching to an ongoing job."""
    import json
    row = find_running(kind)
    if row:
        row["command_str"] = " ".join(json.loads(row["cmd_json"] or "[]"))
    return row


def latest_of(kind):
    """The most recent job of a kind, any status (so a tab can show finished results too)."""
    import json
    rows = db.query("SELECT * FROM jobs WHERE kind=? ORDER BY id DESC LIMIT 1", (kind,))
    if not rows:
        return None
    row = rows[0]
    if row["status"] == "running" and not _pid_alive(row["pid"]):
        db.update("jobs", row["id"], status="exited", ended_at=db.now())
        row["status"] = "exited"
    row["command_str"] = " ".join(json.loads(row["cmd_json"] or "[]"))
    return row


def reap():
    """On startup: mark dead 'running' jobs as exited. (App-supervised children
    from a previous process can't have their stdout re-attached, so we just
    reconcile status; launchd-supervised services keep running regardless.)"""
    for r in db.query("SELECT * FROM jobs WHERE status='running'"):
        if _pid_alive(r["pid"]):
            L.log("info", f"[job {r['id']}] re-adopted on startup (pid={r['pid']} still alive)", job_id=r["id"])
        else:
            db.update("jobs", r["id"], status="exited", ended_at=db.now())
