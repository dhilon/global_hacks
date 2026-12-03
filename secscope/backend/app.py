"""SecScope Flask API.

Run:  secscope/.venv/bin/flask --app backend/app run -p 5050
   or secscope/.venv/bin/python backend/app.py
"""
import os
import sys

# Make sibling modules importable whether launched as a module or a script.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, jsonify, request
from flask_cors import CORS

import config
import db
import logging_util as L

app = Flask(__name__)
CORS(app, origins=config.FRONTEND_ORIGINS)

db.init_db()


# --------------------------------------------------------------------------
# core
# --------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return jsonify(ok=True, csci_dir=config.CSCI_DIR, csci_found=os.path.isdir(config.CSCI_DIR))


@app.get("/api/logs")
def get_logs():
    """Polling source for the live console. `since` is the last log id seen."""
    def _int(name):
        v = request.args.get(name)
        return int(v) if v not in (None, "") else None

    rows = L.logs_since(
        cursor=_int("since") or 0,
        scan_id=_int("scan_id"),
        tool_run_id=_int("tool_run_id"),
        job_id=_int("job_id"),
    )
    cursor = rows[-1]["id"] if rows else (_int("since") or 0)
    return jsonify(logs=rows, cursor=cursor)


# --------------------------------------------------------------------------
# feature routes (registered in later phases)
# --------------------------------------------------------------------------
import routes_toolkit        # noqa: E402  crypto / hash / password
import routes_scanner        # noqa: E402  website scan + history
import routes_jobs           # noqa: E402  process manager
import routes_cred           # noqa: E402  hydra
import routes_crack          # noqa: E402  hashcat
import routes_exfil          # noqa: E402  collector / ngrok / payload
import routes_recon          # noqa: E402  pcap

routes_toolkit.register(app)
routes_scanner.register(app)
routes_jobs.register(app)
routes_cred.register(app)
routes_crack.register(app)
routes_exfil.register(app)
routes_recon.register(app)

# Re-adopt / reap long-lived jobs left over from a previous run.
import jobs as _jobs          # noqa: E402
_jobs.reap()

L.log("info", "SecScope API started")


if __name__ == "__main__":
    app.run(port=5050, debug=True, use_reloader=False)
