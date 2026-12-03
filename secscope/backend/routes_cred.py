"""Credential Lab: hydra command builder + live, authorization-gated execution.

Mirrors hydra_brute_force.sh. Execution runs through the job manager so output
streams live and can be stopped; resume uses the class hydra.restore file.
"""
import hashlib
import os
import re

from flask import jsonify, request

import config
import db
import jobs
import logging_util as L

VALID_SERVICE = re.compile(r"^[a-z0-9\-]+$")
WORDLIST_DIR = os.path.join(config.DATA_DIR, "wordlists")
os.makedirs(WORDLIST_DIR, exist_ok=True)
MAX_WORDLIST = 50 * 1024 * 1024  # 50 MiB


def _build_cmd(b):
    target = (b.get("target") or "").strip()
    service = (b.get("service") or "ssh").strip().lower()
    if not target:
        raise ValueError("target is required")
    if not VALID_SERVICE.match(service):
        raise ValueError("invalid service")
    # strip any scheme the user pasted
    target = re.sub(r"^\w+://", "", target).strip("/")

    cmd = ["hydra"]
    # username(s) — a single -l username wins, else a -L list (default: top-usernames-shortlist.txt)
    if b.get("username"):
        cmd += ["-l", str(b["username"])]
    else:
        userlist = b.get("userlist") or config.COMMON_USERNAMES
        cmd += ["-L", str(userlist)]
    # password(s) — default to the class common_passwords.txt
    if b.get("password"):
        cmd += ["-p", str(b["password"])]
    else:
        passlist = b.get("passlist") or config.COMMON_PASSWORDS
        cmd += ["-P", str(passlist)]
    if b.get("tasks"):
        cmd += ["-t", str(int(b["tasks"]))]
    outfile = os.path.join(config.DATA_DIR, "hydra_last.out")
    cmd += ["-o", outfile, "-I", f"{service}://{target}"]
    return cmd, target, outfile


def register(app):
    @app.post("/api/cred/wordlist")
    def upload_wordlist():
        """Upload a password list for hydra; returns the server-side path to use as passlist."""
        f = request.files.get("file")
        if not f or not f.filename:
            return jsonify(error="no file provided"), 400
        raw = f.read(MAX_WORDLIST + 1)
        if len(raw) > MAX_WORDLIST:
            return jsonify(error="file too large (max 50 MiB)"), 400
        digest = hashlib.sha1(raw).hexdigest()[:12]
        base = os.path.basename(f.filename).replace("/", "_")
        path = os.path.join(WORDLIST_DIR, f"{digest}_{base}")
        with open(path, "wb") as out:
            out.write(raw)
        lines = raw.count(b"\n") + (0 if raw.endswith(b"\n") or not raw else 1)
        L.log("info", f"uploaded wordlist {f.filename} ({len(raw)} B, ~{lines} entries) -> {path}")
        return jsonify(path=path, name=f.filename, bytes=len(raw), lines=lines)

    @app.post("/api/cred/hydra/plan")
    def hydra_plan():
        b = request.get_json(force=True, silent=True) or {}
        try:
            cmd, target, outfile = _build_cmd(b)
        except ValueError as e:
            return jsonify(error=str(e)), 400
        return jsonify(command=cmd, command_str=" ".join(cmd), target=target,
                       note="Review before running. Execution requires authorized=true.")

    @app.post("/api/cred/hydra/run")
    def hydra_run():
        b = request.get_json(force=True, silent=True) or {}
        if not b.get("authorized"):
            L.log("warn", f"Refused hydra run against {b.get('target')}: authorization not confirmed")
            return jsonify(error="hydra execution requires authorized=true (confirm you are permitted to attack this target)."), 400
        existing = jobs.running_of("hydra")
        if existing:
            return jsonify(already_running=True, job_id=existing["id"],
                           command_str=existing["command_str"], target=existing["target"]), 200
        try:
            cmd, target, outfile = _build_cmd(b)
        except ValueError as e:
            return jsonify(error=str(e)), 400
        job_id = jobs.start("hydra", cmd, cwd=config.CSCI_DIR, target=target,
                            meta={"outfile": outfile, "restore": config.HYDRA_RESTORE})
        return jsonify(job_id=job_id, command_str=" ".join(cmd), target=target)

    @app.post("/api/cred/hydra/resume")
    def hydra_resume():
        b = request.get_json(force=True, silent=True) or {}
        if not b.get("authorized"):
            return jsonify(error="resume requires authorized=true."), 400
        existing = jobs.running_of("hydra")
        if existing:
            return jsonify(already_running=True, job_id=existing["id"],
                           command_str=existing["command_str"], target=existing["target"]), 200
        if not os.path.isfile(config.HYDRA_RESTORE):
            return jsonify(error=f"no restore file at {config.HYDRA_RESTORE}"), 404
        cmd = ["hydra", "-R"]
        job_id = jobs.start("hydra", cmd, cwd=config.CSCI_DIR, target="(restore)",
                            meta={"restore": config.HYDRA_RESTORE})
        return jsonify(job_id=job_id, command_str=" ".join(cmd))

    @app.get("/api/cred/hydra/result/<int:job_id>")
    def hydra_result(job_id):
        row = db.query_one("SELECT * FROM jobs WHERE id=?", (job_id,))
        if not row:
            return jsonify(error="not found"), 404
        import json
        meta = json.loads(row["meta_json"] or "{}")
        creds = []
        outfile = meta.get("outfile")
        if outfile and os.path.isfile(outfile):
            with open(outfile, errors="replace") as f:
                creds = [ln.strip() for ln in f if "login:" in ln or "host:" in ln]
        return jsonify(job=jobs.status(job_id), found=creds)
