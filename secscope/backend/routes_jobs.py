"""Shared job/process manager endpoints."""
from flask import jsonify, request

import jobs
import logging_util as L


def register(app):
    @app.get("/api/jobs")
    def list_jobs():
        return jsonify(jobs=jobs.list_jobs())

    @app.get("/api/jobs/current/<kind>")
    def current_job(kind):
        """The single running job of this kind, if any (for a tab to reattach to)."""
        return jsonify(job=jobs.running_of(kind))

    @app.get("/api/jobs/latest/<kind>")
    def latest_job(kind):
        """The most recent job of this kind (any status), so a tab can show finished results."""
        return jsonify(job=jobs.latest_of(kind))

    @app.get("/api/jobs/<int:job_id>")
    def job_status(job_id):
        row = jobs.status(job_id)
        if not row:
            return jsonify(error="not found"), 404
        return jsonify(job=row)

    @app.post("/api/jobs/<int:job_id>/stop")
    def stop_job(job_id):
        return jsonify(jobs.stop(job_id))

    @app.get("/api/jobs/<int:job_id>/logs")
    def job_logs(job_id):
        since = request.args.get("since")
        rows = L.logs_since(cursor=int(since) if since else 0, job_id=job_id)
        cursor = rows[-1]["id"] if rows else (int(since) if since else 0)
        return jsonify(logs=rows, cursor=cursor)
