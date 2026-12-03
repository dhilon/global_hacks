"""Website scan + history endpoints."""
from flask import jsonify, request

import db
import logging_util as L
import scanner


def register(app):
    @app.post("/api/scan")
    def run_scan():
        b = request.get_json(force=True, silent=True) or {}
        url = (b.get("url") or "").strip()
        mode = b.get("mode", "passive")
        authorized = bool(b.get("authorized", False))
        if not url:
            return jsonify(error="url is required"), 400
        if mode == "active" and not authorized:
            # Refuse active probing without explicit authorization; log the refusal.
            scan_id = db.insert("scans", created_at=db.now(), target_url=url, mode=mode, status="refused")
            L.log("warn", f"Refused active scan of {url}: authorization not confirmed", scan_id=scan_id)
            return jsonify(error="Active scan requires authorized=true (confirm you are permitted to test this target).",
                           scan_id=scan_id), 400

        scan_id = db.insert("scans", created_at=db.now(), target_url=url, mode=mode, status="running")
        log = L.RunLogger(scan_id=scan_id)
        try:
            summary, findings = scanner.scan(url, mode=mode, authorized=authorized, log=log)
            for f in findings:
                db.insert("findings", scan_id=scan_id, severity=f["severity"], category=f["category"],
                          title=f["title"], detail=f.get("detail", ""), evidence=f.get("evidence", ""),
                          tool_ref=f.get("tool_ref"))
            db.update("scans", scan_id, score=summary.get("score"), grade=summary.get("grade"),
                      status="done", summary_json=db.j(summary))
            return jsonify(scan_id=scan_id, summary=summary, findings=findings), 200
        except Exception as e:
            db.update("scans", scan_id, status="error", summary_json=db.j({"error": str(e)}))
            log.error(f"scan crashed: {e}")
            return jsonify(error=str(e), scan_id=scan_id), 500

    @app.get("/api/scan/<int:scan_id>")
    def get_scan(scan_id):
        scan = db.query_one("SELECT * FROM scans WHERE id=?", (scan_id,))
        if not scan:
            return jsonify(error="not found"), 404
        findings = db.query("SELECT * FROM findings WHERE scan_id=? ORDER BY id", (scan_id,))
        import json
        scan["summary"] = json.loads(scan["summary_json"]) if scan.get("summary_json") else None
        return jsonify(scan=scan, findings=findings)

    @app.get("/api/history")
    def history():
        scans = db.query("SELECT id, created_at, target_url, mode, score, grade, status FROM scans ORDER BY id DESC LIMIT 100")
        tool_runs = db.query("SELECT id, created_at, tool, status, duration_ms FROM tool_runs ORDER BY id DESC LIMIT 100")
        jobs = db.query("SELECT id, created_at, ended_at, kind, pid, status, target FROM jobs ORDER BY id DESC LIMIT 100")
        return jsonify(scans=scans, tool_runs=tool_runs, jobs=jobs)
