"""Recon Lab: analyze the bundled pcap OR an uploaded capture, and follow TCP/UDP
streams (reassembled raw data, hex + ASCII, both directions) like Wireshark.
"""
import hashlib
import os

from flask import jsonify, request

import config
import db
import logging_util as L
import pcap

UPLOAD_DIR = os.path.join(config.DATA_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# cache parsed captures in-memory: capture_id -> parsed dict
_CACHE = {}
MAX_UPLOAD = 50 * 1024 * 1024  # 50 MiB


def _path_for(capture_id):
    if capture_id == "sample":
        return config.PCAP
    safe = os.path.basename(capture_id)
    return os.path.join(UPLOAD_DIR, safe)


def _get_parsed(capture_id):
    if capture_id in _CACHE:
        return _CACHE[capture_id]
    path = _path_for(capture_id)
    if not os.path.isfile(path):
        raise FileNotFoundError(capture_id)
    parsed = pcap.parse(path)
    _CACHE[capture_id] = parsed
    return parsed


def register(app):
    @app.get("/api/recon/captures")
    def captures():
        items = []
        if os.path.isfile(config.PCAP):
            items.append({"id": "sample", "name": "ssh_capture.pcap (class sample)",
                          "size": os.path.getsize(config.PCAP)})
        for fn in sorted(os.listdir(UPLOAD_DIR)):
            p = os.path.join(UPLOAD_DIR, fn)
            if os.path.isfile(p):
                items.append({"id": fn, "name": fn, "size": os.path.getsize(p)})
        return jsonify(captures=items)

    @app.post("/api/recon/upload")
    def upload():
        f = request.files.get("file")
        if not f or not f.filename:
            return jsonify(error="no file provided"), 400
        raw = f.read(MAX_UPLOAD + 1)
        if len(raw) > MAX_UPLOAD:
            return jsonify(error="file too large (max 50 MiB)"), 400
        digest = hashlib.sha1(raw).hexdigest()[:12]
        base = os.path.basename(f.filename).replace("/", "_")
        capture_id = f"{digest}_{base}"
        path = os.path.join(UPLOAD_DIR, capture_id)
        with open(path, "wb") as out:
            out.write(raw)
        _CACHE.pop(capture_id, None)
        run_id = db.insert("tool_runs", created_at=db.now(), tool="recon/upload",
                           input_json=db.j({"name": f.filename, "bytes": len(raw)}), status="running")
        log = L.RunLogger(tool_run_id=run_id)
        try:
            parsed = _get_parsed(capture_id)
            summary = pcap.summarize(parsed)
            log.info(f"uploaded {f.filename} ({len(raw)} B, {summary['format']}): "
                     f"{summary['packets']} pkts, {summary['stream_count']} streams")
            db.update("tool_runs", run_id, output_json=db.j(summary), status="ok")
            return jsonify(capture_id=capture_id, name=f.filename, summary=summary)
        except Exception as e:
            db.update("tool_runs", run_id, output_json=db.j({"error": str(e)}), status="error")
            log.error(f"parse failed: {e}")
            return jsonify(error=str(e)), 400

    @app.post("/api/recon/pcap")
    def recon_pcap():
        b = request.get_json(force=True, silent=True) or {}
        capture_id = b.get("capture_id", "sample")
        run_id = db.insert("tool_runs", created_at=db.now(), tool="recon/pcap",
                           input_json=db.j({"capture_id": capture_id}), status="running")
        log = L.RunLogger(tool_run_id=run_id)
        try:
            parsed = _get_parsed(capture_id)
            summary = pcap.summarize(parsed)
            summary["streams"] = pcap.stream_list(parsed)
            summary["note"] = ("Encrypted payloads (e.g. SSH) show as metadata/ciphertext; "
                               "follow a stream to inspect the raw bytes.")
            log.info(f"analyzed {capture_id}: {summary['packets']} pkts, {summary['stream_count']} streams")
            db.update("tool_runs", run_id, output_json=db.j(pcap.summarize(parsed)), status="ok")
            return jsonify(tool_run_id=run_id, capture_id=capture_id, result=summary)
        except FileNotFoundError:
            db.update("tool_runs", run_id, status="error")
            return jsonify(error=f"capture not found: {capture_id}"), 404
        except Exception as e:
            db.update("tool_runs", run_id, output_json=db.j({"error": str(e)}), status="error")
            log.error(f"pcap parse failed: {e}")
            return jsonify(error=str(e)), 400

    @app.post("/api/recon/stream")
    def follow():
        b = request.get_json(force=True, silent=True) or {}
        capture_id = b.get("capture_id", "sample")
        stream_id = int(b.get("stream_id", 0))
        try:
            parsed = _get_parsed(capture_id)
            data = pcap.follow_stream(parsed, stream_id)
            L.log("info", f"follow stream {stream_id} of {capture_id}: "
                          f"{data['client_bytes']}B c2s / {data['server_bytes']}B s2c")
            return jsonify(result=data)
        except FileNotFoundError:
            return jsonify(error=f"capture not found: {capture_id}"), 404
        except Exception as e:
            return jsonify(error=str(e)), 400
