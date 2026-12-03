"""Crypto Lab + Hash/Password Lab endpoints. Each call is recorded in tool_runs."""
import time

from flask import jsonify, request

import db
import logging_util as L
import toolkit


def _record(tool, inp, fn):
    """Run fn(), persisting a tool_runs row and verbose logs; return (payload, status)."""
    t0 = time.time()
    run_id = db.insert("tool_runs", created_at=db.now(), tool=tool, input_json=db.j(_redact(inp)), status="running")
    log = L.RunLogger(tool_run_id=run_id)
    log.info(f"{tool}: start  input_keys={list(inp.keys())}")
    try:
        out = fn()
        dur = int((time.time() - t0) * 1000)
        db.update("tool_runs", run_id, output_json=db.j(out), status="ok", duration_ms=dur)
        log.info(f"{tool}: ok ({dur} ms)")
        return jsonify(tool_run_id=run_id, result=out), 200
    except Exception as e:
        dur = int((time.time() - t0) * 1000)
        db.update("tool_runs", run_id, output_json=db.j({"error": str(e)}), status="error", duration_ms=dur)
        log.error(f"{tool}: FAILED {type(e).__name__}: {e}")
        return jsonify(tool_run_id=run_id, error=str(e)), 400


def _redact(d):
    """Keep logs/DB readable without dumping huge/secret blobs verbatim."""
    out = {}
    for k, v in d.items():
        if isinstance(v, str) and len(v) > 200:
            out[k] = v[:120] + f"...(+{len(v) - 120} chars)"
        elif "private" in k.lower():
            out[k] = "<private-key>"
        else:
            out[k] = v
    return out


def register(app):
    @app.post("/api/crypto/<op>")
    def crypto(op):
        b = request.get_json(force=True, silent=True) or {}

        def run():
            if op == "aes-encrypt":
                return toolkit.aes_gcm_encrypt(b["key"], b["nonce"], b["data"])
            if op == "aes-decrypt":
                return toolkit.aes_gcm_decrypt(b["key"], b["nonce"], b["ciphertext"])
            if op == "aes-params":
                return toolkit.aes_gcm_new_params()
            if op == "rsa-encrypt":
                pem = b.get("public_pem") or toolkit.class_public_pem()
                return toolkit.rsa_encrypt(pem, b["data"], is_base64=b.get("is_base64", False))
            if op == "rsa-decrypt":
                return toolkit.rsa_decrypt(b["ciphertext"], b.get("private_pem"))
            if op == "rsa-pubkey":
                return {"public_pem": toolkit.class_public_pem()}
            if op == "hmac":
                return toolkit.hmac_sha256(b["key"], b["message"])
            if op == "sha256":
                return toolkit.sha256_digest(b["text"])
            if op == "convert":
                return toolkit.convert(b["mode"], b["value"])
            if op == "randbytes":
                return {"base64": toolkit.random_bytes_b64(b.get("n", 16))}
            if op == "keypair":
                return toolkit.generate_keypair(b.get("key_size", 3072))
            if op == "hybrid-send":
                return toolkit.hybrid_send(b["public_pem"], b["data"])
            if op == "hybrid-receive":
                return toolkit.hybrid_receive(b["encrypted_key"], b["nonce"], b["ciphertext"], b.get("private_pem"))
            raise ValueError(f"unknown crypto op: {op}")

        return _record(f"crypto/{op}", b, run)

    @app.post("/api/hash/identify")
    def hash_identify():
        b = request.get_json(force=True, silent=True) or {}
        return _record("hash/identify", b, lambda: toolkit.hash_identify(b.get("hash", "")))

    @app.post("/api/password/check")
    def password_check():
        b = request.get_json(force=True, silent=True) or {}
        return _record("password/check", {"password_len": len(b.get("password", ""))},
                       lambda: toolkit.password_check(b.get("password", "")))
