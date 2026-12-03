"""Hash/Password Lab: live hashcat runs via the job manager.

Mirrors hashcat_attacks.sh, e.g.
    hashcat -a 0 -m 1800 carol.txt common_passwords.txt -r carol.rule
Output streams to the console (level=hashcat); cracked results read from -o outfile.
--potfile-disable so a re-run always re-cracks and repopulates the outfile.
"""
import hashlib
import os
import time

from flask import jsonify, request

import config
import db
import jobs
import logging_util as L

HASH_DIR = os.path.join(config.DATA_DIR, "hashes")
os.makedirs(HASH_DIR, exist_ok=True)

# hashcat mode (-m) -> (name, one-line description)
HASHCAT_MODES = {
    "0": ("MD5", "128-bit, fast, broken — no salt; unsuitable for passwords."),
    "100": ("SHA-1", "160-bit, fast, collision-broken; unsalted."),
    "1400": ("SHA-256", "256-bit, fast; unsalted — not a password KDF."),
    "1700": ("SHA-512", "512-bit, fast; unsalted — not a password KDF."),
    "900": ("MD4", "128-bit, obsolete."),
    "1000": ("NTLM", "Windows password hash (MD4 of UTF-16LE); unsalted, fast."),
    "3000": ("LM", "Legacy Windows LANMAN; extremely weak."),
    "500": ("md5crypt ($1$)", "Salted, 1000 MD5 iterations; weak by modern standards."),
    "7400": ("sha256crypt ($5$)", "Salted, iterated SHA-256 crypt."),
    "1800": ("sha512crypt ($6$)", "Salted, iterated SHA-512 crypt — default on modern Linux."),
    "3200": ("bcrypt ($2*$)", "Adaptive Blowfish KDF; deliberately slow, salted."),
    "400": ("phpass", "WordPress/phpBB portable hashes."),
    "22000": ("WPA-PBKDF2/WPA2", "Wi-Fi handshake."),
    "1600": ("Apache apr1 ($apr1$)", "md5crypt variant used by htpasswd."),
}


def algorithm_info(mode):
    name, desc = HASHCAT_MODES.get(str(mode), (None, None))
    return {"hashcat_mode": str(mode), "name": name or f"hashcat mode {mode}",
            "description": desc or "See hashcat --help for this mode."}


def _flag_from_cmd(cmd_json, flag):
    """Pull a flag's value from a stored hashcat argv (robust for any job)."""
    import json
    try:
        argv = json.loads(cmd_json or "[]")
    except Exception:
        argv = []
    if flag in argv:
        i = argv.index(flag)
        if i + 1 < len(argv):
            return argv[i + 1]
    return ""


def register(app):
    @app.get("/api/crack/samples")
    def samples():
        out = []
        for name, path in config.SAMPLE_HASHES.items():
            if os.path.isfile(path):
                out.append({"id": name, "name": f"{name}.txt", "path": path})
        return jsonify(samples=out,
                       default_wordlist=config.COMMON_PASSWORDS,
                       carol_rule=config.CAROL_RULE)

    @app.post("/api/crack/hashcat/run")
    def run():
        b = request.get_json(force=True, silent=True) or {}
        existing = jobs.running_of("hashcat")
        if existing:
            return jsonify(already_running=True, job_id=existing["id"],
                           command_str=existing["command_str"], target=existing["target"]), 200
        mode = str(b.get("mode", "0"))
        htype = str(b.get("hash_type", "1800"))
        if mode not in ("0", "3"):
            return jsonify(error="mode must be 0 (wordlist) or 3 (mask)"), 400
        if not htype.isdigit():
            return jsonify(error="hash_type must be a hashcat mode number"), 400

        # hash target precedence: typed hash text -> uploaded file -> named class sample.
        # Typed hashes are written to a file behind the scenes (hashcat needs a file).
        hash_text = (b.get("hash_text") or "").strip()
        sample = b.get("sample")
        if hash_text:
            digest = hashlib.sha1(hash_text.encode()).hexdigest()[:12]
            hashfile = os.path.join(HASH_DIR, f"typed_{digest}.hash")
            with open(hashfile, "w") as hf:
                hf.write(hash_text if hash_text.endswith("\n") else hash_text + "\n")
            L.log("info", f"wrote typed hash(es) ({hash_text.count(chr(10)) + 1} line(s)) -> {hashfile}")
        else:
            hashfile = config.SAMPLE_HASHES.get(sample) if sample else b.get("hashfile")
        if not hashfile or not os.path.isfile(hashfile):
            return jsonify(error="type a hash, pick a sample, or upload a valid hash file"), 400

        cmd = ["hashcat", "-a", mode, "-m", htype, hashfile]
        if mode == "0":
            wordlist = b.get("wordlist") or config.COMMON_PASSWORDS
            if not os.path.isfile(wordlist):
                return jsonify(error=f"wordlist not found: {wordlist}"), 400
            cmd.append(wordlist)
            rules = b.get("rules")
            if rules == "carol":
                rules = config.CAROL_RULE
            if rules:
                if not os.path.isfile(rules):
                    return jsonify(error=f"rules file not found: {rules}"), 400
                cmd += ["-r", rules]
        else:  # mask
            mask = b.get("mask") or "?d?d?d"
            cmd.append(mask)

        outfile = os.path.join(config.DATA_DIR, f"hashcat_{int(time.time())}.out")
        cmd += ["-o", outfile, "--potfile-disable", "--status", "--status-timer", "5"]

        job_id = jobs.start("hashcat", cmd, cwd=config.CSCI_DIR,
                            target=f"{sample or os.path.basename(hashfile)} -m{htype} -a{mode}",
                            meta={"outfile": outfile, "hash_type": htype, "attack_mode": mode})
        return jsonify(job_id=job_id, command_str=" ".join(cmd), outfile=outfile,
                       algorithm=algorithm_info(htype))

    @app.get("/api/crack/hashcat/result/<int:job_id>")
    def result(job_id):
        row = db.query_one("SELECT * FROM jobs WHERE id=?", (job_id,))
        if not row:
            return jsonify(error="not found"), 404
        import json
        meta = json.loads(row["meta_json"] or "{}")
        cracked = []
        outfile = meta.get("outfile")
        if outfile and os.path.isfile(outfile):
            with open(outfile, errors="replace") as f:
                for ln in f:
                    ln = ln.strip()
                    if not ln:
                        continue
                    # hashcat outfile lines are hash:plaintext — show the plaintext
                    cracked.append({"line": ln, "plaintext": ln.rsplit(":", 1)[-1]})
        # derive -m / -a from the actual command so even older jobs report correctly
        mode = _flag_from_cmd(row["cmd_json"], "-m") or meta.get("hash_type", "")
        attack = _flag_from_cmd(row["cmd_json"], "-a") or meta.get("attack_mode")
        return jsonify(job=jobs.status(job_id), cracked=cracked, count=len(cracked),
                       algorithm=algorithm_info(mode), attack_mode=attack)
