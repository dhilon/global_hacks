"""Recon Lab: analyze the bundled pcap OR an uploaded capture, and follow TCP/UDP
streams (reassembled raw data, hex + ASCII, both directions) like Wireshark.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import time

from flask import jsonify, request

import config
import db
import jobs
import logging_util as L
import pcap
import scanner

# input guards: usable as argv/remote-command without shell injection
_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$")
_NMAP_TARGET_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}([/-][0-9]{1,3})?$")
_IPV4_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")


_USER_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_DBNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _valid_port(x):
    try:
        return 1 <= int(x) <= 65535
    except (TypeError, ValueError):
        return False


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

    @app.post("/api/recon/pivot-nmap")
    def pivot_nmap():
        """SSH into a jump host and run nmap from there over an internal range.
        The password is passed via the SSHPASS env var (never argv / logs / DB)."""
        b = request.get_json(force=True, silent=True) or {}
        ssh_target = (b.get("ssh_target") or "").strip()
        password = b.get("password") or ""
        targets_raw = (b.get("targets") or "172.24.2.0/24").strip()

        if not _SSH_TARGET_RE.match(ssh_target):
            return jsonify(error="ssh_target must look like user@host"), 400
        if not password:
            return jsonify(error="password required"), 400
        if not shutil.which("sshpass") or not shutil.which("ssh"):
            return jsonify(error="sshpass/ssh not installed on the server"), 500

        target_list = re.split(r"[\s,]+", targets_raw)
        for t in target_list:
            if not _NMAP_TARGET_RE.match(t):
                return jsonify(error=f"invalid target '{t}' (IPv4 address, CIDR, or a.b.c.0-254 range)"), 400
        targets = " ".join(target_list)

        # Two-phase, memory-friendly scan (a single heavy -sV over whole /24s gets OOM-killed
        # on a small jump host). Phase 1: light host discovery (ICMP + a few TCP SYN probes)
        # to find which hosts are up. Phase 2: -sV --top-ports only against those live hosts,
        # with capped parallelism so peak memory stays small. Each target is charset-restricted.
        remote = (
            "hosts=$(nmap -sn -n -T4 --max-retries 2 -PE -PS22,23,80,443,3389,5432,8000,8080 "
            f"{targets} -oG - 2>/dev/null | awk '/Status: Up/{{print $2}}'); "
            "if [ -z \"$hosts\" ]; then exit 7; fi; "
            "nmap -sV -T4 --top-ports 100 --host-timeout 60s --max-hostgroup 16 "
            "--max-retries 2 -oX - $hosts 2>/dev/null"
        )
        cmd = ["sshpass", "-e", "ssh", "-q",
               "-o", "StrictHostKeyChecking=accept-new", "-o", "UpdateHostKeys=no",
               "-o", "ConnectTimeout=10",
               ssh_target, remote]
        L.log("info", f"pivot nmap via {ssh_target} -> {targets} (nmap -sV --top-ports 100)")
        env = dict(os.environ, SSHPASS=password)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=360, env=env)
        except subprocess.TimeoutExpired:
            return jsonify(error="pivot nmap timed out (360s)"), 504
        except Exception as e:
            return jsonify(error=f"ssh/nmap failed: {e}"), 500

        hosts = scanner.parse_nmap_xml(r.stdout)
        if not hosts:
            # no XML => ssh/auth/nmap problem; surface stderr (never contains the password)
            err = (r.stderr or "").strip() or "no output from remote nmap"
            low = err.lower()
            if r.returncode == 7 and not r.stdout.strip():
                err = f"no live hosts found in {targets} (discovery phase saw nothing up)."
            elif "permission denied" in low or "denied" in low:
                err = "SSH authentication failed (check username/password/host)."
            elif "command not found" in low:
                err = "nmap is not installed on the jump host."
            elif "killed" in low or "out of memory" in low or "cannot allocate" in low:
                err = ("the remote nmap was killed (out of memory on the jump host). Try fewer/"
                       "smaller targets, e.g. a single /24 at a time.")
            L.log("warn", f"pivot nmap produced no results: {err[:200]}")
            return jsonify(error=err, ssh_target=ssh_target, targets=targets), 502

        up = [h for h in hosts if h["state"] == "up" or h["ports"]]
        services = [{"ip": h["ip"], "hostname": h["hostname"], "ports": h["ports"]}
                    for h in up if h["ports"]]
        total_ports = sum(len(s["ports"]) for s in services)
        for s in services:
            for p in s["ports"]:
                extra = " ".join(x for x in [p["product"], p["version"]] if x)
                L.log("info", f"  {s['ip']}:{p['port']}/{p['proto']} {p['service'] or '?'}"
                              + (f" ({extra})" if extra else ""))
        L.log("info", f"pivot nmap done: {len(up)} host(s) up, {total_ports} open port(s)")
        return jsonify(ssh_target=ssh_target, targets=targets, hosts=up,
                       services=services, host_count=len(up), port_count=total_ports)

    @app.post("/api/recon/pivot-forward")
    def pivot_forward():
        """Start an SSH port-forward to a discovered internal service, as a tracked job.
        direction 'L' (local): localhost:<bind> -> <ip>:<port> through the jump host.
        direction 'R' (remote): jump:<bind> -> <ip>:<port> (resolved client-side).
        Password via SSHPASS env — never argv/logs/DB."""
        b = request.get_json(force=True, silent=True) or {}
        ssh_target = (b.get("ssh_target") or "").strip()
        password = b.get("password") or ""
        direction = (b.get("direction") or "L").upper()
        ip = (b.get("ip") or "").strip()
        port = b.get("port")
        bind_port = b.get("bind_port") or port

        if not _SSH_TARGET_RE.match(ssh_target):
            return jsonify(error="ssh_target must look like user@host"), 400
        if not _IPV4_RE.match(ip):
            return jsonify(error="ip must be an IPv4 address"), 400
        if direction not in ("L", "R"):
            return jsonify(error="direction must be L or R"), 400
        if not (_valid_port(port) and _valid_port(bind_port)):
            return jsonify(error="port/bind_port must be 1-65535"), 400
        if not password:
            return jsonify(error="password required"), 400
        if not shutil.which("sshpass") or not shutil.which("ssh"):
            return jsonify(error="sshpass/ssh not installed on the server"), 500

        spec = f"{int(bind_port)}:{ip}:{int(port)}"
        flag = "-L" if direction == "L" else "-R"
        cmd = ["sshpass", "-e", "ssh", "-N",
               "-o", "StrictHostKeyChecking=accept-new", "-o", "UpdateHostKeys=no",
               "-o", "ExitOnForwardFailure=yes",
               "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30",
               flag, spec, ssh_target]
        job_id = jobs.start("ssh-fwd", cmd, target=f"{flag} {spec} via {ssh_target}",
                            meta={"direction": direction, "ip": ip, "port": int(port),
                                  "bind_port": int(bind_port), "ssh_target": ssh_target,
                                  "service": b.get("service")},
                            env={"SSHPASS": password})
        return jsonify(job_id=job_id, direction=direction, bind_port=int(bind_port),
                       ip=ip, port=int(port), command_str=" ".join(cmd))

    @app.post("/api/recon/ssh-exec")
    def ssh_exec():
        """Second-hop SSH to an internal device: bridge the jump host with an ephemeral
        local forward to <ip>:<port>, then run a command on the device as <username>.
        Two separate single-password hops — jump pw and device pw each go via SSHPASS env
        on their own process, never in argv/logs/DB."""
        b = request.get_json(force=True, silent=True) or {}
        ssh_target = (b.get("ssh_target") or "").strip()      # jump host user@host
        jump_password = b.get("password") or ""
        ip = (b.get("ip") or "").strip()
        port = b.get("port") or 22
        username = (b.get("username") or "").strip()          # device account
        device_password = b.get("device_password") or ""
        command = b.get("command") or "id"

        if not _SSH_TARGET_RE.match(ssh_target):
            return jsonify(error="jump ssh_target must look like user@host"), 400
        if not _IPV4_RE.match(ip):
            return jsonify(error="ip must be an IPv4 address"), 400
        if not _valid_port(port):
            return jsonify(error="port must be 1-65535"), 400
        if not _USER_RE.match(username):
            return jsonify(error="username has unsupported characters"), 400
        if not jump_password or not device_password:
            return jsonify(error="both the jump and device passwords are required"), 400
        if not shutil.which("sshpass") or not shutil.which("ssh"):
            return jsonify(error="sshpass/ssh not installed on the server"), 500

        # pick a free local port for the ephemeral jump->device:port forward
        s = socket.socket(); s.bind(("127.0.0.1", 0)); lport = s.getsockname()[1]; s.close()
        common = ["-o", "StrictHostKeyChecking=accept-new", "-o", "UpdateHostKeys=no",
                  "-o", "ConnectTimeout=10"]
        fwd_cmd = ["sshpass", "-e", "ssh", "-N", "-o", "ExitOnForwardFailure=yes", *common,
                   "-L", f"{lport}:{ip}:{int(port)}", ssh_target]
        L.log("info", f"ssh-exec: bridging {ssh_target} -> {ip}:{port} on :{lport}, running on {username}@{ip}")
        fwd = subprocess.Popen(fwd_cmd, env=dict(os.environ, SSHPASS=jump_password),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               start_new_session=True)
        try:
            # wait for the local forward to accept
            ready = False
            for _ in range(40):
                if fwd.poll() is not None:
                    return jsonify(error="jump-host forward failed (check jump password/host)"), 502
                try:
                    socket.create_connection(("127.0.0.1", lport), timeout=0.3).close()
                    ready = True
                    break
                except OSError:
                    time.sleep(0.25)
            if not ready:
                return jsonify(error="forward did not come up in time"), 504
            exec_cmd = ["sshpass", "-e", "ssh", "-p", str(lport), *common,
                        f"{username}@localhost", command]
            try:
                r = subprocess.run(exec_cmd, env=dict(os.environ, SSHPASS=device_password),
                                   capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired:
                return jsonify(error="device command timed out (30s)"), 504
            ok = r.returncode == 0
            out = (r.stdout or "").strip()
            errtxt = (r.stderr or "").strip()
            if not ok and ("permission denied" in errtxt.lower() or "denied" in errtxt.lower()):
                errtxt = "SSH authentication to the device failed (check username/password)."
            L.log("info" if ok else "warn",
                  f"ssh-exec {username}@{ip} `{command}` -> rc={r.returncode}")
            return jsonify(ok=ok, returncode=r.returncode, stdout=out, stderr=errtxt,
                           interactive=f"ssh -J {ssh_target} {username}@{ip}")
        finally:
            try:
                os.killpg(os.getpgid(fwd.pid), 15)
            except Exception:
                fwd.terminate()

    @app.post("/api/recon/pg-probe")
    def pg_probe():
        """Read-only PostgreSQL enumeration over the jump host: who am I, roles,
        databases, extensions/FDWs, bound address, connected clients. Discovery only."""
        b = request.get_json(force=True, silent=True) or {}
        ssh_target = (b.get("ssh_target") or "").strip()
        jump_password = b.get("password") or ""
        ip = (b.get("ip") or "").strip()
        port = b.get("port") or 5432
        username = (b.get("username") or "").strip()
        db_password = b.get("db_password") or ""
        dbname = (b.get("dbname") or username).strip()

        if not _SSH_TARGET_RE.match(ssh_target):
            return jsonify(error="jump ssh_target must look like user@host"), 400
        if not _IPV4_RE.match(ip):
            return jsonify(error="ip must be an IPv4 address"), 400
        if not _valid_port(port):
            return jsonify(error="port must be 1-65535"), 400
        if not _USER_RE.match(username) or not _DBNAME_RE.match(dbname):
            return jsonify(error="username/dbname have unsupported characters"), 400
        if not jump_password or not db_password:
            return jsonify(error="both the jump and database passwords are required"), 400
        if not shutil.which("sshpass") or not shutil.which("ssh"):
            return jsonify(error="sshpass/ssh not installed on the server"), 500
        ssh_cmd = ["sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=accept-new",
                   "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=10", ssh_target, "sh -s"]
        ssh_env = dict(os.environ, SSHPASS=jump_password)

        def run_remote(connect_db, script_body):
            """Run a psql script on the jump host against <connect_db>. The script is
            fed on ssh stdin; the DB password lives only in the remote env / encrypted
            channel, never in argv or our logs."""
            remote = (
                f"PGPASSWORD={shlex.quote(db_password)} psql -h {ip} -p {int(port)} -U {username} "
                f"-d {connect_db} -w -tA -v ON_ERROR_STOP=0 <<'__PGEOF__'\n{script_body}\n__PGEOF__\n"
            )
            return subprocess.run(ssh_cmd, input=remote, env=ssh_env,
                                  capture_output=True, text=True, timeout=45)

        # ---- phase A: general enumeration (connected to <dbname>) ----
        queries = {
            "version": "SELECT version();",
            "whoami": "SELECT current_user||'|'||session_user||'|'||current_database();",
            "bound_addr": "SELECT coalesce(inet_server_addr()::text,'local')||':'||coalesce(inet_server_port()::text,'');",
            "databases": "SELECT datname FROM pg_database WHERE datistemplate=false ORDER BY 1;",
            "extensions": "SELECT extname FROM pg_extension ORDER BY 1;",
            "foreign_servers": "SELECT srvname||'|'||coalesce(srvtype,'') FROM pg_foreign_server ORDER BY 1;",
            "client_addrs": "SELECT DISTINCT client_addr::text FROM pg_stat_activity WHERE client_addr IS NOT NULL;",
        }
        body = "\n".join(f"\\echo @@{name}\n{sql}" for name, sql in queries.items())
        L.log("info", f"pg-probe {username}@{ip}:{port}/{dbname} via {ssh_target} (psql on jump host)")
        try:
            r = run_remote(dbname, body)
        except subprocess.TimeoutExpired:
            return jsonify(error="pg-probe timed out (45s)"), 504
        except Exception as e:
            return jsonify(error=f"ssh/psql failed: {e}"), 500

        err = (r.stderr or "").lower()
        if "psql: command not found" in err or "psql: not found" in err:
            return jsonify(error="psql is not installed on the jump host"), 502
        if "authentication failed" in err or "no password supplied" in err:
            return jsonify(error="PostgreSQL authentication failed (check DB username/password)"), 502
        if "could not connect" in err or "connection refused" in err:
            return jsonify(error="could not connect to the database from the jump host"), 502

        results, cur = {}, None
        for ln in (r.stdout or "").splitlines():
            if ln.startswith("@@"):
                cur = ln[2:].strip()
                results[cur] = {"rows": []}
            elif cur and ln.strip():
                results[cur]["rows"].append(ln.rstrip())
        if not results:
            tail = (r.stderr or "").strip().splitlines()[-1:] or ["no output"]
            return jsonify(error=f"pg-probe produced no data: {tail[0]}"), 502

        # ---- phase B: list tables in EVERY database (\dt across databases) ----
        dbs = [d for d in results.get("databases", {}).get("rows", []) if _DBNAME_RE.match(d)]
        if dbname not in dbs:
            dbs.insert(0, dbname)
        tbl_sql = ("SELECT current_database()||'|'||schemaname||'|'||tablename||'|'||tableowner "
                   "FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema');")
        body_b = "\n".join(f"\\c {d}\n{tbl_sql}" for d in dbs)
        tables_by_db = {}
        try:
            rb = run_remote(dbname, body_b)
            seen = set()
            for ln in (rb.stdout or "").splitlines():
                parts = ln.rstrip().split("|")
                if len(parts) != 4:
                    continue
                db, schema, table, owner = parts
                key = (db, schema, table)
                if key in seen:
                    continue
                seen.add(key)
                tables_by_db.setdefault(db, []).append({"schema": schema, "table": table, "owner": owner})
        except Exception:
            pass  # table listing is best-effort; phase-A results still return

        # ---- phase C: dump the rows of every table (row_to_json, LIMIT 200) ----
        ROW_LIMIT = 200
        MAX_TABLES = 100
        lines, n = [], 0
        for db, tbls in tables_by_db.items():
            if not _DBNAME_RE.match(db):
                continue
            lines.append(f"\\c {db}")
            for t in tbls:
                if n >= MAX_TABLES:
                    break
                n += 1
                sch = t["schema"].replace('"', '""')
                tb = t["table"].replace('"', '""')
                lines.append(f"\\echo @@T:{db}|{t['schema']}|{t['table']}")
                lines.append(f'SELECT row_to_json(_r) FROM "{sch}"."{tb}" _r LIMIT {ROW_LIMIT};')
        table_data = []
        if lines:
            try:
                rc = run_remote(dbname, "\n".join(lines))
                cur_t = None
                for ln in (rc.stdout or "").splitlines():
                    if ln.startswith("@@T:"):
                        parts = ln[4:].split("|")
                        cur_t = {"db": parts[0], "schema": parts[1] if len(parts) > 1 else "",
                                 "table": "|".join(parts[2:]) if len(parts) > 2 else "",
                                 "rows": [], "truncated": False}
                        table_data.append(cur_t)
                    elif cur_t is not None:
                        s = ln.strip()
                        if s.startswith("{"):
                            try:
                                cur_t["rows"].append(json.loads(s))
                            except Exception:
                                pass
                for t in table_data:
                    t["truncated"] = len(t["rows"]) >= ROW_LIMIT
            except Exception:
                pass  # data dump is best-effort

        return jsonify(ok=True, target=f"{username}@{ip}:{int(port)}/{dbname}",
                       results=results, tables_by_db=tables_by_db, table_data=table_data,
                       stderr=(r.stderr or "").strip()[:500] or None)

    @app.post("/api/recon/pivot-capture")
    def pivot_capture():
        """Run tcpdump on the jump host filtered to <ip>:<port>, stream the pcap back
        (tcpdump -w -) into the Recon uploads dir for analysis. Jump pw via SSHPASS env."""
        b = request.get_json(force=True, silent=True) or {}
        ssh_target = (b.get("ssh_target") or "").strip()
        jump_password = b.get("password") or ""
        ip = (b.get("ip") or "").strip()
        port = b.get("port")
        try:
            duration = max(2, min(int(b.get("duration", 20)), 120))
        except (TypeError, ValueError):
            duration = 20

        if not _SSH_TARGET_RE.match(ssh_target):
            return jsonify(error="jump ssh_target must look like user@host"), 400
        if not _IPV4_RE.match(ip):
            return jsonify(error="ip must be an IPv4 address"), 400
        if not _valid_port(port):
            return jsonify(error="port must be 1-65535"), 400
        if not jump_password:
            return jsonify(error="jump password required"), 400
        if not shutil.which("sshpass") or not shutil.which("ssh"):
            return jsonify(error="sshpass/ssh not installed on the server"), 500

        fname = f"pivot_{ip.replace('.', '-')}_{int(port)}_{int(time.time())}.pcap"
        path = os.path.join(UPLOAD_DIR, fname)
        # BPF filter is built from validated ip/port only (no shell/BPF injection).
        remote = f"timeout {duration} tcpdump -i any -s 0 -U -w - host {ip} and port {int(port)}"
        cmd = ["sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=accept-new",
               "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=10", ssh_target, remote]
        L.log("info", f"pivot-capture {ip}:{port} for {duration}s via {ssh_target} -> {fname}")
        with open(path, "wb") as f:
            p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.PIPE,
                                 env=dict(os.environ, SSHPASS=jump_password), start_new_session=True)
            try:
                _, err = p.communicate(timeout=duration + 20)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(p.pid), 15)
                except Exception:
                    p.terminate()
                _, err = p.communicate()
        errtxt = (err or b"").decode(errors="replace").strip()
        size = os.path.getsize(path) if os.path.isfile(path) else 0
        low = errtxt.lower()
        if "command not found" in low or "tcpdump: not found" in low:
            os.remove(path)
            return jsonify(error="tcpdump is not installed on the jump host"), 502
        if ("permission denied" in low or "operation not permitted" in low
                or "you don't have permission" in low) and size < 25:
            os.remove(path)
            return jsonify(error="tcpdump needs capture privileges on the jump host (try sudo/root there)"), 502
        if size < 25:  # smaller than a pcap global header => nothing captured
            if os.path.isfile(path):
                os.remove(path)
            return jsonify(error=errtxt or "no packets captured (no matching traffic during the window)"), 502
        return jsonify(ok=True, capture_id=fname, filename=fname, bytes=size,
                       filter=f"host {ip} and port {int(port)}", duration=duration,
                       note=errtxt[:300] or None)
