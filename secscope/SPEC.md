# SecScope — Specification

**Step 1 of 3 (SPEC).** A web application that analyzes the security / vulnerability
posture of a typed-in website and exposes the full CSCI 3403 toolkit as interactive
lab modules. Every analysis ("hack") is persisted so past runs can be reviewed, and
everything is logged verbosely.

---

## 1. Goal

A user types a website URL (or a target for one of the lab tools), presses run, and gets:

1. A **scored vulnerability report** for the site (server-side scan).
2. Findings that **link to the relevant CSCI 3403 tool** that would exploit / exercise them.
3. A set of **interactive lab panels** wrapping the actual tools in `../CSCI_3403/`.
4. A **persistent history** of every scan and tool run ("past hacks"), stored in a DB.
5. **Verbose, streaming logs** for every action, viewable live and saved to the DB + disk.

> **Authorization:** active scanning and credential tools must only be aimed at systems
> the user is authorized to test. Selecting Active scan mode (and clicking hydra Run / service
> Install) is itself the authorization assertion for that action — there is no separate checkbox.
> Default scan mode is the least-intrusive set of checks.

---

## 2. Architecture

```
React (Vite) SPA  ──HTTP/JSON──>  Flask API  ──>  SQLite DB (past hacks + logs + jobs)
       ▲                              │
       │  SSE/poll /api/logs          ├── scanner.py      (server-side website analysis)
       └──────────────────────────────┤── toolkit.py      (imports ../CSCI_3403 modules)
                                       ├── jobs.py         (process/job manager: Popen + threads)
                                       └── services.py     (launchd LaunchAgent control)
                                              │
                   long-lived procs ◄─────────┴──► hashcat / hydra / collector.py / listener.py
```

Long-lived tools (hydra, collector, listener) never run inside a request. A **job/process
manager** (`jobs.py`) owns them via `subprocess.Popen`, tracks each in a `jobs` table (with PID),
and a per-job reader thread pumps stdout/stderr lines into the `logs` table so the UI streams
them. The manager survives individual requests; on Flask restart it re-adopts jobs whose PID is
still alive. "Always-on" services are additionally supervised by the OS (launchd) so they outlive
Flask and reboots.

- **Frontend:** React + Vite (dev server proxies `/api` to Flask). Plain CSS, dark "console" theme.
- **Backend:** Python 3 + Flask, in `secscope/.venv` (flask, requests, cryptography already installed).
- **DB:** SQLite via stdlib `sqlite3` at `secscope/data/secscope.db`. No ORM.
- **Tools:** `toolkit.py` adds `../CSCI_3403` to `sys.path` and imports the real modules
  (`aes_gcm`, `rsa`, `text_bytes_base64`, `some_bytes`) and reuses the same libraries for the
  `input()`-driven scripts (`hmac_sha256`, `sha-256-digest`, `send_message`, `receive_message`)
  so behaviour matches class code exactly. `hashcat`/`hydra`/`ngrok` invoked via `subprocess`.

---

## 3. CSCI 3403 tools → how each is incorporated

| Tool file | Incorporated as | Live? |
|---|---|---|
| `aes_gcm.py` | Crypto Lab → AES-GCM encrypt/decrypt | real module |
| `rsa.py` + `public.pem`/`private.pem` | Crypto Lab → RSA-OAEP encrypt/decrypt | real module |
| `text_bytes_base64.py` | Crypto Lab → text/bytes/base64 converter | real module |
| `some_bytes.py` | Crypto Lab → random key/nonce generator | real module |
| `key_pair_write.py` | Crypto Lab → generate new RSA keypair | real logic (sandboxed path) |
| `hmac_sha256.py` | Crypto Lab → HMAC-SHA256 signer | reimpl., same libs |
| `sha-256-digest.py` | Crypto Lab → SHA-256 digest | reimpl., same libs |
| `send_message.py` / `receive_message.py` | Crypto Lab → hybrid RSA+AES messaging | real modules |
| `hashcat_attacks.sh` + `alice/bob/carol.txt` + `common_passwords.txt` + `carol.rule` | Hash/Password Lab → run hashcat `-m 1800` against sample hashes (mask / wordlist / wordlist+rule) | real `hashcat`, gated |
| `hydra_brute_force.sh` + `hydra.restore` | Credential Lab → command builder **and live execution** via job manager (start / stream / stop / resume `-R`); the Run action asserts authorization | real `hydra`, live + gated |
| `collector.py` + `loot.log` | Exfil Lab → always-on collector (launchd-supervised) + start/stop, live loot.log, XSS payload builder | real script, always-on option |
| `listener.py` | Exfil Lab → always-on cookie-capture listener (launchd-supervised) + start/stop | real script, always-on option |
| `ngrok.sh` | Exfil Lab → start/stop public tunnel as a managed job; shows public URL | real `ngrok`, job-managed |
| `pageDOM.sh` | Exfil Lab → tail/grep loot.log viewer | reimpl. |
| `ssh_capture.pcap` + uploaded captures | Recon Lab → upload .pcap/.pcapng, summary, conversation list, and Follow-Stream (reassembled raw bytes, ASCII + per-direction hexdump) | parsed read-only |

Hash identification maps detected hashes to hashcat `--hash-type` codes (e.g. `$6$`→1800,
`$5$`→7400, `$1$`→500, 32-hex→0, 40-hex→100, 64-hex→1400, `$2b$`→3200).

---

## 4. Website scanner (centerpiece)

Server-side (`requests`) so there are no browser CORS limits. Two modes:

- **Passive** (default): no payloads sent beyond normal page loads.
- **Active** (choosing this mode asserts an authorized pentest): adds safe, non-destructive probes.

Checks, each producing a finding with `severity` (info/low/med/high), evidence, and a
`tool` link into a lab panel:

1. **Transport** — HTTP vs HTTPS, redirect to HTTPS, TLS cert summary (issuer/expiry), HSTS.
2. **Security headers** — CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
   Permissions-Policy, COOP/COEP; flag missing/weak.
3. **Cookies** — `Secure`, `HttpOnly`, `SameSite` flags; session cookie over HTTP → links Exfil Lab.
4. **Information leakage** — `Server`/`X-Powered-By` banners, verbose error pages.
5. **Forms** — password field over HTTP, missing CSRF token, `GET` form with sensitive fields.
6. **Third-party / mixed content** — external scripts, http:// resources on an https page.
7. **DOM XSS sinks** (active/heuristic) — scan returned HTML/JS for `innerHTML`,
   `document.write`, `eval(`, `location.*` sinks → links Exfil Lab.
8. **Reflected-XSS probe** (active only) — reflect a unique benign marker via query params;
   report reflection context. No script execution, marker is inert.
9. **Common paths** (active only) — GET a short fixed list (`robots.txt`, `/.git/HEAD`,
   `/.env`, `/admin`, `/.well-known/security.txt`); report status codes only.

Output: overall letter grade + score, grouped findings, raw request/response log.

---

## 5. Data model (SQLite) — "past hacks"

- **scans** — `id, created_at, target_url, mode, score, grade, summary_json, status`
- **findings** — `id, scan_id, severity, category, title, detail, evidence, tool_ref`
- **tool_runs** — `id, created_at, tool, input_json, output_json, status, duration_ms`
  (one row per Crypto/Hash/Credential/Exfil lab action)
- **jobs** — `id, created_at, ended_at, kind (hydra|collector|listener|ngrok|hashcat),
  pid, status (running|stopped|exited|failed), supervised (app|launchd), target,
  cmd_json, meta_json` (e.g. ngrok public URL, hydra restore path, found creds)
- **logs** — `id, created_at, scan_id (nullable), tool_run_id (nullable), job_id (nullable),
  level, message` (the verbose log stream; also mirrored to `secscope/data/secscope.log`).
  Job reader threads write here, tagged with `job_id`, so the console streams live process output.

History view lists scans + tool_runs + jobs newest-first; clicking one reloads its full
report / output and its logs.

---

## 6. API surface (Flask, all under `/api`)

- `POST /api/scan` `{url, mode, authorized}` → runs scan, persists, returns `{scan_id, report}`
- `GET  /api/scan/<id>` → stored report + findings
- `GET  /api/history` → recent scans + tool_runs
- `GET  /api/logs?scan_id=&tool_run_id=&since=` → log lines (polled for live streaming)
- `POST /api/crypto/<op>` → aes-gcm, rsa, hmac, sha256, base64, randbytes, keypair, hybrid-send/recv
- `POST /api/hash/identify` `{hash}` → type + hashcat mode
- `POST /api/password/check` `{password}` → wordlist/rule/entropy verdict
- `POST /api/crack/hashcat` `{sample, attack}` → gated local hashcat run (sample hashes only)
- `POST /api/cred/wordlist` (multipart) → upload a password list, returns server path + entry count
- `POST /api/cred/hydra/plan` `{target,service,userlist,passlist}` → builds hydra command (no exec)
- `POST /api/cred/hydra/run` `{...,authorized}` → **live** gated exec; returns `job_id`
- `POST /api/cred/hydra/resume` `{job_id}` → relaunch with `-R` (uses `hydra.restore`)
- **Jobs (shared process manager):**
  - `GET  /api/jobs` → all jobs + status (re-checks PID liveness)
  - `POST /api/jobs/<id>/stop` → terminate/kill the process
  - `GET  /api/jobs/<id>/logs?since=` → that job's streamed output
- **Exfil / always-on services:**
  - `POST /api/exfil/collector/start|stop` `{supervised: app|launchd}` → run collector.py
  - `POST /api/exfil/listener/start|stop` `{supervised}` → run listener.py
  - `POST /api/exfil/ngrok/start|stop` `{port}` → tunnel job; returns public URL from ngrok API
  - `GET  /api/exfil/loot?since=` → tail loot.log live (replaces pageDOM.sh)
  - `GET/POST /api/exfil/payload` → build XSS/cookie-exfil payload pointing at the collector URL
- **Recon:**
  - `GET  /api/recon/captures` → bundled sample + uploaded captures
  - `POST /api/recon/upload` (multipart) → store + parse a .pcap/.pcapng, return summary
  - `POST /api/recon/pcap` `{capture_id}` → summary + conversation/stream list
  - `POST /api/recon/stream` `{capture_id, stream_id}` → Follow-Stream: reassembled bytes, ASCII + hexdumps

Every endpoint writes verbose `logs` rows (request received, each step, tool stdout/stderr, result).

---

## 6a. Jobs & always-on services

**Job manager (`jobs.py`).** A module-level registry plus the `jobs` table. `start(kind, cmd, meta)`
launches `subprocess.Popen(..., start_new_session=True)` (own process group so it isn't killed with
a request), inserts a `jobs` row with the PID, and starts a daemon reader thread that writes each
output line to `logs` (tagged `job_id`). `stop(id)` sends `SIGTERM` then `SIGKILL` to the group.
`reap()` runs on startup: for every `running` job it checks whether the PID is alive and either
re-adopts it (resumes log tailing) or marks it `exited`. This is what makes hydra "live" and lets
the collector keep running across Flask restarts.

**launchd supervision (`services.py`), macOS "always-on".** For collector/listener with
`supervised:"launchd"`, the app renders a LaunchAgent plist to
`~/Library/LaunchAgents/edu.csci3403.<svc>.plist` (ProgramArguments = venv python + the CSCI_3403
script; `KeepAlive=true`, `RunAtLoad=true`, stdout/stderr → `data/<svc>.log`) and controls it with
`launchctl bootstrap/bootout` (fallback `load -w`/`unload`). launchd then restarts the service on
crash, at login, and after reboot — true always-on, independent of Flask. The Exfil tab shows each
service's launchd state and offers Install / Start / Stop / Uninstall. `supervised:"app"` is the
lighter mode (job-manager child, supervisor thread restarts on exit, dies if the Mac powers off).

**ngrok** is a job-managed process; after start, the app queries `http://127.0.0.1:4040/api/tunnels`
to read and display the public URL, which the payload builder then embeds.

**Safety.** hydra `run` and any launchd install carry an authorization assertion in the request
body (set when the user performs that explicit action); the server refuses otherwise and logs it. Listeners bind `0.0.0.0`
(as the class scripts do) only to be reachable via ngrok; the UI warns when a service is exposed.

## 7. Frontend layout (React)

- **Top bar:** target URL input, mode toggle (Passive / Active), Run. There is no separate
  "Authorized" control — selecting **Active** is itself the authorized-pentest assertion, and a
  warning bar appears while Active is selected. Likewise, clicking hydra **Run** or an always-on
  service **Install** is the authorization assertion for those actions.
- **Tabs:** Scanner · Crypto Lab · Hash/Password Lab · Credential Lab · Exfil Lab · Recon · Jobs · History.
- **Credential Lab tab:** hydra command builder, Run/Stop/Resume buttons, live per-job output.
- **Exfil Lab tab:** collector/listener service cards (launchd state + Install/Start/Stop), ngrok
  tunnel with public URL, live loot.log viewer, XSS payload builder.
- **Jobs tab:** every running/past process with status, PID, uptime, stop button, log drill-down.
- **Scanner tab:** grade dial, findings grouped by severity (expandable, each with a
  "Open in <Lab>" button), raw HTTP log pane.
- **Live log console:** fixed bottom panel, monospaced, auto-scrolling, color-coded by level,
  present on every tab (the "lots of logs" requirement).
- **History tab:** table of past hacks; row click reloads the full saved report + its logs.

---

## 8. Non-goals / constraints

- Not a browser extension; runs locally (`flask run` + `vite dev`, documented in README).
- No destructive/DoS actions; active probes are GET-only, single marker, fixed tiny path list.
- Hydra execution is live; clicking Run is the authorization assertion (sent in the request body).
- Always-on services use macOS launchd; on other OSes only the lighter app-supervised mode is offered.
- No secrets committed; `data/` (db, logs), `.venv/`, and generated plists are gitignored.

---

## 9. Deliverables

```
secscope/
  SPEC.md  PLAN.md  README.md  .gitignore
  backend/  app.py  db.py  scanner.py  toolkit.py  jobs.py  services.py  logging_util.py  requirements.txt
  frontend/ (Vite React app: src/, index.html, package.json, vite.config.js)
  data/     secscope.db  secscope.log   (gitignored)
  .venv/    (already created)
```
