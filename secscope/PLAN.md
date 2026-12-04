# SecScope — Build Plan

**Step 2 of 3 (PLAN).** Ordered, dependency-aware execution plan derived from `SPEC.md`.
Phases are sequential; items within a phase can be built together. Each phase ends with an
explicit **verify** so nothing advances on a broken foundation.

Paths are relative to `secscope/`. The CSCI 3403 tools live at `../CSCI_3403/` (same machine).

---

## Phase 0 — Scaffolding & config
1. Create tree: `backend/`, `frontend/`, `data/` (gitignored), `.gitignore`.
2. `.gitignore`: `.venv/`, `data/`, `frontend/node_modules/`, `frontend/dist/`,
   `__pycache__/`, `*.plist`, `.DS_Store`.
3. `backend/config.py` — resolve absolute paths: `CSCI_DIR=../CSCI_3403`, `DATA_DIR=./data`,
   `DB_PATH`, `LOG_PATH`; collector/listener ports (8000 / 8080); ngrok API `127.0.0.1:4040`.
4. `backend/requirements.txt` — flask, flask-cors, requests, cryptography (freeze from venv).
5. Confirm `.venv` has flask-cors (install if missing).

**Verify:** `secscope/.venv/bin/python -c "import flask, flask_cors, requests, cryptography"`.

## Phase 1 — Data + logging foundation (everything depends on this)
6. `backend/db.py` — `sqlite3` connect helper (per-thread, `check_same_thread=False`,
   `Row` factory, WAL mode); `init_db()` creating tables `scans`, `findings`, `tool_runs`,
   `jobs`, `logs` exactly per SPEC §5; small insert/query helpers.
7. `backend/logging_util.py` — `log(level, message, *, scan_id=None, tool_run_id=None,
   job_id=None)` → writes a `logs` row **and** appends to `data/secscope.log`; a
   `run_logger(**ctx)` convenience that binds context. Thread-safe (lock around the file).
8. `backend/app.py` (skeleton) — Flask app, CORS for the Vite origin, `init_db()` on startup,
   `GET /api/health`, and `GET /api/logs?since=&scan_id=&tool_run_id=&job_id=` returning rows
   after an autoincrement cursor (the polling source for the live console).

**Verify:** run `app.py`; `curl /api/health` → ok; `curl /api/logs` → `[]`; `data/secscope.db`
and `secscope.log` created; `sqlite3 .schema` shows all five tables.

## Phase 2 — Toolkit wrapper (CSCI 3403 crypto/hash, no network, no subprocess)
9. `backend/toolkit.py` — prepend `../CSCI_3403` to `sys.path`; import `aes_gcm`, `rsa`,
   `text_bytes_base64`, `some_bytes`. Wrap as pure functions:
   - AES-GCM encrypt/decrypt, RSA-OAEP encrypt/decrypt (private key read from `../CSCI_3403/private.pem`),
   - HMAC-SHA256 and SHA-256 (reimplemented with same stdlib calls as the class scripts),
   - text/bytes/base64 conversions, random key/nonce (`some_bytes`),
   - keypair generation → write to `data/` (never overwrite the class pems),
   - hybrid send/receive (compose `rsa` + `aes_gcm` like `send_message.py`/`receive_message.py`).
   - `hash_identify(h)` → (name, hashcat mode) table; `password_check(pw)` → wordlist hit /
     rule-reachable (apply `carol.rule` mutations) / entropy estimate, reading
     `../CSCI_3403/common_passwords.txt` + `carol.rule`.
10. Wire crypto/hash/password endpoints in `app.py`: `POST /api/crypto/<op>`,
    `POST /api/hash/identify`, `POST /api/password/check`. Each writes a `tool_runs` row
    (input/output/status/duration) and verbose `logs`.

**Verify:** round-trip script via curl — AES-GCM encrypt→decrypt returns original; RSA encrypt
with `public.pem`→decrypt with `private.pem`; SHA-256 of "abc" matches known digest;
`hash_identify("$6$...")` → sha512crypt/1800; a `tool_runs` row exists per call.

## Phase 3 — Website scanner (the centerpiece)
11. `backend/scanner.py` — `scan(url, mode, authorized)`:
    - normalize URL, follow redirects (record chain), capture TLS cert summary (issuer/expiry)
      via `ssl`/`socket` for https.
    - **passive** checks: security headers, cookie flags, server/X-Powered-By banners,
      forms (password-over-http, missing CSRF, sensitive GET), third-party scripts, mixed content,
      heuristic DOM-sink grep (`innerHTML`/`document.write`/`eval(`/`location`).
    - **active** (only if `authorized`): reflected-XSS benign-marker probe (inert), fixed
      common-paths GET list (`robots.txt`, `/.git/HEAD`, `/.env`, `/admin`,
      `/.well-known/security.txt`) — status codes only.
    - each check → finding `{severity, category, title, detail, evidence, tool_ref}` where
      `tool_ref` names the lab panel (e.g. cookie-no-httponly → `exfil`).
    - score + letter grade; persist `scans` + `findings`; log every request/response.
12. Endpoints: `POST /api/scan` (refuse active without `authorized`, log refusal),
    `GET /api/scan/<id>`, `GET /api/history`.

**Verify:** scan `https://example.com` (passive) → persisted scan + findings + grade, logs
populated; active scan without `authorized` → 400 + logged refusal; `GET /api/history` lists it.

## Phase 4 — Job/process manager (foundation for all long-lived tools)
13. `backend/jobs.py` — registry `JOBS: {id: Popen}` + `jobs` table. `start(kind, cmd, meta,
    cwd)` → `Popen(start_new_session=True, stdout=PIPE, stderr=STDOUT, text=True)`, insert row
    with PID, spawn daemon reader thread → `logs(job_id=...)`; on exit set status/ended_at.
    `stop(id)` → `SIGTERM` group, then `SIGKILL`. `status(id)`/`list()` re-check PID liveness
    (`os.kill(pid,0)`). `reap()` on startup re-adopts alive jobs, marks dead ones `exited`.
14. Endpoints: `GET /api/jobs`, `POST /api/jobs/<id>/stop`, `GET /api/jobs/<id>/logs?since=`.
    Call `reap()` in app startup.

**Verify:** start a throwaway job (`sleep 30` / a counter script) → appears in `/api/jobs` as
running with a PID, its output streams into `/api/jobs/<id>/logs`, `stop` moves it to `stopped`;
restart Flask → `reap()` re-adopts or marks exited correctly.

## Phase 5 — Credential Lab: live hydra (depends on Phase 4)
15. In `app.py`: `POST /api/cred/hydra/plan` builds the argv from `{target, service, userlist,
    passlist}` (defaults mirror `hydra_brute_force.sh`) and returns it without executing.
16. `POST /api/cred/hydra/run` — **require `authorized`**; launch via `jobs.start("hydra", argv,
    cwd=CSCI_DIR)` with `-o data/hydra_<job>.out`; parse found creds into `jobs.meta` as they
    appear; return `job_id`. `POST /api/cred/hydra/resume` relaunches `hydra -R` against
    `../CSCI_3403/hydra.restore`.

**Verify:** `plan` returns the expected command; `run` without `authorized` → 400 + logged
refusal; `run` against an authorized localhost SSH (or the class example target if reachable)
starts a job, streams hydra progress to logs, `stop` kills it, `resume` continues from restore.

## Phase 6 — Exfil Lab + always-on services (depends on Phase 4)
17. `backend/services.py` — render LaunchAgent plist (`KeepAlive`,`RunAtLoad`, venv python +
    `../CSCI_3403/collector.py`|`listener.py`, logs → `data/<svc>.log`) to
    `~/Library/LaunchAgents/edu.csci3403.<svc>.plist`; control via `launchctl bootstrap/bootout`
    (fallback `load -w`/`unload`); `state(svc)` parses `launchctl print`/`list`.
18. Endpoints: `POST /api/exfil/collector/start|stop` and `/listener/start|stop` with
    `{supervised: app|launchd}` (app→`jobs.start`, launchd→`services`); `GET /api/exfil/loot?since=`
    tails `../CSCI_3403/loot.log`; `POST /api/exfil/ngrok/start|stop` (job-managed, read public URL
    from `127.0.0.1:4040/api/tunnels`); `GET/POST /api/exfil/payload` builds the XSS/cookie-exfil
    snippet pointing at the collector/ngrok URL. launchd install requires `authorized`.

**Verify:** start collector (app mode) → job running on :8000, a test GET to it appends to
`loot.log` and streams to `/api/exfil/loot`; launchd mode installs the plist and
`launchctl print` shows it; `stop`/uninstall cleans up; ngrok start returns a public URL (if
ngrok is authed); payload builder emits a snippet containing that URL.

## Phase 7 — Recon (pcap)
19. `backend/pcap.py` — stdlib parser for **classic pcap and pcapng**; strips Ethernet /
    Linux-cooked (SLL/SLL2) frames → IPv4 → TCP/UDP; extracts per-packet records (ts, IPs,
    ports, TCP flags, payload) and reassembles conversations.
20. Endpoints: `GET /api/recon/captures`, `POST /api/recon/upload` (multipart, 50 MiB cap,
    cached by SHA), `POST /api/recon/pcap {capture_id}` (summary + conversation list),
    `POST /api/recon/stream {capture_id, stream_id}` (Follow-Stream: reassembled bytes,
    ASCII conversation + per-direction hexdumps). Frontend Recon tab: upload / capture
    selector / stream table / Wireshark-style follow viewer.

**Verify:** bundled pcap returns non-zero packet/host/stream counts; an uploaded Ethernet HTTP
pcap reassembles readable request/response via Follow-Stream; a pcapng parses correctly.

## Phase 8 — Frontend (React + Vite)
20. Scaffold Vite React app in `frontend/`; `vite.config.js` proxy `/api` → Flask (port 5050).
21. `src/api.js` — fetch helpers; `useLogPoller` hook polling `/api/logs?since=` (and per-job
    variants) into a shared store.
22. Layout: top bar (URL, mode toggle, Authorized checkbox, Run) + tab nav + **persistent live
    log console** (bottom, color-coded by level, auto-scroll, filter by scan/job).
23. Tabs: **Scanner** (grade dial, findings grouped by severity, each with "Open in <Lab>",
    raw HTTP pane), **Crypto Lab**, **Hash/Password Lab**, **Credential Lab** (hydra builder +
    run/stop/resume + live output), **Exfil Lab** (service cards w/ launchd state, ngrok URL,
    loot viewer, payload builder), **Recon**, **Jobs** (process table + stop + drill-down),
    **History** (past scans/tool_runs/jobs; row click reloads full saved report + logs).

**Verify:** `vite dev` + Flask up; run a passive scan from the UI → grade + findings render,
console streams logs live; switch tabs and exercise one action per lab; History reloads a past
scan; Jobs shows and stops a running job.

## Phase 9 — Docs, polish, commit
24. `README.md` — prerequisites, `pip install -r requirements.txt`, how to run backend
    (`.venv/bin/flask --app backend/app run -p 5050`) and frontend (`npm i && npm run dev`),
    the authorization/ethics notice, and the always-on launchd notes.
25. End-to-end smoke pass against the verifies above; fix gaps.
26. On a branch (not `main`): commit `secscope/` with `data/`, `.venv/`, `node_modules/`
    gitignored. (Only if you ask me to commit.)

---

## Dependency order (summary)
`0 → 1 → {2, 3} → 4 → {5, 6} → 7 → 8 → 9`
(Phase 1 gates everything; 2 and 3 are independent; 4 gates 5 and 6; frontend last.)

## Post-build amendments (keep this updated as scope changes)
- **2026-12-03 — Active scan runs a local-network ping sweep (host discovery).** In active
  (authorized) mode the scan now auto-detects this machine's non-loopback IPv4 /24s
  (`_local_subnets` via ifconfig/ip) and concurrently ping-sweeps x.y.z.1-254 on each
  (`_ping_sweep`, 64 workers, platform-aware ping timeout: macOS `-t 1`, Linux `-W 1`), reverse-DNS
  resolving responders. Equivalent to the `for i in {1..254}; do ping -c1 -W1 ...; done` sweep but
  across every local subnet. Results go to `summary.network_scan {subnets, hosts}`, an info
  finding (tool_ref recon), and a new "Local network hosts" table in the Scanner panel. Only runs
  active+authorized. Verified against the live LAN. Touched: `backend/scanner.py`,
  `panels/ScannerPanel.jsx`.
- **2026-12-03 — Ping sweep: private-only + mask-aware interface selection.** `_local_subnets` now
  parses the CIDR prefix length (ifconfig hex/dotted netmask or `ip addr` /NN), sweeps only RFC1918
  private subnets (`_is_private`), and explicitly skips public interfaces (so a box with a public IP
  like a DO droplet's 165.227.x/32 never has its public /24 scanned) and /31–/32 point-to-point
  addresses. Sweep stays bounded to each interface's local /24 so a /16 isn't 65k pings. Added
  `_is_private`/`_mask_to_prefix`. Touched: `backend/scanner.py`.
- **2026-12-03 — Postgres probe when the clicked port is PostgreSQL.** New `POST /api/recon/pg-probe`
  bridges the jump host with an ephemeral forward (factored `_bridge_forward`, reused by ssh-exec
  logic) to `<ip>:5432`, then runs a fixed set of **read-only** enumeration queries via a local
  `psql` (`_psql_path` finds it / hints `brew install libpq`): version, current/session user + db,
  bound address, `pg_roles` (super/createrole/createdb/login), databases, extensions,
  `pg_foreign_server` (FDW = possible further hops), and `pg_stat_activity` client_addrs. Jump pw via
  SSHPASS env, DB pw via PGPASSWORD env — neither in argv/logs/DB; forward torn down in `finally`.
  TunnelBuilder shows a "PostgreSQL" probe block only for service postgresql/port 5432, rendered by a
  new `PgResults` component. Discovery only — no write/privesc queries. Touched:
  `backend/routes_recon.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — pg-probe runs psql ON THE JUMP HOST (no local client needed).** The backend had no
  psql/libpq and no Python pg driver, so rewrote pg-probe to `sshpass -e ssh <jump> sh -s` with the
  psql script fed on ssh stdin (heredoc): DB password lives only in the encrypted channel + the
  remote psql env (PGPASSWORD) — never in any local/remote argv or logs; jump pw via SSHPASS env.
  Output parsed by `@@section` markers; clear errors for psql-missing / auth-failed / connect-refused
  on the jump side. Dropped the now-unused `_psql_path` and `_bridge_forward` helpers. Touched:
  `backend/routes_recon.py`.
- **2026-12-03 — Local ping sweep scoped to eth1 (the internal leg).** With several private
  interfaces on the box the active-scan ping sweep was hitting ~1000 addresses across all of them.
  `parse_subnets_from_text` now tags each subnet with its interface name (handles both `ip addr`
  `N: ethX@if..:` and ifconfig/macOS `enX:` headers), and `_local_subnets` prefers the `eth1` subnet
  only (constant `_SWEEP_IFACE`), falling back to all private subnets when there's no eth1 (e.g. on a
  Mac, en0). Pivot auto-detect still returns every private subnet. Touched: `backend/scanner.py`.
- **2026-12-03 — Pivot nmap is OOM-safe (two-phase discovery → service scan).** A single heavy
  `-sV` across whole /24s was getting OOM-killed on the jump host ("1384 Killed nmap..."). Reworked the
  remote command: phase 1 is light host discovery (`nmap -sn -n -PE -PS22,23,80,443,3389,5432,8000,8080`)
  piped through awk to the live hosts; phase 2 runs `-sV --top-ports 100` only on those, with
  `--max-hostgroup 16` to cap peak memory. Added clear errors for no-live-hosts (exit 7) and
  OOM/killed. Touched: `backend/routes_recon.py`.
- **2026-12-03 — Reverted pivot auto-detect; back to a typed internal target.** The jump-host
  interface auto-detection (Detect button + blank=auto-detect) kept timing out and was removed:
  dropped `/api/recon/pivot-ifaces`, `_detect_jump_subnets`, the Detect UI, detect state and the
  auto-detected pill. `pivot-nmap` again defaults the targets field to `172.24.2.0/24` (still accepts
  several space/comma-separated targets, still two-phase OOM-safe). `scanner.parse_subnets_from_text`
  stays (used by the local eth1-scoped ping sweep). Touched: `backend/routes_recon.py`,
  `panels/ScannerPanel.jsx`. Supersedes the auto-detect entry below.
- **2026-12-03 — Pivot scan auto-detects the correct internal targets from the jump host.**
  Interface detection timeout raised 20s→60s (ConnectTimeout 10s→20s) and pubkey/GSSAPI auth
  disabled so the password login isn't delayed, fixing "interface detection timed out".
 The
  pivot scan no longer hard-codes 172.24.2.0/24. Factored `scanner.parse_subnets_from_text()` (mask-
  aware RFC1918 parser, skips loopback/public/p2p, bounds >/24 to the local /24) out of
  `_local_subnets`. New `POST /api/recon/pivot-ifaces` reads the jump host's `ip addr`/`ifconfig` over
  SSH and returns its private subnets as CIDRs; `pivot-nmap` now accepts multiple space/comma targets
  and, when the field is blank, auto-detects them from those interfaces (response carries `detected` +
  `target_list`). UI: targets field defaults blank with a "Detect" button; results show an
  "auto-detected" pill. e.g. eth1 172.18.1.59/16 → 172.18.1.0/24, eth2 /28 kept. Touched:
  `backend/scanner.py`, `backend/routes_recon.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Pivot packet capture (tcpdump on jump host) → Recon, cross-tab.** New
  `POST /api/recon/pivot-capture` runs `timeout <dur> tcpdump -i any -s 0 -U -w - host <ip> and port
  <port>` on the jump host (BPF built from validated ip/port only), streams the pcap back over SSH
  stdout (binary) into the Recon uploads dir — no file left on the jump host; jump pw via SSHPASS env.
  Detects tcpdump-missing / no-capture-privileges / empty-capture. Clicking any pivot port now shows a
  "📡 Capture traffic" block (duration + Capture pcap; flags telnet as plaintext). On success,
  "Analyze in Recon →" calls `nav('recon', {captureId})`; App threads it as `incomingCapture` and
  ReconPanel auto-selects + analyzes it (cross-tab). Touched: `backend/routes_recon.py`, `App.jsx`,
  `panels/ScannerPanel.jsx`, `panels/ReconPanel.jsx`.
- **2026-12-03 — pg-probe dumps table rows (not roles).** Dropped the roles query/display. Added a
  phase C that, for every discovered table (across all DBs, up to 100 tables), runs
  `SELECT row_to_json(_r) FROM "schema"."table" _r LIMIT 200` (row_to_json → no delimiter-collision
  issues, works on PG 9.6+); identifiers double-quote-escaped, `\echo @@T:` markers delimit tables.
  Response adds `table_data` (per-table rows as JSON objects + truncated flag); frontend `DataTable`
  renders each as a real table (union of keys as columns). So e.g. `public.users` shows its actual
  rows. Touched: `backend/routes_recon.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — pg-probe lists tables across ALL databases (\dt everywhere).** First attempt listed
  only the connected DB's tables (empty when `users` lived in another DB). Rewrote as two phases: a
  `run_remote(db, script)` helper runs phase A (general enum) then phase B iterates every non-template
  database with `\c <db>` and a `pg_tables` query tagged with `current_database()`, so rows are
  attributed to their real DB even if a `\c` is denied (deduped). Response adds `tables_by_db`;
  `PgResults` renders a schema/table/owner table grouped per database with a total count. Touched:
  `backend/routes_recon.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Second-hop SSH to a device when the clicked port is SSH.** New
  `POST /api/recon/ssh-exec` bridges the jump host with an ephemeral local forward to `<ip>:<port>`
  (jump password via SSHPASS env), then runs a command on the device as `<username>` over that
  forward (device password via SSHPASS env on its own process) — two single-password hops, neither
  password in argv/logs/DB; forward is torn down in `finally`. Returns rc/stdout/stderr + a
  ready-to-paste `ssh -J` interactive one-liner. The TunnelBuilder now detects SSH (service ssh or
  port 22) and shows an "SSH login" block (device username/password/command → Connect & run) only
  then. Guards: `_USER_RE`, IPv4, port, both passwords. Touched: `backend/routes_recon.py`,
  `panels/ScannerPanel.jsx`.
- **2026-12-03 — (Reverted) Screenshot-a-tunnel feature.** Added then rolled back a
  `POST /api/recon/screenshot` headless-Chrome preview per user request; removed the endpoint,
  `_chrome_path`/`_PATH_RE`, the base64/tempfile/time imports, and the "Screenshot" button/image in
  the tunnel rows. Net: no change. Touched: `backend/routes_recon.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Moved scan controls into the Scanner tab; pivot scan now lives there too.** The
  target URL input, Passive/Active mode select, Scan button and the active-mode warning moved out of
  the global top bar into a "Target" card at the top of the Scanner tab (top bar now shows just the
  brand). ScannerPanel owns url/mode/scan state and calls `/scan` directly (removed the App-level
  `runSignal`/`triggerScan` plumbing). The SSH pivot scan + tunnel builder (`PivotScan`,
  `TunnelBuilder`) moved from the Recon tab into the Scanner tab, below the website-scan results;
  Recon is back to pcap-only. Touched: `App.jsx`, `panels/ScannerPanel.jsx`, `panels/ReconPanel.jsx`.
- **2026-12-03 — Silence SSH UpdateHostKeys "bad signature" warning on pivots.** Added
  `-o UpdateHostKeys=no` to the pivot-nmap and pivot-forward ssh commands so OpenSSH's host-key
  rotation extension (which was emitting `client_global_hostkeys_prove_confirm: server gave bad
  signature for RSA key 0`) is disabled — common/benign with load-balanced or quirky SSH servers.
  Touched: `backend/routes_recon.py`.
- **2026-12-03 — Pivot tunnels persist across tab switches + log visibility.** PivotNmap now
  reattaches to still-running `ssh-fwd` jobs on mount (and polls `/api/jobs` every 4s, parsing
  meta_json), so the Active tunnels list survives leaving/returning to the Recon tab. Starting a
  tunnel calls `setFocusJob(job_id)` and each tunnel row has a "Logs" button that points the live
  console at that job; `service` is stored in the job meta so reattached tunnels still render their
  http/https link. `ReconPanel` threads `setFocusJob`. Touched: `backend/routes_recon.py`,
  `panels/ReconPanel.jsx`.
- **2026-12-03 — Click a pivot-scan port to open an SSH tunnel (-L / -R).** New
  `POST /api/recon/pivot-forward` starts `ssh -N -L|-R <bind>:<ip>:<port> <jump>` as a tracked
  `ssh-fwd` job (password via SSHPASS env; ExitOnForwardFailure + ServerAliveInterval; inputs guarded
  by `_IPV4_RE`/`_valid_port`). In the Recon pivot results, port rows are now clickable → a
  TunnelBuilder offering Local (-L, reach at localhost:<port>, http/https link) and Remote (-R, with
  a side-resolution caveat). Active tunnels list with Stop (→ /jobs/<id>/stop) and an "open in Jobs"
  link; `ReconPanel` now threads `nav`. Touched: `backend/routes_recon.py`, `panels/ReconPanel.jsx`.
- **2026-12-03 — SSH pivot nmap (run nmap from inside a jump host).** New
  `POST /api/recon/pivot-nmap` SSHes into a jump host and runs `nmap -sV --top-ports 100 -T4 -oX -`
  over an internal range reachable only from there (e.g. labs.csci3403.com → 172.24.2.0/24). Uses
  `sshpass -e` with the password in the `SSHPASS` env var — never in argv, logs, or DB. Inputs are
  charset-guarded (`_SSH_TARGET_RE`, `_NMAP_TARGET_RE`) to prevent shell injection in the remote
  command; synchronous (360s timeout) with clean stdout XML parsed by the refactored shared
  `scanner.parse_nmap_xml`. Surfaces SSH-auth / nmap-missing errors clearly. New "SSH pivot scan"
  card in the Recon tab (prefilled dhpr4013@labs.csci3403.com / 172.24.2.0/24) showing per-host
  ports/services. Refactored `_nmap_services` onto the shared parser. Touched: `backend/scanner.py`,
  `backend/routes_recon.py`, `panels/ReconPanel.jsx`.
- **2026-12-03 — Active scan runs nmap -sV on discovered hosts (ports + services).** After the
  ping sweep, `_nmap_services` runs `nmap -sV --top-ports 100 -T4 --host-timeout 60s -oX -` over the
  live hosts, parses the XML for open ports → {port, proto, service, product, version}, logs each to
  the console, stores them in `summary.network_scan.services`, and adds a port-scan finding. New
  "Open ports & services" table per host in the Scanner panel. Degrades gracefully if nmap isn't on
  PATH (warns, skips) — needs `brew install nmap`. Verified XML parsing; nmap not installed on the
  dev box. Touched: `backend/scanner.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Sweep uses ipaddress for the real host range; logs min/max.** `_local_subnets`
  now returns normalized CIDRs; `_ping_sweep` builds targets from `ipaddress.ip_network(...).hosts()`
  (correct usable range for any prefix, e.g. /25 → .1–.126, not a hardcoded 1–254) and logs each
  subnet's min–max and count (`sweep 172.24.2.0/24: 172.24.2.1 – 172.24.2.254 (254 usable hosts)`).
  `summary.network_scan.subnets` is now `{cidr, min, max, count}` objects, shown in the panel as
  `cidr [min–max]` and in the finding evidence. Touched: `backend/scanner.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Provider detection: origin IP owner wins over the CDN edge.** Fixed a Render site
  behind Cloudflare showing as "Cloudflare". Now `_identify_provider` prefers the resolved IP's owner
  (RDAP registrant / reverse-DNS PTR) over the HTTP `Server`/edge header, falls back to the raw RDAP
  org or PTR registrable domain for providers not in `_PROVIDER_SIGNS` (added render/railway/fly/
  vultr/scaleway), adds a reverse-DNS lookup, and reports the fronting CDN as `fronted_by`. Display
  shows e.g. "☁ Render (via Cloudflare)" and a ptr line. Verified 216.24.57.1→Render (via Cloudflare),
  example.com→Cloudflare, github.com→GitHub Pages. Touched: `backend/scanner.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Scanner identifies and displays the cloud/hosting provider.** New
  `_identify_provider()` combines HTTP header fingerprints (`_edge_from_headers`: CF-Ray/cloudflare,
  x-amz-cf-id, x-azure-ref, Fastly via/x-served-by, Vercel, Netlify, GitHub, Fly.io, Google, Akamai…)
  for the serving edge/CDN with an RDAP lookup on the IP (`_rdap_network` via rdap.org, 6s timeout)
  for the hosting network/org, mapped to canonical names (`_PROVIDER_SIGNS`). Added to the summary as
  `provider {name, edge, hosting, network, org}`; shown as a ☁ pill in the header and a
  provider/edge/origin/net line in the scorecard. Verified example.com→Cloudflare, github.com→GitHub
  Pages. Touched: `backend/scanner.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Website scanner resolves and displays the target IP.** `scanner.scan()` now does a
  `getaddrinfo` on the final hostname after the fetch and adds `host`, `ip` and `ips` (all resolved
  addresses) to the summary, logging the resolution. The Scanner panel shows the primary IP as a pill
  in the header subtitle (with `+N` when multiple) and the full `host → ips` line in the scorecard.
  Touched: `backend/scanner.py`, `panels/ScannerPanel.jsx`.
- **2026-12-03 — Crypto Lab: auto-seeded keys + explainer + richer box descriptions.** On first load
  the tab generates one RSA keypair (2048), an AES key+nonce, and a random HMAC key (cached at module
  scope, reused across tab visits) and prefills the matching boxes so everything round-trips out of
  the box: AES-Encrypt/Decrypt share the key+nonce, RSA-Encrypt gets the public key / RSA-Decrypt the
  private, Hybrid-Send the public / Hybrid-Receive the private (added a private_pem field to
  hybrid-receive), HMAC the random key. Added a "How these fit together" explainer card and expanded
  every box's sub-description to spell out the connections (which output feeds which box). Verified
  AES, RSA and hybrid round-trips with the seeded keys. Touched: `panels/CryptoPanel.jsx` (frontend
  only; uses existing endpoints).
- **2026-12-03 — Removed the collector supervision (advanced) card from Exfil Lab.** Dropped the
  launchd/app `ServiceCard` from the UI; the Exfil tab is now Tunnel (one button) + XSS builder +
  SQLi builder + loot.log. Backend `/api/exfil/collector/*` + launchd endpoints remain for API use.
  Touched: `panels/ExfilPanel.jsx`.
- **2026-12-03 — Exfil Lab: more XSS techniques, SQLi builder, one-button collector+tunnel.**
  XSS payload builder expanded from 3 to 10 techniques (cookie via fetch/img/script/Image, current-page
  DOM POST, innerHTML→Image, another page's DOM via fetch(path), double-trouble cookie+DOM+self-remove,
  alert(1) PoC, javascript: href) — all ngrok-safe with the `ngrok-skip-browser-warning` header; the
  `dom_other_page` kind takes a target path. New SQLi builder (`POST /api/exfil/sqli`): auth-bypass,
  UNION probe/marked/DB-enum (column-count param), error/boolean/time-blind, stacked (flagged
  destructive). New combined `POST /api/exfil/launch` (collector app-mode + ngrok in one),
  `POST /api/exfil/shutdown`, and `GET /api/exfil/status`; the Exfil tab's main control is now one
  "Start collector + tunnel" button that surfaces the public URL (fed as the payload builder default),
  with the launchd/app collector supervision kept as an advanced card. Touched:
  `backend/routes_exfil.py`, `panels/ExfilPanel.jsx`.
- **2026-12-03 — Fix blank Algorithm box (derive -m/-a from the command).** The result endpoint now
  parses `-m`/`-a` from the stored hashcat argv (`_flag_from_cmd`) instead of relying on job meta, so
  jobs created before the meta field (or reattached-to) report their algorithm correctly (e.g. a
  `$6$` job → sha512crypt, -m 1800). Frontend also hides the Algorithm box when the mode is blank.
  Touched: `backend/routes_crack.py`, `panels/HashPanel.jsx`.
- **2026-12-03 — Tabs show the most recent job (even finished) + trimmed History.** Added
  `jobs.latest_of(kind)` and `GET /api/jobs/latest/<kind>` (most recent job of a kind, any status,
  with command_str). Hash and Credential tabs now reattach to the latest job on mount instead of
  only a running one, so finished results persist across tab switches/reloads; CredPanel also polls
  `/cred/hydra/result/<id>` and shows a "Found credentials" box. History tab now shows only Scans —
  removed the Tool runs and Jobs tables (backend `/api/history` still returns them). Touched:
  `backend/jobs.py`, `backend/routes_jobs.py`, `panels/HashPanel.jsx`, `panels/CredPanel.jsx`,
  `panels/HistoryPanel.jsx`.
- **2026-12-03 — Hash Lab rules default is now "none".** Changed the hashcat runner's Rules
  dropdown default from `carol` to `none` (`src/panels/HashPanel.jsx`).
- **2026-12-03 — Hash Lab shows algorithm info with results.** Added `HASHCAT_MODES` +
  `algorithm_info(mode)` in `routes_crack.py`; the run response and `result` endpoint now return
  `{algorithm: {hashcat_mode, name, description}, attack_mode}` (hash type stored in job meta). The
  Hash tab renders an "Algorithm" box (name, `-m` mode, one-line description, attack mode) above the
  Cracked box, and the Cracked box now distinguishes "cracking…" vs "not cracked (exhausted)".
  Touched: `backend/routes_crack.py`, `panels/HashPanel.jsx`.
- **2026-12-03 — One job per kind + tabs reattach to the ongoing job.** Backend now enforces a
  single running job per kind: `jobs.running_of(kind)` (find_running + derived `command_str`); the
  hydra `run`/`resume` and hashcat `run` routes return `{already_running, job_id, command_str}` (200)
  instead of starting a second. New `GET /api/jobs/current/<kind>`. Frontend: Hash and Credential
  tabs query their kind on mount and reattach to the in-progress job (showing command + live
  status/results), and disable Run/Resume while one runs (Stop shown instead). Collector/ngrok
  already single-instanced. Touched: `backend/jobs.py`, `backend/routes_jobs.py`,
  `backend/routes_cred.py`, `backend/routes_crack.py`, `panels/HashPanel.jsx`, `panels/CredPanel.jsx`.
- **2026-12-03 — Hash Lab simplified to the cracker only.** Removed the sample-hash dropdown and the
  "Identify hash" + "Password strength" Runner cards. The tab is now solely the live hashcat runner,
  driven by the pasted hash (Run errors if the box is empty). `toolkit.hash_identify`/`password_check`
  and their `/api/hash/identify`+`/api/password/check` endpoints remain available (just no longer in
  the UI). Touched: `panels/HashPanel.jsx`.
- **2026-12-03 — Hash Lab: removed the hash-file upload option.** The hashcat runner's hash target
  is now just the paste-hash textarea (precedence) or the sample dropdown; the "Upload hash file"
  control and its state were removed from the UI (backend still accepts `hashfile` for API use).
  Touched: `panels/HashPanel.jsx`.
- **2026-12-03 — Hash Lab: paste-a-hash input.** The hashcat runner now accepts a typed
  `hash_text` (textarea, one per line); the backend writes it to `data/hashes/typed_<sha>.hash`
  behind the scenes and cracks that file. Precedence: typed hash → uploaded file → named sample
  (sample/upload disable while text is present). Verified: pasting carol's `$6$…` cracks to
  `c0mputer!`. Touched: `backend/routes_crack.py`, `panels/HashPanel.jsx`.
- **2026-12-03 — Hash Lab: live hashcat runs (replaced the static reference box).** Added a real,
  job-managed hashcat runner in the Hash/Password Lab. New `backend/routes_crack.py` with
  `GET /api/crack/samples`, `POST /api/crack/hashcat/run` (sample or uploaded hash file; attack mode
  0 wordlist / 3 mask; `-m` hash-type default 1800; wordlist default common_passwords.txt; rules
  = none / class carol.rule / uploaded; `--potfile-disable`, `-o` outfile), and
  `GET /api/crack/hashcat/result/<job_id>` (reads cracked hash:plain from the outfile). Output
  streams to the console (level=hashcat); the panel auto-polls results. Registered in `app.py`.
  Verified end-to-end: `-a 0 -m 1800 carol.txt common_passwords.txt -r carol.rule` cracks carol.
  (This fulfills the originally-planned `/api/crack/hashcat` from SPEC §6.) Touched:
  `backend/routes_crack.py`, `backend/app.py`, `panels/HashPanel.jsx`.
- **2026-12-03 — Default username list + removed Build command button.** Credential Lab now
  defaults hydra's `-L` to `~/Downloads/top-usernames-shortlist.txt` (new `config.COMMON_USERNAMES`,
  env-overridable) when no single username and no uploaded list are given — mirroring the password
  default; a single `-l` username still wins. Removed the "Build command" button (and the now-unused
  `plan` state); the actual command is shown after Run via the job's `command_str`. The
  `/api/cred/hydra/plan` endpoint stays for API use. Touched: `backend/config.py`,
  `backend/routes_cred.py`, `panels/CredPanel.jsx`.
- **2026-12-03 — Crypto/Hash Lab result formatting.** Replaced the raw JSON `<pre>` output
  (`Out` in `src/ui.jsx`, used by the `Runner`) with labeled result boxes: each key renders as a
  titled card with its value in a mono box and a per-field **copy** button; nested objects/arrays
  render recursively. Added `.resbox*`/`.copybtn` styles. Benefits Crypto Lab and Hash/Password Lab.
  Touched: `src/ui.jsx`, `src/styles.css`.
- **2026-12-03 — Removed the cookie listener from the app.** Dropped `listener.py` integration
  from SecScope (the class file itself is untouched). Removed the Exfil Lab listener ServiceCard and
  `listener` from the backend service maps (`routes_exfil.SCRIPTS/PORTS`, `services.SERVICES`) and
  `config.py` (`LISTENER_SCRIPT/PORT`); `/api/exfil/listener/*` now 404s. Collector + ngrok +
  payload builder + loot viewer unchanged. Touched: `panels/ExfilPanel.jsx`, `panels/JobsPanel.jsx`,
  `styles.css`, `backend/routes_exfil.py`, `backend/services.py`, `backend/config.py` (+ comments).
- **2026-12-03 — Credential Lab service dropdown.** Replaced the free-text Service field with a
  dropdown of all 61 services the installed hydra supports (from `hydra` usage output, with the
  `[s]`/`{get|post|head}`/`-form` notations expanded into concrete tokens), `ssh` default. All
  tokens pass the backend `^[a-z0-9-]+$` validator. Touched: `panels/CredPanel.jsx`.
- **2026-12-03 — Credential Lab list uploads (-P and -L).** Replaced the free-text "Password list
  path" field with an upload control, then added a matching **username list** upload. New endpoint
  `POST /api/cred/wordlist` (multipart, 50 MiB cap, cached by SHA to `data/wordlists/`) returns the
  server-side path + entry count; the frontend passes the password list as hydra `-P` and the
  username list as `-L` (used when the single `-l` username is blank). Blank passlist still defaults
  to the class `common_passwords.txt`. Touched: `backend/routes_cred.py`, `panels/CredPanel.jsx`.
- **2026-12-03 — Removed the "Authorized" checkbox; Active = authorized pentest.** The top-bar
  checkbox is gone. Selecting **Active** scan mode is now itself the authorization assertion (the
  frontend sends `authorized:true` for active scans) and a red warning bar explains this while
  Active is selected. The same checkbox had gated hydra and launchd installs; those now treat the
  explicit action (hydra **Run**/**Resume**, service **Install**) as the assertion. Backend
  endpoints still accept/require the `authorized` flag as an API-level safety net (unchanged).
  Touched: `src/App.jsx`, `src/styles.css` (new `.authbar`, removed `.chk`),
  `panels/{Scanner,Cred,Exfil}Panel.jsx`.
- **2026-12-03 — Log console duplicate-key fix.** `useLogs` (frontend `src/api.js`) could fire a
  second `/api/logs` poll before the first returned (e.g. when the backend reconnects), appending
  the same rows twice and triggering React "duplicate key" warnings. Added an in-flight guard so
  ticks can't overlap, plus id-based dedupe when appending and a max-id cursor advance.
- **2026-12-03 — Recon upload + Follow Stream.** Phase 7 expanded from a static summary of the
  bundled pcap to: pcap **and pcapng** parsing (new `backend/pcap.py`), file **upload**, a
  conversation/stream list, and a Wireshark-style **Follow-Stream** viewer (reassembled raw bytes,
  ASCII + per-direction hexdumps). Fixed an inverted pcapng byte-order-magic check found during
  verification. New endpoints: `/api/recon/captures`, `/api/recon/upload`, `/api/recon/stream`;
  `/api/recon/pcap` now takes `{capture_id}`. Deliverables add `backend/pcap.py`.

## Risks / decisions to confirm
- **Python 3.15 + cryptography/pcap libs:** deps already import in the venv; pcap parsing uses
  stdlib only to avoid a fragile wheel.
- **launchd is macOS-only:** non-mac falls back to app-supervised mode (documented).
- **Live hydra target:** needs a real authorized target to fully verify; otherwise verified via
  command-building + a localhost service. I will **not** aim it at a third-party site.
- **Stopping cadence:** I'll execute phases in order and can pause at any phase boundary if you
  want to review; otherwise I run through to Phase 9 and report.
