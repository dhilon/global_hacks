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
