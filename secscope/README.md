# SecScope

A web application that analyzes the security / vulnerability posture of a typed-in website and
wraps the entire **CSCI 3403** toolkit (`../CSCI_3403/`) as interactive, logged lab modules.

- **Frontend:** React + Vite
- **Backend:** Python + Flask
- **Storage:** SQLite — every scan, tool run and job ("past hacks") is persisted, plus a verbose
  log stream mirrored to `data/secscope.log`.

> ⚠️ **Authorized use only.** Active scanning and the credential/exfil tools are real. Point them
> only at systems you own or are explicitly permitted to test. Choosing **Active** mode (and
> clicking Run on `hydra` / Install on an always-on service) is your assertion that this is an
> authorized pentest — those actions send live traffic and are logged.

See `SPEC.md` for the full specification and `PLAN.md` for the build plan.

---

## What it does

**Scanner (centerpiece).** Enter a URL, pick Passive or Active, press Scan. Server-side (no browser
CORS limits) it checks transport/TLS, security headers, cookie flags, info-leak banners, forms
(password-over-HTTP, missing CSRF), third-party/mixed content, DOM-XSS sinks, and — in Active mode —
a benign reflected-XSS marker and a short list of sensitive paths. It returns a letter grade and
findings; each finding links to the CSCI 3403 lab tool that would exercise it. **Passive** is a
read-only normal page load (safe anywhere); **Active** adds live probes and means you are asserting
an authorized pentest — the mode choice itself is the assertion (there is no separate checkbox).

**Labs (every tool in the folder is incorporated):**

| Tab | Tools wrapped |
|---|---|
| Crypto Lab | `aes_gcm.py`, `rsa.py` + `public.pem`/`private.pem`, `text_bytes_base64.py`, `some_bytes.py`, `key_pair_write.py`, `hmac_sha256.py`, `sha-256-digest.py`, `send_message.py`/`receive_message.py` |
| Hash / Password | hash→hashcat-mode identifier; strength vs `common_passwords.txt` + `carol.rule`; the `hashcat_attacks.sh` recipes |
| Credential Lab | **live** `hydra` (plan / run / stop / resume via `hydra.restore`) — `hydra_brute_force.sh` |
| Exfil Lab | `collector.py`, `listener.py` (app- or **launchd always-on**), `ngrok.sh` tunnel, live `loot.log` (`pageDOM.sh`), XSS payload builder |
| Recon | upload any `.pcap`/`.pcapng` (or the class `ssh_capture.pcap`); per-conversation stream list; **Follow TCP/UDP Stream** — reassembled raw bytes, ASCII conversation + per-direction hexdumps, like Wireshark |
| Jobs | every long-lived process the app launched (PID, status, stop, live logs) |
| History | all past scans / tool runs / jobs, reloadable |

The crypto is the class code itself: `backend/toolkit.py` puts `../CSCI_3403` on `sys.path` and
imports the real modules.

---

## Prerequisites

- Python 3 with the bundled venv (`secscope/.venv`) — or recreate it (below).
- Node 18+ / npm.
- On `PATH` for the relevant tabs: `hashcat`, `hydra`, `ngrok` (all optional unless you use them).
- The CSCI 3403 folder at `../CSCI_3403` (auto-detected; override with `CSCI_3403_DIR=/path`).

## Run

**Backend** (port 5050):
```bash
cd secscope
.venv/bin/python backend/app.py
# or: .venv/bin/flask --app backend/app run -p 5050
```

**Frontend** (port 5173, proxies `/api` → 5050):
```bash
cd secscope/frontend
npm install        # first time only
npm run dev
```
Open http://localhost:5173.

### Recreate the venv (if needed)
```bash
cd secscope
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
```

---

## Always-on listeners (macOS)

In the Exfil Lab, set a service's supervision to **launchd** and Install. The app writes a
LaunchAgent to `~/Library/LaunchAgents/edu.csci3403.<svc>.plist` with `KeepAlive` + `RunAtLoad`, so
the collector/listener restart on crash, at login, and after reboot — independent of Flask. Use
**Uninstall** to `bootout` and remove it. The lighter **app** mode runs it as a managed child that
stops when the Mac powers off. (launchd mode is macOS-only; elsewhere use app mode.)

## Live hydra

Credential Lab builds the command, and **Run (live)** launches it through the job manager
(`start_new_session=True`, own process group) so output streams to the console and **Stop** kills
it. **Resume** runs `hydra -R` against `../CSCI_3403/hydra.restore`. Requires the Authorized box.

---

## Layout

```
secscope/
  SPEC.md  PLAN.md  README.md  .gitignore
  backend/  app.py  config.py  db.py  logging_util.py  scanner.py  toolkit.py
            jobs.py  services.py  routes_*.py  requirements.txt
  frontend/ index.html  package.json  vite.config.js  src/{App,main,api,ui,LogConsole}.jsx  src/panels/*
  data/     secscope.db  secscope.log   (gitignored; created on first run)
  .venv/
```

## Notes

- `data/` (DB + logs + generated keys/plists) and `.venv/`, `node_modules/` are gitignored.
- The scanner never writes to or alters the CSCI 3403 class files; `key_pair_write.py`'s logic
  writes generated keys to `data/`, never over `public.pem`/`private.pem`.
