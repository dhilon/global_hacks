"""macOS launchd supervision for the always-on exfil services.

Renders a LaunchAgent plist with KeepAlive + RunAtLoad so the collector/listener
restart on crash, at login, and after reboot — independent of Flask. On non-mac
platforms these functions report unsupported and the caller falls back to the
job-manager ('app') supervision mode.
"""
import os
import plistlib
import subprocess
import sys

import config

LAUNCH_AGENTS = os.path.expanduser("~/Library/LaunchAgents")

# svc name -> (script path, port)
SERVICES = {
    "collector": (config.COLLECTOR_SCRIPT, config.COLLECTOR_PORT),
    "listener": (config.LISTENER_SCRIPT, config.LISTENER_PORT),
}


def is_macos():
    return sys.platform == "darwin"


def label(svc):
    return f"{config.LAUNCHD_PREFIX}.{svc}"


def plist_path(svc):
    return os.path.join(LAUNCH_AGENTS, f"{label(svc)}.plist")


def _domain_target(svc):
    return f"gui/{os.getuid()}/{label(svc)}"


def render_plist(svc):
    script, _ = SERVICES[svc]
    out_log = os.path.join(config.DATA_DIR, f"{svc}.out.log")
    err_log = os.path.join(config.DATA_DIR, f"{svc}.err.log")
    data = {
        "Label": label(svc),
        "ProgramArguments": [config.VENV_PYTHON, script],
        "WorkingDirectory": config.CSCI_DIR,  # collector.py writes loot.log relative to CWD
        "KeepAlive": True,                    # relaunch if it ever exits
        "RunAtLoad": True,                    # start at login
        "StandardOutPath": out_log,
        "StandardErrorPath": err_log,
    }
    os.makedirs(LAUNCH_AGENTS, exist_ok=True)
    path = plist_path(svc)
    with open(path, "wb") as f:
        plistlib.dump(data, f)
    return path


def _run(args):
    p = subprocess.run(args, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def install(svc):
    """Write the plist and bootstrap it into launchd (start always-on)."""
    if not is_macos():
        return {"ok": False, "error": "launchd is macOS-only; use supervised='app' mode."}
    if svc not in SERVICES:
        return {"ok": False, "error": "unknown service"}
    path = render_plist(svc)
    # modern (bootstrap) with legacy fallback (load -w)
    rc, out = _run(["launchctl", "bootstrap", f"gui/{os.getuid()}", path])
    if rc != 0 and "already" not in out.lower():
        rc2, out2 = _run(["launchctl", "load", "-w", path])
        if rc2 != 0:
            return {"ok": False, "plist": path, "error": out or out2}
    return {"ok": True, "plist": path, "label": label(svc), "detail": out or "bootstrapped"}


def uninstall(svc):
    if not is_macos():
        return {"ok": False, "error": "launchd is macOS-only."}
    path = plist_path(svc)
    rc, out = _run(["launchctl", "bootout", _domain_target(svc)])
    if rc != 0:
        _run(["launchctl", "unload", "-w", path])
    if os.path.isfile(path):
        os.remove(path)
    return {"ok": True, "removed": path, "detail": out}


def state(svc):
    """Report launchd state for a service."""
    if not is_macos():
        return {"supported": False, "installed": False}
    installed = os.path.isfile(plist_path(svc))
    rc, out = _run(["launchctl", "print", _domain_target(svc)])
    running = rc == 0 and "state = running" in out
    pid = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("pid ="):
            try:
                pid = int(line.split("=")[1].strip())
            except ValueError:
                pass
    return {"supported": True, "installed": installed, "running": running,
            "pid": pid, "label": label(svc), "plist": plist_path(svc)}
