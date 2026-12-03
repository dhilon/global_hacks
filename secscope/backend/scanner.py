"""Server-side website security scanner (the SecScope centerpiece).

Passive by default. Active checks (reflected-XSS marker, common-path GETs) only
run when the caller passes authorized=True, and are non-destructive (GET only,
one inert marker, a short fixed path list).

Each check appends findings; findings carry a `tool_ref` naming the lab panel that
would exercise the issue, which is how the scan links into the rest of SecScope.
"""
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, urlencode, parse_qsl, urlunparse

import requests

SECURITY_HEADERS = {
    "content-security-policy": ("CSP", "high"),
    "strict-transport-security": ("HSTS", "high"),
    "x-frame-options": ("X-Frame-Options (clickjacking)", "medium"),
    "x-content-type-options": ("X-Content-Type-Options (MIME sniffing)", "medium"),
    "referrer-policy": ("Referrer-Policy", "low"),
    "permissions-policy": ("Permissions-Policy", "low"),
}

DOM_SINKS = [
    (r"\.innerHTML\s*=", "innerHTML assignment"),
    (r"document\.write\s*\(", "document.write()"),
    (r"\beval\s*\(", "eval()"),
    (r"\.outerHTML\s*=", "outerHTML assignment"),
    (r"location\s*=\s*", "location assignment"),
    (r"insertAdjacentHTML\s*\(", "insertAdjacentHTML()"),
    (r"setTimeout\s*\(\s*['\"]", "setTimeout with string"),
]

COMMON_PATHS = [
    "robots.txt",
    ".git/HEAD",
    ".env",
    "admin/",
    ".well-known/security.txt",
    "server-status",
]

MARKER = "secscope7x9zqmarker"
UA = "SecScope/1.0 (+CSCI3403 authorized security lab)"


class Finding:
    def __init__(self, severity, category, title, detail="", evidence="", tool_ref=None):
        self.severity = severity
        self.category = category
        self.title = title
        self.detail = detail
        self.evidence = evidence
        self.tool_ref = tool_ref

    def as_dict(self):
        return self.__dict__


SEV_WEIGHT = {"high": 25, "medium": 12, "low": 5, "info": 0}


def _grade(score):
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _normalize(url):
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    return url


def _tls_info(host, port=443, log=None):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_after = cert.get("notAfter")
        info = {
            "subject_cn": subject.get("commonName"),
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "not_after": not_after,
        }
        if log:
            log.info(f"TLS: issuer={info['issuer']} expires={not_after}")
        return info
    except Exception as e:
        if log:
            log.warn(f"TLS handshake failed: {e}")
        return {"error": str(e)}


def scan(url, mode="passive", authorized=False, log=None):
    """Return (summary_dict, [finding_dicts]). `log` is a RunLogger (scan-bound)."""
    def L(level, msg):
        if log:
            log(level, msg)

    findings = []
    url = _normalize(url)
    parsed = urlparse(url)
    active = (mode == "active") and authorized
    L("info", f"Scan start: {url} mode={mode} active={active}")

    summary = {"target": url, "mode": mode, "active": active, "http": {}, "tls": None,
               "started_at": datetime.now(timezone.utc).isoformat()}

    # ---- fetch ----
    sess = requests.Session()
    sess.headers["User-Agent"] = UA
    try:
        t0 = time.time()
        resp = sess.get(url, timeout=15, allow_redirects=True)
        dt = int((time.time() - t0) * 1000)
    except Exception as e:
        L("error", f"Request failed: {e}")
        summary["error"] = str(e)
        findings.append(Finding("high", "connectivity", "Target unreachable", str(e)))
        return summary, [f.as_dict() for f in findings]

    body = resp.text or ""
    headers = {k.lower(): v for k, v in resp.headers.items()}
    final = urlparse(resp.url)
    L("info", f"HTTP {resp.status_code} {resp.url} ({len(body)} bytes, {dt} ms)")
    for r in resp.history:
        L("debug", f"redirect: {r.status_code} {r.url} -> {r.headers.get('Location')}")

    summary["http"] = {
        "status": resp.status_code,
        "final_url": resp.url,
        "server": resp.headers.get("Server"),
        "powered_by": resp.headers.get("X-Powered-By"),
        "bytes": len(body),
        "redirects": [h.url for h in resp.history],
    }

    # ---- transport / TLS ----
    if final.scheme == "https":
        summary["tls"] = _tls_info(final.hostname, final.port or 443, log)
    if parsed.scheme == "http":
        if final.scheme == "https":
            findings.append(Finding("low", "transport", "HTTP redirects to HTTPS",
                                    f"{url} -> {resp.url}"))
        else:
            findings.append(Finding("high", "transport", "Site served over plaintext HTTP",
                                    "Traffic is unencrypted and interceptable.",
                                    tool_ref="recon"))
    if final.scheme == "https" and "strict-transport-security" not in headers:
        pass  # reported in header loop

    # ---- security headers ----
    for hk, (label, sev) in SECURITY_HEADERS.items():
        if hk not in headers:
            findings.append(Finding(sev, "headers", f"Missing {label}",
                                    f"Response has no `{hk}` header."))
        else:
            L("debug", f"header present: {hk}={headers[hk][:80]}")
    if "x-content-type-options" in headers and headers["x-content-type-options"].lower() != "nosniff":
        findings.append(Finding("low", "headers", "X-Content-Type-Options not 'nosniff'",
                                headers["x-content-type-options"]))

    # ---- banners / info leak ----
    if resp.headers.get("Server"):
        findings.append(Finding("info", "info-leak", "Server banner exposed",
                                resp.headers["Server"]))
    if resp.headers.get("X-Powered-By"):
        findings.append(Finding("low", "info-leak", "X-Powered-By reveals tech stack",
                                resp.headers["X-Powered-By"]))

    # ---- cookies ----
    for c in sess.cookies:
        flags = []
        if not c.secure:
            flags.append("no Secure")
        if not c._rest.get("HttpOnly") and "httponly" not in {k.lower() for k in c._rest}:
            flags.append("no HttpOnly")
        has_samesite = any(k.lower() == "samesite" for k in c._rest)
        if not has_samesite:
            flags.append("no SameSite")
        if flags:
            sev = "medium" if "no HttpOnly" in flags else "low"
            findings.append(Finding(sev, "cookies", f"Cookie '{c.name}' weak flags",
                                    ", ".join(flags),
                                    evidence=f"domain={c.domain}",
                                    tool_ref="exfil"))
            L("debug", f"cookie {c.name}: {flags}")

    # ---- forms ----
    forms = re.findall(r"<form\b[^>]*>(.*?)</form>", body, re.I | re.S)
    L("debug", f"forms found: {len(forms)}")
    full_form_tags = re.findall(r"<form\b[^>]*>", body, re.I)
    for i, ftag in enumerate(full_form_tags):
        block = forms[i] if i < len(forms) else ""
        method = (re.search(r'method\s*=\s*["\']?(\w+)', ftag, re.I) or [None, "get"])[1].lower()
        has_pw = re.search(r'type\s*=\s*["\']?password', block, re.I)
        has_csrf = re.search(r'csrf|authenticity_token|__requestverificationtoken', block, re.I)
        if has_pw and final.scheme != "https":
            findings.append(Finding("high", "forms", "Password field submitted over HTTP",
                                    f"form #{i} method={method}", tool_ref="cred"))
        if has_pw and not has_csrf:
            findings.append(Finding("medium", "forms", "Login form has no visible CSRF token",
                                    f"form #{i}"))
        if method == "get" and has_pw:
            findings.append(Finding("medium", "forms", "Password form uses GET",
                                    "Credentials would appear in the URL/history/logs."))

    # ---- third-party scripts / mixed content ----
    scripts = re.findall(r'<script\b[^>]*src\s*=\s*["\']([^"\']+)["\']', body, re.I)
    ext = [s for s in scripts if urlparse(urljoin(resp.url, s)).hostname not in (None, final.hostname)]
    if ext:
        findings.append(Finding("low", "supply-chain", f"{len(ext)} third-party script(s)",
                                "; ".join(ext[:5]) + (" ..." if len(ext) > 5 else "")))
    if final.scheme == "https":
        mixed = re.findall(r'(?:src|href)\s*=\s*["\'](http://[^"\']+)', body, re.I)
        if mixed:
            findings.append(Finding("medium", "mixed-content", f"{len(mixed)} insecure http:// resource(s)",
                                    "; ".join(mixed[:5])))

    # ---- DOM XSS sinks (heuristic) ----
    sink_hits = []
    for pat, name in DOM_SINKS:
        if re.search(pat, body):
            sink_hits.append(name)
    if sink_hits:
        findings.append(Finding("low", "xss", "Potential DOM XSS sink(s) in page source",
                                ", ".join(sink_hits),
                                detail="Heuristic match in returned HTML/JS; confirm manually.",
                                tool_ref="exfil"))

    # ---- active checks ----
    if active:
        _active_checks(sess, resp.url, body, findings, L)
    elif mode == "active" and not authorized:
        L("warn", "Active mode requested but not authorized; ran passive checks only.")
        findings.append(Finding("info", "scope", "Active checks skipped",
                                "Authorization not confirmed; only passive checks ran."))

    # ---- score ----
    score = 100
    for f in findings:
        score -= SEV_WEIGHT.get(f.severity, 0)
    score = max(0, min(100, score))
    summary["score"] = score
    summary["grade"] = _grade(score)
    summary["finding_count"] = len(findings)
    summary["finished_at"] = datetime.now(timezone.utc).isoformat()
    L("info", f"Scan complete: {len(findings)} findings, score {score} ({summary['grade']})")
    return summary, [f.as_dict() for f in findings]


def _with_param(url, key, val):
    p = urlparse(url)
    q = dict(parse_qsl(p.query))
    q[key] = val
    return urlunparse(p._replace(query=urlencode(q)))


def _active_checks(sess, base_url, body, findings, L):
    L("info", "Active probes enabled (authorized).")
    # reflected-XSS benign marker
    probe_url = _with_param(base_url, "secscope", MARKER)
    try:
        r = sess.get(probe_url, timeout=12)
        if MARKER in (r.text or ""):
            ctx = "raw (unescaped)" if (MARKER in r.text and "&lt;" not in r.text) else "reflected"
            findings.append(Finding("medium", "xss", "Query parameter reflected in response",
                                    f"marker reflected {ctx}",
                                    evidence=probe_url,
                                    detail="Inert marker only; test for script-context escaping manually.",
                                    tool_ref="exfil"))
            L("warn", f"Reflected marker at {probe_url}")
        else:
            L("debug", "marker not reflected")
    except Exception as e:
        L("warn", f"reflection probe failed: {e}")

    # common sensitive paths (status codes only)
    for path in COMMON_PATHS:
        target = urljoin(base_url, "/" + path)
        try:
            r = sess.get(target, timeout=10, allow_redirects=False)
            L("debug", f"path probe {target} -> {r.status_code}")
            if r.status_code == 200 and len(r.content) > 0:
                sev = "high" if path in (".git/HEAD", ".env") else "low"
                findings.append(Finding(sev, "exposure", f"Reachable: /{path}",
                                        f"HTTP 200 ({len(r.content)} bytes)",
                                        evidence=target))
        except Exception as e:
            L("debug", f"path probe {target} failed: {e}")
