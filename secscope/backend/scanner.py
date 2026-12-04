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


# canonical provider name <- substring found in RDAP org / network names
_PROVIDER_SIGNS = [
    ("cloudflare", "Cloudflare"), ("amazon", "Amazon Web Services"), ("aws", "Amazon Web Services"),
    ("google", "Google Cloud"), ("microsoft", "Microsoft Azure"), ("azure", "Microsoft Azure"),
    ("fastly", "Fastly"), ("akamai", "Akamai"), ("digitalocean", "DigitalOcean"),
    ("linode", "Linode (Akamai)"), ("ovh", "OVH"), ("hetzner", "Hetzner"),
    ("oracle", "Oracle Cloud"), ("vercel", "Vercel"), ("netlify", "Netlify"),
    ("github", "GitHub Pages"), ("fastly", "Fastly"), ("alibaba", "Alibaba Cloud"),
    ("tencent", "Tencent Cloud"), ("heroku", "Heroku"), ("digital ocean", "DigitalOcean"),
    ("render", "Render"), ("railway", "Railway"), ("fly.io", "Fly.io"), ("vultr", "Vultr"),
    ("scaleway", "Scaleway"), ("cloudflare", "Cloudflare"),
]

# HTTP response fingerprints -> the serving edge/CDN (checked before RDAP)
def _edge_from_headers(headers):
    h = headers
    server = (h.get("server") or "").lower()
    if "cf-ray" in h or "cloudflare" in server:
        return "Cloudflare"
    if "x-amz-cf-id" in h or "x-amz-cf-pop" in h:
        return "Amazon CloudFront"
    if server.startswith("amazons3") or "x-amz-request-id" in h or "x-amz-id-2" in h:
        return "Amazon Web Services (S3)"
    if "x-azure-ref" in h or "x-msedge-ref" in h:
        return "Microsoft Azure"
    if "fastly" in (h.get("x-served-by") or "") or "fastly" in (h.get("via") or "").lower() or "x-fastly-request-id" in h:
        return "Fastly"
    if "x-vercel-id" in h or "vercel" in server:
        return "Vercel"
    if "x-nf-request-id" in h:
        return "Netlify"
    if "x-github-request-id" in h:
        return "GitHub Pages"
    if "fly-request-id" in h:
        return "Fly.io"
    if "x-goog-" in " ".join(h.keys()) or server in ("gws", "gse", "esf"):
        return "Google Cloud"
    if "akamai" in server or "x-akamai-transformed" in h:
        return "Akamai"
    return None


def _canonical(*texts):
    blob = " ".join(t for t in texts if t).lower()
    for sign, name in _PROVIDER_SIGNS:
        if sign in blob:
            return name
    return None


def _rdap_network(ip, log=None):
    """RDAP lookup on an IP -> (network_name, org_name). Best-effort, short timeout."""
    try:
        r = requests.get(f"https://rdap.org/ip/{ip}", timeout=6,
                         headers={"Accept": "application/rdap+json"})
        if not r.ok:
            return None, None
        d = r.json()
        net_name = d.get("name")
        org = None
        for ent in d.get("entities", []) or []:
            roles = ent.get("roles", []) or []
            vcard = ent.get("vcardArray")
            fn = None
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and item and item[0] == "fn":
                        fn = item[-1]
                        break
            if fn and ("registrant" in roles or "administrative" in roles or org is None):
                org = fn
                if "registrant" in roles:
                    break
        if log:
            log.info(f"RDAP {ip}: net={net_name} org={org}")
        return net_name, org
    except Exception as e:
        if log:
            log.warn(f"RDAP lookup failed for {ip}: {e}")
        return None, None


def _domain_from_ptr(ptr):
    """render.com from ip-216-24-57-1.ingress.render.com (best-effort registrable domain)."""
    if not ptr:
        return None
    labels = ptr.rstrip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else ptr


def _is_private(ip):
    """RFC1918 private IPv4? (10/8, 172.16/12, 192.168/16)"""
    try:
        o = [int(x) for x in ip.split(".")]
    except Exception:
        return False
    return (o[0] == 10
            or (o[0] == 172 and 16 <= o[1] <= 31)
            or (o[0] == 192 and o[1] == 168))


def _mask_to_prefix(mask):
    """Netmask -> prefix length. Handles 0xffffff00 (macOS) and 255.255.255.0."""
    if not mask:
        return 24
    try:
        if mask.lower().startswith("0x"):
            return bin(int(mask, 16)).count("1")
        return sum(bin(int(o)).count("1") for o in mask.split("."))
    except Exception:
        return 24


_IFACE_HDR_IP = re.compile(r"^\s*\d+:\s+([^:@\s]+)[:@]")          # "3: eth1@if...:"  -> eth1
_IFACE_HDR_CONF = re.compile(r"^([A-Za-z0-9._-]+):?\s+(?:flags=|Link\b|encap)")  # ifconfig hdr
_INET_LINE = re.compile(
    r"inet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+)(?:/(\d+))?(?:\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+))?")


def parse_subnets_from_text(text, log=None):
    """Parse `ip addr` / `ifconfig` output into private (RFC1918) interface subnets,
    as normalized CIDRs, each tagged with its interface name. Works on local OR remote
    (e.g. jump-host) output. Skips loopback AND public interfaces — we never sweep a
    subnet we don't own. A net larger than /24 is bounded to the interface's local /24."""
    import ipaddress
    subnets = {}
    cur_iface = None
    for line in (text or "").splitlines():
        hm = _IFACE_HDR_IP.match(line) or (_IFACE_HDR_CONF.match(line) if not line[:1].isspace() else None)
        if hm:
            cur_iface = hm.group(1)
            continue
        m = _INET_LINE.search(line)
        if not m:
            continue
        addr = m.group(1)
        plen = int(m.group(2)) if m.group(2) else _mask_to_prefix(m.group(3))
        if addr.startswith("127.") or addr == "0.0.0.0":
            continue
        if not _is_private(addr):
            if log:
                log.info(f"skip {cur_iface or '?'} {addr}/{plen}: public interface (won't sweep a subnet we don't own)")
            continue
        if plen >= 31:  # point-to-point / host route: no local peers
            if log:
                log.info(f"skip {cur_iface or '?'} {addr}/{plen}: no local peers")
            continue
        # bound a large net (/16 etc.) to the interface's local /24 so we don't ping 65k hosts
        cidr = f"{addr}/{plen}" if plen >= 24 else f"{addr.rsplit('.', 1)[0]}.0/24"
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        subnets[str(net)] = {"self": addr, "iface": cur_iface}
    return [{"cidr": c, "self": v["self"], "iface": v["iface"]} for c, v in subnets.items()]


# which interface's subnet the local ping sweep should use (the internal LAN leg)
_SWEEP_IFACE = "eth1"


def _local_subnets(log=None):
    """Subnet(s) to ping-sweep from THIS host. Prefers the internal leg (eth1) so the
    sweep hits only the correct LAN instead of every private interface on the box."""
    import subprocess
    out = ""
    try:
        out = subprocess.run(["ip", "-4", "addr"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        pass
    if "inet " not in out:
        try:
            out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
        except Exception as e:
            if log:
                log.warn(f"could not list interfaces: {e}")
            return []
    subs = parse_subnets_from_text(out, log)
    primary = [s for s in subs if s.get("iface") == _SWEEP_IFACE]
    if primary:
        if log:
            log.info(f"ping sweep scoped to {_SWEEP_IFACE} {primary[0]['cidr']} "
                     f"(skipping {len(subs) - len(primary)} other private subnet(s))")
        return primary
    return subs


def _ping(host):
    """One ping, platform-aware timeout. Returns host if alive, else None."""
    import subprocess
    import sys
    # macOS: -t <seconds> timeout; Linux: -W <seconds>
    flag = ["-t", "1"] if sys.platform == "darwin" else ["-W", "1"]
    try:
        r = subprocess.run(["ping", "-c", "1", *flag, host],
                           capture_output=True, text=True, timeout=3)
        if r.returncode == 0 and "bytes from" in r.stdout:
            return host
    except Exception:
        pass
    return None


def _ping_sweep(subnets, log=None):
    """Concurrent ping sweep across each subnet's usable host range (ipaddress).
    Returns (live_hosts, ranges) where ranges records each subnet's min/max host."""
    import ipaddress
    from concurrent.futures import ThreadPoolExecutor
    targets, ranges = [], []
    for sn in subnets:
        net = ipaddress.ip_network(sn["cidr"], strict=False)
        hosts = list(net.hosts())
        if not hosts:
            continue
        lo, hi = str(hosts[0]), str(hosts[-1])
        ranges.append({"cidr": str(net), "min": lo, "max": hi, "count": len(hosts)})
        targets += [str(h) for h in hosts]
        if log:
            log.info(f"sweep {net}: {lo} – {hi} ({len(hosts)} usable hosts)")
    if not targets:
        return [], ranges
    if log:
        log.info(f"ping sweep: {len(ranges)} subnet(s), {len(targets)} hosts total")
    live = []
    with ThreadPoolExecutor(max_workers=64) as ex:
        for host in ex.map(_ping, targets):
            if host:
                live.append(host)
    out = []
    for h in sorted(live, key=lambda x: tuple(int(o) for o in x.split("."))):
        name = None
        try:
            name = socket.gethostbyaddr(h)[0]
        except Exception:
            pass
        out.append({"ip": h, "hostname": name})
        if log:
            log.info(f"  host up: {h}" + (f" ({name})" if name else ""))
    return out, ranges


def parse_nmap_xml(xml_text, log=None):
    """Parse nmap -oX output -> [{ip, hostname, state, ports:[{port,proto,service,product,version}]}]."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(xml_text)
    except Exception as e:
        if log:
            log.warn(f"nmap XML parse failed: {e}")
        return []
    results = []
    for host in root.findall("host"):
        st = host.find("status")
        state = st.get("state") if st is not None else None
        a = host.find("address[@addrtype='ipv4']")
        ip = a.get("addr") if a is not None else None
        hn = host.find("./hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        ports = []
        for p in host.findall("./ports/port"):
            ps = p.find("state")
            if ps is None or ps.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
            })
        if ip:
            results.append({"ip": ip, "hostname": hostname, "state": state, "ports": ports})
    return results


def _nmap_services(ips, log=None):
    """Local nmap -sV scan over the given hosts. Returns [{ip, ports:[...]}] (open ports only)."""
    import shutil
    import subprocess
    if not ips:
        return []
    if not shutil.which("nmap"):
        if log:
            log.warn("nmap not installed; skipping port/service scan")
        return []
    cmd = ["nmap", "-sV", "--top-ports", "100", "-T4", "--host-timeout", "60s", "-oX", "-", *ips]
    if log:
        log.info("nmap: " + " ".join(cmd))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except Exception as e:
        if log:
            log.warn(f"nmap failed: {e}")
        return []
    out = []
    for h in parse_nmap_xml(r.stdout, log):
        if not h["ports"]:
            continue
        out.append({"ip": h["ip"], "ports": h["ports"]})
        if log:
            for pt in h["ports"]:
                extra = " ".join(x for x in [pt["product"], pt["version"]] if x)
                log.info(f"  {h['ip']}:{pt['port']}/{pt['proto']} "
                         f"{pt['service'] or '?'}" + (f" ({extra})" if extra else ""))
    return out


def _identify_provider(ip, headers, log=None):
    edge = _edge_from_headers(headers)          # serving edge/CDN, from HTTP headers
    net_name, org = (_rdap_network(ip, log) if ip else (None, None))
    ptr = None
    if ip:
        try:
            ptr = socket.gethostbyaddr(ip)[0]
            if log:
                log.info(f"PTR {ip}: {ptr}")
        except Exception:
            pass
    # hosting = who actually owns the IP we connected to. Prefer a known name, else
    # fall back to the RDAP registrant org, else the reverse-DNS registrable domain.
    hosting = _canonical(org, net_name, ptr) or org or _domain_from_ptr(ptr)
    # the real host of the resolved IP wins over the CDN edge in the headers.
    name = hosting or edge or net_name or "Unknown"
    fronted_by = edge if (edge and edge != hosting) else None
    return {"name": name, "edge": edge, "hosting": hosting, "fronted_by": fronted_by,
            "network": net_name, "org": org, "ptr": ptr}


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

    # ---- resolve the target's IP(s) ----
    host = final.hostname or parsed.hostname
    ip, all_ips = None, []
    if host:
        try:
            infos = socket.getaddrinfo(host, final.port or (443 if final.scheme == "https" else 80),
                                       proto=socket.IPPROTO_TCP)
            seen = set()
            for fam, _, _, _, sockaddr in infos:
                addr = sockaddr[0]
                if addr not in seen:
                    seen.add(addr)
                    all_ips.append(addr)
            ip = all_ips[0] if all_ips else None
            L("info", f"Resolved {host} -> {', '.join(all_ips) or '(none)'}")
        except Exception as e:
            L("warn", f"DNS resolution failed for {host}: {e}")
    summary["host"] = host
    summary["ip"] = ip
    summary["ips"] = all_ips

    # ---- hosting / CDN provider ----
    provider = _identify_provider(ip, headers, log)
    summary["provider"] = provider
    L("info", f"Provider: {provider['name']}"
      + (f" (fronted by {provider['fronted_by']})" if provider.get("fronted_by") else ""))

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
        # ---- local network host discovery (ping sweep of our own subnets) ----
        subnets = _local_subnets(log)
        hosts, ranges = _ping_sweep(subnets, log)
        summary["network_scan"] = {"subnets": ranges, "hosts": hosts}
        if hosts:
            listing = ", ".join(h["ip"] + (f" ({h['hostname']})" if h["hostname"] else "") for h in hosts[:12])
            findings.append(Finding("info", "network-discovery",
                                     f"{len(hosts)} live host(s) on local network(s)",
                                     listing + (" ..." if len(hosts) > 12 else ""),
                                     evidence="; ".join(f"{r['cidr']} [{r['min']}–{r['max']}]" for r in ranges),
                                     tool_ref="recon"))
            # ---- nmap service/version scan on the discovered hosts ----
            services = _nmap_services([h["ip"] for h in hosts], log)
            summary["network_scan"]["services"] = services
            total_ports = sum(len(s["ports"]) for s in services)
            if total_ports:
                sample = "; ".join(
                    f"{s['ip']}: " + ", ".join(f"{p['port']}/{p['service'] or p['proto']}" for p in s["ports"])
                    for s in services[:6])
                findings.append(Finding("info", "port-scan",
                                         f"{total_ports} open port(s) across {len(services)} host(s)",
                                         sample + (" ..." if len(services) > 6 else ""),
                                         tool_ref="recon"))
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
