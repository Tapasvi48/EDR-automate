"""Web, TLS and recon enrichment — the engines that run after port discovery finds something to look at.

  httpx     ProjectDiscovery web probe, one concurrent run per host: status, title, server, technologies (Wappalyzer),
            CDN / WAF and the response headers + landing page, from which the missing security headers (HSTS / CSP /
            X-Frame-Options) and the page findings are derived. curl + whatweb probe any port httpx is missing for or did
            not answer. Chromium (headless, background services off) takes the screenshots.
  tlsx      certificate facts (expiry, self-signed, SANs, TLS version, cipher) for every TLS port; openssl is the
            fallback and reads the key size / signature from tlsx's PEM locally.
  sslscan   protocol and cipher audit: SSLv2/3 and TLS 1.0/1.1, weak ciphers, Heartbleed.
  nikto     web-server misconfiguration scan — bounded in the standard pipeline, with the DoS / injection /
            command-execution tuning classes left out.
  zap       OWASP ZAP passive baseline (Complete profile): a one-minute same-site spider and ZAP's passive rules, no
            active scanner, no forms submitted, the OAST add-on removed, update checks / news / telemetry off.
  subfinder + assetfinder, dnsx (dig fallback)  passive sub-domain discovery and DNS records for domain targets
            (recorded as intelligence; never scanned automatically, because a discovered name is not an authorised target).
  katana    crawler for extra same-site pages (hakrawler fallback).

Every ProjectDiscovery tool runs with -duc and through this machine's own DNS resolvers, and no tool that can call an
OAST / webhook / paste service runs at all (egress.py).

Everything here is discovery / assessment only and fail-soft: a missing binary, a timeout or an unparsable answer yields an
empty result and the scan carries on. Findings use the same record shape as the scanner so they flow through the baseline
diff, alerts and every page unchanged."""
import contextvars
import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from .jobctx import JobPool as ThreadPoolExecutor   # tasks keep the scan job, so their commands are recorded
from datetime import datetime, timezone

from . import jobctx, procutil, sources
from .cache import cached_call

# Set by `enrich_host` to a fresh set before it runs a host's engines, read by `_run` when an engine dies. A
# ContextVar (not a module global) because the engines run in a thread pool per host, and two hosts are enriched
# at once — the set object is shared into the pool's threads, so each host collects only its own failures.
_engine_sink = contextvars.ContextVar("easm_engine_sink", default=None)
# Set alongside it: a list of {"engine", "text"} scan notes a probe leaves for the operator ("testssl stopped in
# vulnerabilities after 90 s, 61 checks kept", "ZAP spider could not reach ..."). enrich_host returns them as
# `tool_notes` and the scanner folds them into one short note per engine.
_note_sink = contextvars.ContextVar("easm_note_sink", default=None)


def _note(engine, text):
    sink = _note_sink.get()
    if sink is not None:
        sink.append({"engine": engine, "text": str(text)[:200]})

SEC_HEADERS = [  # httpx key (snake_case), display name, finding id, https only
    ("strict_transport_security", "Strict-Transport-Security", "http-missing-hsts", True),
    ("content_security_policy", "Content-Security-Policy", "http-missing-csp", False),
    ("x_frame_options", "X-Frame-Options", "http-clickjacking", False),
]
# id -> (name, severity, cvss, category, remediation)
META = {
    "http-missing-hsts": ("HTTP Strict Transport Security not set", "low", 3.1, "Security headers", "Add Strict-Transport-Security with a long max-age."),
    "http-missing-csp": ("Content-Security-Policy not set", "low", 3.5, "Security headers", "Add a restrictive Content-Security-Policy."),
    "http-clickjacking": ("Missing X-Frame-Options / frame-ancestors", "low", 4.0, "Security headers", "Set X-Frame-Options: DENY or a CSP frame-ancestors directive."),
    "tls-expired-cert": ("TLS certificate has expired", "high", 7.0, "Misconfiguration", "Install a valid CA-issued certificate and automate renewal."),
    "tls-self-signed": ("TLS certificate is self-signed", "medium", 5.0, "Misconfiguration", "Use a certificate from a trusted CA."),
    "ssl-proto-ssl": ("SSLv2 / SSLv3 enabled", "high", 7.4, "Weak cryptography", "Disable SSLv2 and SSLv3; require TLS 1.2+."),
    "ssl-proto-tls10": ("Deprecated TLS 1.0/1.1 enabled", "medium", 5.0, "Weak cryptography", "Disable TLS 1.0/1.1; require TLS 1.2+."),
    "ssl-weak-cipher": ("Weak TLS cipher suites supported", "medium", 5.3, "Weak cryptography", "Disable RC4, 3DES, NULL, EXPORT and anonymous ciphers; keep AEAD suites only."),
    "CVE-2014-0160": ("OpenSSL Heartbleed information disclosure", "high", 7.5, "Weak cryptography", "Upgrade OpenSSL to 1.0.1g+ and reissue certificates and keys."),
    "tls-cert-expiring": ("TLS certificate expires soon", "low", 3.7, "Misconfiguration", "Renew the certificate before it expires and automate renewal."),
    "tls-hostname-mismatch": ("TLS certificate does not match the host name", "medium", 5.3, "Misconfiguration",
                              "Serve a certificate whose subject alternative names include this host name."),
    "tls-weak-signature": ("TLS certificate signed with a weak hash (SHA-1 / MD5)", "medium", 5.3, "Weak cryptography",
                           "Re-issue the certificate with a SHA-256 (or stronger) signature."),
    "tls-weak-key": ("TLS certificate key is too short", "medium", 5.9, "Weak cryptography",
                     "Re-issue the certificate with an RSA key of 2048 bits or more, or an EC key of 256 bits."),
    "http-server-version": ("Server version disclosed in HTTP headers", "low", 2.6, "Information disclosure",
                            "Hide the product version (Apache ServerTokens Prod, nginx server_tokens off, remove X-Powered-By)."),
    "http-directory-listing": ("Directory listing enabled", "medium", 5.3, "Information disclosure",
                               "Turn off directory indexes (Apache Options -Indexes, nginx autoindex off)."),
    "http-default-page": ("Web server default page", "low", 2.6, "Misconfiguration",
                          "Replace the default page or turn the unused web server off: it is often unmanaged."),
    "http-admin-interface": ("Administrative interface exposed to the internet", "medium", 5.3, "Exposed admin interface",
                             "Put the management interface behind a VPN or an allow-list; do not expose it to the internet."),
    "http-no-https-redirect": ("HTTP does not redirect to HTTPS", "low", 3.1, "Transport security",
                               "Redirect every plain-HTTP request to the HTTPS site (301) and set HSTS there."),
    "http-cleartext-password": ("Password form served over clear-text HTTP", "medium", 5.3, "Transport security",
                                "Serve the log-in page and its form target only over HTTPS."),
    "http-cookie-flags": ("Cookies without HttpOnly / Secure", "low", 3.1, "Security headers",
                          "Set the HttpOnly and Secure flags on session cookies."),
    "http-cors-misconfig": ("CORS allows any origin with credentials", "low", 3.1, "Security headers",
                            "Return an explicit allow-list in Access-Control-Allow-Origin when credentials are allowed."),
    "elasticsearch-unauthenticated": ("Elasticsearch answers without authentication", "high", 7.5, "Unauthenticated service",
                                      "Enable Elasticsearch security (authentication) and keep 9200 off the internet."),
    "docker-api-unauthenticated": ("Docker Engine API answers without authentication", "critical", 9.8, "Unauthenticated service",
                                   "Never expose the Docker API (2375) to the internet; use TLS client certificates or SSH."),
    "http-git-exposed": ("Git repository exposed over HTTP", "high", 7.5, "Sensitive file exposure",
                         "Remove the .git directory from the web root or deny access to it."),
    "http-env-exposed": (".env file exposed over HTTP", "high", 7.5, "Sensitive file exposure",
                         "Remove the .env file from the web root, deny dot-files, and rotate every secret it held."),
    "http-ds-store-exposed": (".DS_Store file exposed (lists the folder's files)", "low", 3.7, "Sensitive file exposure",
                              "Delete .DS_Store files from the web root and deny dot-files."),
    "http-server-status-exposed": ("Apache server-status page exposed", "medium", 5.3, "Information disclosure",
                                   "Restrict /server-status to local or admin addresses (Require local)."),
    "http-phpinfo-exposed": ("phpinfo() page exposed", "medium", 5.3, "Information disclosure",
                             "Delete the phpinfo page from the web root."),
    "tls-no-forward-secrecy": ("TLS without forward secrecy (no ECDHE / DHE key exchange)", "low", 3.7, "Weak cryptography",
                               "Enable ECDHE cipher suites (and TLS 1.3) and prefer them over static RSA key exchange."),
}
WEAK_CIPHER = re.compile(r"RC4|3DES|DES-CBC|NULL|EXPORT|ANON|aNULL|eNULL|MD5|IDEA|SEED", re.I)
# weak cipher classes, worst first: no encryption / export-grade / no authentication, then broken ciphers (RC4, DES,
# 3DES = SWEET32), then the merely old ones (IDEA, SEED, < 112-bit)
_CIPHER_HIGH = re.compile(r"NULL|EXPORT|EXP-|EXP1024|ANON|ADH|AECDH", re.I)
_CIPHER_MEDIUM = re.compile(r"RC4|RC2|3DES|DES-CBC|DES_CBC|\bDES\b|MD5", re.I)
# forward secrecy: an ephemeral (EC)DH key exchange, or any TLS 1.3 suite (always ephemeral)
_FS_CIPHER = re.compile(r"ECDHE|DHE|EDH|^TLS_(AES|CHACHA20)|TLS13", re.I)
WEB_PORTS = {80: "http", 8080: "http", 8000: "http", 8888: "http", 8081: "http", 8008: "http", 3000: "http", 5000: "http", 9000: "http",
             443: "https", 8443: "https", 9443: "https", 4443: "https"}
TLS_SERVICES = ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps", "https-alt")


_SEV_CVSS = {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0}


def _rec(vid, port, source, name=None, severity=None, info=None, kev=0, epss=0.0):
    m = META.get(vid, (vid, "low", 0, "", ""))
    cvss = m[2]
    if severity and severity != m[1] and not vid.startswith("CVE-"):
        cvss = _SEV_CVSS.get(severity, cvss)   # a graded check (weak key 1024 vs 512 bit): the score follows the grade
    return {"port": port, "vuln_id": vid, "name": name or m[0], "severity": severity or m[1], "cvss": cvss, "source": source,
            "category": m[3], "kev": kev, "epss": epss, "remediation": m[4], "info": info or {}}


def web_targets(ports):
    """[(port, scheme)] for every port that looks like a web service."""
    out, seen = [], set()
    for p in ports:
        n, svc = p.get("port"), (p.get("service") or "").lower()
        if p.get("proto", "tcp") != "tcp" or not n or n in seen:
            continue
        scheme = None
        if svc.startswith("https") or svc == "ssl/http" or "ssl" in svc and "http" in svc:
            scheme = "https"
        elif svc.startswith("http"):
            scheme = "http"
        elif n in WEB_PORTS and svc in ("", "unknown", "tcpwrapped"):
            scheme = WEB_PORTS[n]
        if scheme:
            seen.add(n)
            out.append((n, scheme))
    return out


def tls_ports(ports, web):
    ws = {p for p, sch in web if sch == "https"}
    for p in ports:
        svc = (p.get("service") or "").lower()
        if p.get("proto", "tcp") == "tcp" and p.get("port") and (svc in TLS_SERVICES or svc.startswith("ssl/") or p.get("tls")):
            ws.add(p["port"])
    return sorted(ws)


# The engine tokens the scanner tracks per host (evidence's ran/failed sets). An installed binary is named after its
# token — `testssl.sh`, `nikto.pl` — so matching on the prefix maps the file back to the engine it stands for.
# Anything else (a curl fallback, a helper script) is not an engine and is not recorded.
_ENGINE_TOKENS = ("httpx", "tlsx", "dnsx", "subfinder", "katana", "curl", "openssl", "sslscan", "testssl", "nikto", "zap", "wafw00f", "whatweb", "hakrawler", "assetfinder", "dig",
                  "findomain", "gospider", "xnlinkfinder")


def _engine_token(binary):
    name = os.path.basename(str(binary or "")).lower()
    return next((t for t in _ENGINE_TOKENS if name.startswith(t)), None)


# Which engines each pooled job runs. If the job itself dies — not one binary timing out, the whole task raising —
# every engine it stood for has still not answered, and none of them may be credited with proving absence.
_JOB_ENGINES = {"tls": ("openssl", "tlsx", "sslscan", "testssl"), "nikto": ("nikto",), "zap": ("zap",), "fp": ("wafw00f", "whatweb")}


def _artifact(cmd, started, code, out="", err="", **kw):
    """Record the command on the scan it runs for (Scan Artifacts). Outside a scan (a connector test) nothing is kept."""
    from . import jobctx, scanner   # lazy: scanner imports this module
    if jobctx.current() is None:
        return
    def _s(x):
        x = x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else (x or "")
        # ZAP's "installation is over a year old" warning is noise once every update check is off (see ZAP_CONFIG)
        return _ZAP_STALE_LINE.sub("", x) if "over a year old" in x else x
    scanner._record_artifact([str(c) for c in cmd], started, code, _s(out), _s(err), **kw)


_TSET = {"at": 0.0, "s": {}}


def _tset(key, default):
    """A per-tool time limit from Settings (Connectors page), read at most every 30 s. Falls back to `default`."""
    if time.time() - _TSET["at"] > 30:
        try:
            from . import db
            _TSET["s"] = db.get_settings()
        except Exception:  # noqa: BLE001
            _TSET["s"] = {}
        _TSET["at"] = time.time()
    try:
        v = int(float(_TSET["s"].get(key) or default))
        return v if v > 0 else default
    except (TypeError, ValueError):
        return default


def _run(cmd, stdin=None, timeout=120, engine=None, partial=False, **popen_kw):
    """stdout of an engine, or "" when it answered with nothing.

    `partial=True` returns what the tool printed before its time limit ended it (a crawler or a passive finder that
    streams its results), still recorded as "no answer" for closing findings. `popen_kw` (env, cwd) go to the tool.

    An empty string means two different things — "looked and found nothing" and "never got an answer" — and the
    scanner closes a previous finding only on the first of those. A timeout or an OS-level failure is therefore
    also recorded in the per-host sink (see `enrich_host`), keyed by the engine that failed, so an engine that died
    cannot be credited as a measurement that proves absence."""
    started = time.time()
    try:
        # its own process group, ended whole on timeout or cancel: testssl.sh's openssl children and httpx -ss's
        # Chromium used to outlive the time limit as orphans, pile up over a scan and slow every later step
        p = procutil.run_bounded(cmd, timeout, input=stdin, cancel_event=jobctx.current_cancel(), **popen_kw)
        _artifact(cmd, started, p.returncode, p.stdout, p.stderr, stdin=stdin)
        if p.returncode not in (0, None) and not (p.stdout or "").strip():
            # A tool that exits non-zero and printed nothing did not answer: its silence must not prove a finding
            # gone. (A non-zero exit WITH output is kept as a partial result.)
            sink = _engine_sink.get()
            if sink is not None:
                token = engine or _engine_token(cmd[0] if cmd else "")
                if token:
                    sink.add(token)
        return p.stdout or ""
    except (subprocess.TimeoutExpired, OSError, procutil.Cancelled) as e:
        if isinstance(e, subprocess.TimeoutExpired):
            _artifact(cmd, started, None, e.output or "", e.stderr or "", timed_out=True, stdin=stdin)
        elif isinstance(e, procutil.Cancelled):
            _artifact(cmd, started, None, cancelled=True, stdin=stdin)
        else:
            _artifact(cmd, started, None, error=e, stdin=stdin)
        sink = _engine_sink.get()
        if sink is not None:
            token = engine or _engine_token(cmd[0] if cmd else "")
            if token:
                sink.add(token)
        if partial and isinstance(e, subprocess.TimeoutExpired):
            out = e.output or ""
            return out.decode("utf-8", "replace") if isinstance(out, (bytes, bytearray)) else out
        return ""


# ------------------------------------------------------------------ web probe: curl + whatweb (replaced httpx)
# CDN / WAF named by the edge's own response headers: what httpx -cdn reported, read from the same response
_CDN_HEADERS = (("cf-ray", "Cloudflare", True), ("x-amz-cf-id", "CloudFront", False), ("x-azure-ref", "Azure Front Door", False),
                ("x-sucuri-id", "Sucuri", True), ("x-iinfo", "Imperva", True), ("x-akamai-transformed", "Akamai", True),
                ("x-fastly-request-id", "Fastly", False))
_CDN_SERVERS = (("cloudflare", "Cloudflare", True), ("akamaighost", "Akamai", True), ("cloudfront", "CloudFront", False),
                ("sucuri", "Sucuri", True), ("bigip", "F5 BIG-IP", True))


_CURL_EXIT = {6: "could not resolve the name", 7: "connection refused", 28: "timed out",
              35: "TLS handshake failed (the port answered but spoke no TLS)",
              52: "empty reply", 56: "connection reset while reading"}


def _curl_one(url, timeout=None, follow=True, max_bytes=524288):
    """One GET with curl, following up to 3 redirects (unless `follow` is off). -> (status, {header: value} of the last
    answer, body bytes, final url) or None. The response headers go to stdout, so the Scan Artifacts page shows what the
    server answered; the body is capped at 512 KB: a fingerprint needs the landing page, not a download. Several
    Set-Cookie headers are kept, one per line."""
    timeout = timeout or _tset("curl_timeout", 8)
    import shutil as _sh
    exe = _sh.which("curl")
    if not exe:
        return None
    body = tempfile.NamedTemporaryFile(delete=False, suffix=".body")
    body.close()
    try:
        out = _run([exe, "-sSk", *(["-L", "--max-redirs", "3"] if follow else []), "--proto", "=http,https",
                    "--proto-redir", "=http,https", "--connect-timeout", "5", "--max-time", str(timeout), "-A", _UA,
                    "-D", "-", "-o", body.name, "-w", "\n__EASM__ %{http_code} %{exitcode} %{url_effective}\n", url],
                   timeout=timeout + 5, engine="curl")
        m = re.search(r"__EASM__ (\d{3}) (\d+) (\S*)", out or "")
        if not m or m.group(1) == "000":
            code = int(m.group(2)) if m else -1
            _CURL_FAIL[url] = _CURL_EXIT.get(code, f"curl exit {code}" if code >= 0 else "no answer")
            return None
        raw_h = out[:m.start()]
        with open(body.name, "rb") as fh:
            raw_b = fh.read(max_bytes)
    except OSError:
        return None
    finally:
        try:
            os.unlink(body.name)
        except OSError:
            pass
    block = [b for b in re.split(r"\r?\n\r?\n", raw_h) if b.strip().upper().startswith("HTTP/")]
    headers = {}
    for line in (block[-1].splitlines()[1:] if block else []):
        k, sep, v = line.partition(":")
        if sep and k.strip():
            k = k.strip().lower()
            headers[k] = (headers[k] + "\n" + v.strip()) if k == "set-cookie" and k in headers else v.strip()
    return int(m.group(1)), headers, raw_b, (m.group(3) or url)


_CURL_FAIL = {}   # url -> why curl got no answer (read by the web probe for the scan notes)
# (ip, port) -> what a port that accepted the connection but sent nothing did. A TLS-inspecting proxy (Zscaler) on the
# scanning machine completes the TCP handshake for any address on web ports and then holds or drops the session, so
# curl times out with 0 bytes and openssl gets no certificate: those are the proxy's answers, not the host's.
_SILENT = {}
_SILENT_LOCK = __import__("threading").Lock()


def _silent(ip, port, why):
    with _SILENT_LOCK:
        _SILENT.setdefault((str(ip), int(port)), why)


def silent_ports(ip):
    """{port: reason} of this host's ports that accepted a connection but sent nothing (and forget them)."""
    with _SILENT_LOCK:
        got = {p: w for (i, p), w in _SILENT.items() if i == str(ip)}
        for p in got:
            _SILENT.pop((str(ip), p), None)
    return got


def _whatweb_tech(urls, timeout=None):
    """{url: [technology, ...]} from one whatweb run (-a 1: one request per URL, no aggression)."""
    exe = sources.tool_exe("whatweb")
    if not exe or not urls:
        return {}
    out = _run([exe, "-q", "--color=never", "--log-json=-", "--no-errors", "-a", "1", "--open-timeout", "8", "--read-timeout", "8",
                *urls],
               timeout=(timeout or _tset("whatweb_timeout", 40)) + 10 * len(urls), engine="whatweb")
    drop = {"HTTPServer", "Title", "IP", "Country", "RedirectLocation", "UncommonHeaders", "Strict-Transport-Security",
            "X-Frame-Options", "Content-Security-Policy", "X-XSS-Protection", "HttpOnly", "Cookies", "Email", "Script",
            "Meta-Refresh-Redirect", "HTML5", "PasswordField", "Frame", "Via-Proxy", "MetaGenerator", "X-Powered-By"}
    res = {}
    try:
        data = json.loads(out.strip() or "[]")
    except ValueError:
        data = []
        for line in out.splitlines():
            try:
                data.append(json.loads(line.strip().rstrip(",")))
            except ValueError:
                continue
    for d in data if isinstance(data, list) else []:
        if not isinstance(d, dict) or not d.get("target"):
            continue
        techs = []
        for name, info in (d.get("plugins") or {}).items():
            if name in drop:
                continue
            ver = ((info or {}).get("version") or [None])[0] if isinstance(info, dict) else None
            techs.append(f"{name}:{ver}" if ver else name)
        key = re.sub(r"/+$", "", str(d["target"]))
        res[key] = list(dict.fromkeys(res.get(key, []) + techs))
    return res


# ------------------------------------------------------------------ web findings from the curl answer (no extra requests)
_VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-runtime-version")
_DEFAULT_PAGES = (
    (r"Apache2 (Ubuntu|Debian) Default Page|Test Page for the Apache HTTP Server|<h1>It works!</h1>", "Apache"),
    (r"Welcome to nginx!", "nginx"), (r"Welcome to OpenResty!", "OpenResty"),
    (r"IIS Windows Server|Internet Information Services|<title>IIS\d", "Microsoft IIS"),
    (r"Apache Tomcat/\d[\d.]*</title>|If you're seeing this, you've successfully installed Tomcat", "Apache Tomcat"),
    (r"Welcome to CentOS|Fedora Test Page|Red Hat Enterprise Linux Test Page", "Linux distribution test page"),
    (r"Welcome to Caddy|Caddy works!", "Caddy"), (r"lighttpd :: Default|Placeholder page", "lighttpd"),
)
# management products by page title: an exposed console is a takeover target even when it asks for a log-in.
# VPN / remote-access portals (GlobalProtect, Pulse, Citrix Gateway, Horizon) are meant to face users and are left out.
_ADMIN_TITLES = re.compile(
    r"phpMyAdmin|pgAdmin|Adminer|Jenkins|Grafana|Kibana|RabbitMQ Management|Tomcat Web Application Manager|Webmin|"
    r"cPanel|WHM Login|Plesk|Portainer|Jupyter|SonarQube|Prometheus Time Series|Alertmanager|Consul by HashiCorp|"
    r"Traefik|Argo CD|Rancher|Kubernetes Dashboard|Solr Admin|Airflow|Zabbix|Nagios|Cacti|pfSense|OPNsense|"
    r"FortiGate|SonicWall|MikroTik|RouterOS|UniFi|iDRAC|Integrated Dell Remote Access|Integrated Lights-Out|\biLO \d|"
    r"VMware ESXi|vSphere Client|Proxmox|Cockpit|ISPConfig|DirectAdmin|DiskStation|QNAP|TrueNAS|FreeNAS|"
    r"BIG-IP.*Configuration Utility|Hadoop|Elasticsearch Head", re.I)
# vendor names that are also company / product sites: a console only when the page asks for a password or a log-in
_ADMIN_VENDOR = re.compile(r"Cisco|Huawei|ZTE|Juniper|Palo Alto|Check Point|Sophos|WatchGuard|Ubiquiti|Supermicro|IPMI|"
                           r"HashiCorp Vault|Nomad|\bRouter\b|\bSwitch\b|\bFirewall\b|\bNAS\b", re.I)
_LOGIN_HINT = re.compile(r"log ?in|sign ?in|password|authenticat", re.I)
_ADMIN_GENERIC = re.compile(r"\b(admin(istrat(ion|or))?|control panel|management (console|interface)|dashboard login)\b", re.I)
_SESSION_COOKIE = re.compile(r"sess|sid$|^sid|auth|token|jwt|login|remember|phpsessid|jsessionid|asp\.net", re.I)


def _cookie_problems(set_cookie, https):
    """[(cookie, missing flags)] for session-like cookies: no HttpOnly, or no Secure on an HTTPS site."""
    bad = []
    for line in str(set_cookie or "").split("\n"):
        name = line.split("=", 1)[0].strip()
        if not name or not _SESSION_COOKIE.search(name):
            continue
        attrs = {a.strip().split("=", 1)[0].lower() for a in line.split(";")[1:]}
        miss = [f for f, need in (("HttpOnly", True), ("Secure", https)) if need and f.lower() not in attrs]
        if miss:
            bad.append((name[:60], miss))
    return bad


def web_findings(port, scheme, status, headers, body, title, final_url="", engine="curl"):
    """Findings one web answer shows by itself (headers, landing page, title): no extra request. Pure, so the unit
    tests drive it with recorded curl output."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body = body or b""
    text = body[:200000].decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)
    out, url = [], final_url or f"{scheme}://host:{port}/"
    leaks = {k: h[k][:120] for k in _VERSION_HEADERS if h.get(k) and re.search(r"\d+\.\d+", h[k])}
    if leaks:
        out.append(_rec("http-server-version", port, engine, name="Server version disclosed: " + "; ".join(leaks.values())[:120],
                        info={"headers": leaks, "url": url}))
    if re.search(r"<title>\s*(Index of /|Directory listing for /)|<h1>\s*Index of /|\[To Parent Directory\]", text, re.I):
        out.append(_rec("http-directory-listing", port, engine, info={"url": url, "title": title}))
    for rx, prod in _DEFAULT_PAGES:
        if re.search(rx, text, re.I):
            out.append(_rec("http-default-page", port, engine, name=f"{prod} default page", info={"url": url, "product": prod}))
            break
    pw_form = bool(re.search(r"<input[^>]+type\s*=\s*[\"']?password", text, re.I))
    m = _ADMIN_TITLES.search(title or "") or (
        (_ADMIN_VENDOR.search(title or "") if (pw_form or _LOGIN_HINT.search(title or "")) else None))
    if m:
        out.append(_rec("http-admin-interface", port, engine, name=f"Administrative interface exposed: {m.group(0)}",
                        info={"url": url, "title": title[:120]}))
    elif title and _ADMIN_GENERIC.search(title):
        out.append(_rec("http-admin-interface", port, engine, severity="low", name=f"Admin page exposed: {title[:80]}",
                        info={"url": url, "title": title[:120]}))
    final_scheme = (final_url.split(":", 1)[0] if "://" in final_url else scheme).lower()
    if final_scheme == "http" and pw_form:
        out.append(_rec("http-cleartext-password", port, engine, info={"url": url}))
    bad = _cookie_problems(h.get("set-cookie"), final_scheme == "https")
    if bad:
        out.append(_rec("http-cookie-flags", port, engine, info={"cookies": [f"{n}: no {' / '.join(m)}" for n, m in bad][:8]}))
    acao, acac = h.get("access-control-allow-origin", "").strip(), h.get("access-control-allow-credentials", "").strip().lower()
    if acac == "true" and acao in ("*", "null"):
        out.append(_rec("http-cors-misconfig", port, engine, severity="medium" if acao == "null" else "low",
                        name=f"CORS allows origin '{acao}' with credentials", info={"url": url, "allow_origin": acao}))
    if re.search(r'"tagline"\s*:\s*"You Know, for Search"', text):
        out.append(_rec("elasticsearch-unauthenticated", port, engine,
                        info={"url": url, "cluster": (re.search(r'"cluster_name"\s*:\s*"([^"]{0,80})"', text) or [None, ""])[1]}))
    if re.match(r"docker/", h.get("server", ""), re.I) and h.get("api-version"):
        out.append(_rec("docker-api-unauthenticated", port, engine, info={"url": url, "server": h.get("server"),
                                                                        "api_version": h.get("api-version")}))
    return out


# A handful of well-known leak paths, one plain GET each (no redirect followed), and a finding only when the answer's
# CONTENT proves the file: a soft-404 page that answers 200 for everything never matches. Setting web_exposure_paths.
def _env_check(b):
    lines = [x for x in b.decode("utf-8", "replace").splitlines()[:200] if re.match(r"^\s*(export\s+)?[A-Z][A-Z0-9_]{1,60}\s*=", x)]
    if len(lines) < 2 or b.lstrip()[:1] == b"<":
        return None
    secret = any(re.search(r"PASS|SECRET|KEY|TOKEN|PRIVATE|CREDENTIAL", x.split("=", 1)[0]) for x in lines)
    return {"variables": len(lines), "severity": "critical" if secret else "high"}


EXPOSURE_CHECKS = {
    "/.git/HEAD": ("http-git-exposed", lambda b: {} if re.match(rb"^\s*(ref: refs/|[0-9a-f]{40}\s*$)", b) else None),
    "/.env": ("http-env-exposed", _env_check),
    "/.DS_Store": ("http-ds-store-exposed", lambda b: {} if b[:8] == b"\x00\x00\x00\x01Bud1" else None),
    "/server-status": ("http-server-status-exposed", lambda b: {} if b"Apache Server Status for" in b else None),
    "/phpinfo.php": ("http-phpinfo-exposed", lambda b: {} if re.search(rb"<title>phpinfo\(\)</title>|PHP Version \d.*PHP License", b, re.S)
                     else None),
}
DEFAULT_EXPOSURE_PATHS = ",".join(EXPOSURE_CHECKS)


def exposure_paths(s):
    """The known leak paths switched on in settings (unknown entries are ignored: each path needs its content check)."""
    s = s or {}
    if str(s.get("web_exposure_checks", "1")) != "1":
        return []
    raw = s.get("web_exposure_paths")
    want = [p.strip() for p in (DEFAULT_EXPOSURE_PATHS if raw is None else str(raw)).split(",") if p.strip()]
    return [p for p in dict.fromkeys(want) if p in EXPOSURE_CHECKS]


def exposure_findings(base_url, port, paths, timeout=None):
    """One GET per path (no redirect followed, 64 KB read) and a finding for each answer whose content proves the
    file is there. Runs the paths at once: a handful of small requests to a port that has just answered."""
    if not paths:
        return []
    timeout = min(int(timeout or _tset("curl_timeout", 8)), 6)

    def one(path):
        r = _curl_one(base_url.rstrip("/") + path, timeout=timeout, follow=False, max_bytes=65536)
        if not r or r[0] != 200:
            return None
        vid, check = EXPOSURE_CHECKS[path]
        got = check(r[2] or b"")
        if got is None:
            return None
        sev = got.pop("severity", None)
        return _rec(vid, port, "curl", severity=sev, info={"url": base_url.rstrip("/") + path, **got})
    with ThreadPoolExecutor(max_workers=min(5, len(paths))) as ex:
        return [x for x in ex.map(one, paths) if x]


def httpx_cmd(exe="httpx", s=None):
    """ProjectDiscovery httpx over a URL list on stdin: status, title, server, technologies (Wappalyzer), CDN, the
    response headers and the landing page (-irr: headers + body, read up to 512 KB), same-host redirects followed.
    -duc: no update check (egress.py)."""
    t = str(_tset("curl_timeout", 8) if s is None else int((s or {}).get("curl_timeout") or 8))
    return [exe, "-silent", "-json", "-duc", "-nc", "-irh", "-irr", "-title", "-sc", "-server", "-td", "-cdn", "-fhr",
            "-maxr", "3", "-timeout", t, "-retries", "1", "-rl", "40", "-t", "25", "-rstr", "524288"] + _res_args()


def _res_args():
    res = pd_resolvers()
    return ["-r", res] if res else []


def _raw_headers(raw):
    """{header: value} (lower-case names) of the last HTTP answer in a raw header block; Set-Cookie kept one per line."""
    block = [b for b in re.split(r"\r?\n\r?\n", raw or "") if b.strip().upper().startswith("HTTP/")]
    headers = {}
    for line in (block[-1].splitlines()[1:] if block else []):
        k, sep, v = line.partition(":")
        if sep and k.strip():
            k = k.strip().lower()
            headers[k] = (headers[k] + "\n" + v.strip()) if k == "set-cookie" and k in headers else v.strip()
    return headers


def _httpx_answers(ip, targets, s):
    """{port: answer} from ONE httpx run over the host's web ports (concurrent inside httpx). An answer is
    (scheme, status, headers, body bytes, title, final url, server, tech, cdn, waf). Ports httpx did not answer are
    left out: the curl path probes them next and records why they stayed silent."""
    exe = sources.tool_exe("httpx")
    if not exe or not targets:
        return {}
    urls = "\n".join(f"{sch}://{ip}:{port}" for port, sch in targets)
    out = _run(httpx_cmd(exe, s), stdin=urls, timeout=40 + 12 * len(targets), engine="httpx")
    got = {}
    for line in (out or "").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict) or d.get("failed"):
            continue
        try:
            port = int(d.get("port"))
        except (TypeError, ValueError):
            continue
        if port in got or not d.get("status_code"):
            continue
        h = _raw_headers(d.get("raw_header") or "")
        if not h:   # older httpx: the header map has snake_case names
            h = {str(k).replace("_", "-").lower(): ("\n".join(map(str, v)) if isinstance(v, list) else str(v))
                 for k, v in (d.get("header") or {}).items()}
        body = str(d.get("body") or "").encode("utf-8", "replace")[:524288]
        cdn = d.get("cdn_name") or ""
        waf = cdn if (d.get("cdn_type") or "").lower() == "waf" else ""
        got[port] = (d.get("scheme") or "http", int(d["status_code"]), h, body, (d.get("title") or "").strip(),
                     d.get("final_url") or d.get("url") or f"{d.get('scheme') or 'http'}://{ip}:{port}",
                     d.get("webserver") or h.get("server", ""), [str(x) for x in (d.get("tech") or [])][:12],
                     str(cdn)[:60], str(waf)[:60])
    return got


def httpx_probe(ip, targets, hostname=None, s=None):
    """Probe each web port: ProjectDiscovery httpx first (one concurrent run: status, title, server, Wappalyzer
    technologies, CDN / WAF, headers, landing page), then curl (+ whatweb for the technologies) for any port httpx is
    missing for or did not answer. Returns ([web rows], [findings])."""
    import html as _html
    if not targets:
        return [], []
    s = s or {}
    web, vulns, urls, finals = [], [], {}, {}
    paths = exposure_paths(s)
    pd = _httpx_answers(ip, targets, s) if str(s.get("httpx_pd", "1")) == "1" else {}
    for port, scheme in targets:
        url = f"{scheme}://{ip}:{port}"
        tech, cdn, waf, server = [], "", "", None
        if port in pd:
            scheme, status, h, body, title, final, server, tech, cdn, waf = pd[port]
            url, engine = f"{scheme}://{ip}:{port}", "httpx"
        else:
            r = _curl_one(url + "/")
            if r is None and scheme == "http":
                # a TLS-only port answered nothing to plain http: try https once, as httpx does
                url = f"https://{ip}:{port}"
                r = _curl_one(url + "/")
                scheme = "https" if r is not None else scheme
            if r is None:
                why = _CURL_FAIL.pop(url + "/", "")   # read once: the dict would otherwise keep every failed URL forever
                if why.startswith("timed out") or why.startswith("TLS handshake failed") or why.startswith("empty reply"):
                    _silent(ip, port, f"curl: {why.split(' (')[0]}")
                continue
            status, h, body, final = r
            m = re.search(rb"(?is)<title[^>]*>(.*?)</title>", body or b"")
            title = re.sub(r"\s+", " ", _html.unescape(m.group(1).decode("utf-8", "replace"))).strip() if m else ""
            engine = "curl"
        hdr = {k.replace("-", "_"): str(v)[:140] for k, v in list(h.items())[:24]}
        missing = []
        if status and 200 <= int(status) < 400:
            for key, label, vid, https_only in SEC_HEADERS:
                if https_only and scheme != "https":
                    continue
                if key.replace("_", "-") not in h:
                    missing.append(label)
                    vulns.append(_rec(vid, port, engine, info={"url": url}))
        vulns += web_findings(port, scheme, status, h, body, title, final, engine=engine)
        finals[port] = (scheme, status, final, engine)
        if status and 100 <= int(status) < 600 and paths:
            vulns += exposure_findings(url, port, paths)
        if not cdn:
            for name, label, is_waf in _CDN_HEADERS:
                if name in h:
                    cdn, waf = label, (label if is_waf else "")
                    break
        if not cdn:
            srv = (h.get("server") or "").lower()
            for needle, label, is_waf in _CDN_SERVERS:
                if needle in srv:
                    cdn, waf = label, (label if is_waf else "")
                    break
        if engine == "curl":
            urls[url] = len(web)
        web.append({"port": port, "scheme": scheme, "status": status, "title": title[:120],
                    "server": server if server is not None else h.get("server", ""),
                    "tech": tech, "headers": hdr, "missing_headers": missing, "tls_grade": None,
                    "cdn": cdn, "waf": waf, "source": engine, "_final": final or url})
    # a plain-HTTP site that serves its page instead of redirecting, while the same host does answer over HTTPS
    if any(sch == "https" for sch, _st, _f, _e in finals.values()):
        for port, (sch, st, fin, eng) in finals.items():
            if sch == "http" and st and 200 <= int(st) < 300 and not str(fin).lower().startswith("https://"):
                vulns.append(_rec("http-no-https-redirect", port, eng, info={"url": fin or f"http://{ip}:{port}/"}))
    if urls and s.get("whatweb_tech", "1") == "1":   # httpx -td already named the technologies of its own rows
        tech = _whatweb_tech(list(urls))
        for url, i in urls.items():
            t = tech.get(url) or tech.get(url + "/") or []
            if t:
                web[i]["tech"] = t[:12]
                web[i]["source"] = "curl+whatweb"
    return web, vulns


# ------------------------------------------------------------------ web screenshots (httpx + local Chrome)
def _shots_dir():
    from . import db
    d = os.path.join(os.path.dirname(db.DB_PATH), "screenshots")
    os.makedirs(d, exist_ok=True)
    return d


def _shot_record(cmd, started, code, out="", err="", **kw):
    _artifact(cmd, started, code, out, err, **kw)


def screenshot_probe(ip, targets, hostname=None, timeout=None, why=None):
    """Capture a page screenshot of each web service with the local Chromium, run headless with its background services
    off (browsershot.py; replaced httpx -ss). Best-effort: any failure just yields no image. Returns {port: filename}.

    When a hostname is known it is used in the URL instead of the bare IP, so TLS SNI and name-based virtual hosts
    resolve to the real site — screenshotting https://<ip> otherwise yields a cert error or a default/blank page."""
    from . import browsershot, db
    if not targets:
        return {}
    if not browsershot.chrome_exe():
        if why is not None:
            why.update({f"{sch}://{ip}:{port}/": "chromium is not installed" for port, sch in targets})
        return {}
    host = hostname if (hostname and re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", hostname) and hostname != ip) else ip
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    by_url = {f"{sch}://{host}:{port}/": port for port, sch in targets}
    ext = db.get_settings().get("screenshot_external_assets", "0") == "1"
    # the host name only sets SNI / the virtual host: Chromium connects to the address the scan measured (pin_ip)
    got = browsershot.shoot_many(list(by_url), _shots_dir(), lambda u: f"{ip.replace(':', '_')}_{by_url[u]}.png",
                                 allow_external=ext, record=_shot_record, pin_ip=ip, why=why)
    return {by_url[u]: name for u, name in got.items()}


def page_screenshots(ip, urls, timeout=None):
    """Screenshot individual crawled pages of an in-scope web service (local Chromium, same engine as the landing-page
    screenshot). Returns [{url, port, file, title, status}] for the pages that rendered."""
    import hashlib as _hl
    import html as _html
    from urllib.parse import urlparse
    from . import browsershot, db
    urls = [u for u in dict.fromkeys(urls or []) if u.lower().startswith(("http://", "https://"))]
    if not urls or not browsershot.chrome_exe():
        return []
    ext = db.get_settings().get("screenshot_external_assets", "0") == "1"

    def _port(u):
        try:
            pu = urlparse(u)
            return pu.port or (443 if pu.scheme == "https" else 80)
        except ValueError:
            return 0
    got = browsershot.shoot_many(urls, _shots_dir(),
                                 lambda u: f"{ip.replace(':', '_')}_{_port(u)}_{_hl.sha1(u.encode()).hexdigest()[:12]}.png",
                                 workers=2, allow_external=ext, record=_shot_record, pin_ip=ip)
    out = []
    for u in urls:
        if u not in got:
            continue
        r = _curl_one(u)
        title, status = "", 0
        if r is not None:
            status = r[0]
            m = re.search(rb"(?is)<title[^>]*>(.*?)</title>", r[2] or b"")
            if m:
                title = re.sub(r"\s+", " ", _html.unescape(m.group(1).decode("utf-8", "replace"))).strip()
        out.append({"url": u, "port": _port(u), "file": got[u], "title": title[:200], "status": status})
    return out

# ------------------------------------------------------------------ openssl + sslscan (openssl replaced tlsx)
_OPENSSL_VER = {"TLSv1.3": "tls13", "TLSv1.2": "tls12", "TLSv1.1": "tls11", "TLSv1": "tls10", "SSLv3": "ssl30"}


def _dn_part(dn, key):
    """Values of one RDN attribute (CN / O) in an `openssl x509 -nameopt RFC2253` distinguished name."""
    return [v.replace("\\,", ",") for v in re.findall(r"(?:^|(?<!\\),)\s*" + key + r"=((?:\\,|[^,])+)", dn or "")]


def tlsx_cmd(exe, ip, port, hostname=None):
    """ProjectDiscovery tlsx for one TLS port: version, cipher, certificate facts and the certificate itself (PEM, read
    locally for the key size and signature). -duc: no update check; no -re (revocation lookups go to the CAs' servers)
    and no -ctl (certificate-transparency streaming)."""
    cmd = [exe, "-u", f"{ip}:{port}", "-json", "-silent", "-duc", "-nc", "-tv", "-cipher", "-cert", "-timeout", "8",
           "-retry", "1"]
    if hostname and re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", hostname):
        cmd += ["-sni", hostname]
    return cmd


def tlsx_probe(ip, port, hostname=None):
    """Certificate and session facts for one TLS port: ProjectDiscovery tlsx when installed (the key size, signature
    and IP SANs read from its PEM with a local `openssl x509`, no second connection), else `openssl s_client` +
    `openssl x509`. Same dict shape either way. None when the handshake failed."""
    exe = sources.tool_exe("tlsx")
    if exe:
        out = _run(tlsx_cmd(exe, ip, port, hostname), timeout=40, engine="tlsx")
        for line in (out or "").splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if not isinstance(d, dict) or d.get("probe_status") is False or not (d.get("tls_version") or d.get("subject_dn")):
                continue
            pem = d.pop("certificate", "") or ""
            d.pop("fingerprint_hash", None)
            na = d.get("not_after") or ""
            if na and "expired" not in d:
                try:
                    d["expired"] = datetime.fromisoformat(na.replace("Z", "+00:00")) < datetime.now(timezone.utc)
                except ValueError:
                    pass
            d.setdefault("self_signed", bool(d.get("subject_dn")) and d.get("subject_dn") == d.get("issuer_dn"))
            d["port"] = str(port)
            d.update(_x509_extra(pem))
            d.setdefault("sig_algo", d.get("signature_algorithm") or "")
            return d
    return _openssl_probe(ip, port, hostname)


def _x509_extra(pem):
    """sig_algo / key_type / key_bits / ip_sans of a PEM certificate, read locally with `openssl x509 -text`."""
    import shutil as _sh
    exe = _sh.which("openssl")
    if not exe or "BEGIN CERTIFICATE" not in (pem or ""):
        return {}
    info = _run([exe, "x509", "-noout", "-text"], stdin=pem, timeout=10, engine="openssl")
    if not info:
        return {}
    ips = list(dict.fromkeys(x.strip() for x in re.findall(r"IP Address:([0-9A-Fa-f:.]+)", info)))[:20]
    sig = (re.search(r"(?m)^\s*Signature Algorithm:\s*(\S+)", info) or [None, ""])[1]
    kalgo = (re.search(r"(?m)^\s*Public Key Algorithm:\s*(\S+)", info) or [None, ""])[1]
    kbits = int((re.search(r"Public-Key:\s*\((\d+) bit\)", info) or [None, 0])[1] or 0)
    ktype = "RSA" if "rsa" in kalgo.lower() else "EC" if ("ec" in kalgo.lower() or "ecPublicKey" in kalgo) else \
        "DSA" if "dsa" in kalgo.lower() else ("ED25519" if "25519" in kalgo else kalgo.upper())
    return {"sig_algo": sig, "key_type": ktype if kbits else "", "key_bits": kbits, "ip_sans": ips}


def _openssl_probe(ip, port, hostname=None):
    """tlsx_probe's fallback: `openssl s_client` + `openssl x509`, in the same dict shape."""
    import shutil as _sh
    exe = _sh.which("openssl")
    if not exe:
        return None
    cmd = [exe, "s_client", "-connect", f"{ip}:{port}", "-showcerts"]
    if hostname and re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", hostname):
        cmd += ["-servername", hostname]
    out = _run(cmd, stdin="", timeout=_tset("openssl_timeout", 15), engine="openssl")
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", out, re.S)
    if not m:
        return None
    # -text adds the signature algorithm and the public key (type, size): the weak-hash and short-key checks need them
    # when sslscan is not in the policy (Basic). Same process, so no extra time.
    info = _run([exe, "x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate", "-ext", "subjectAltName",
                 "-nameopt", "RFC2253", "-text"], stdin=m.group(0), timeout=10, engine="openssl")
    subj = (re.search(r"(?m)^subject=\s*(.*)$", info) or [None, ""])[1].strip()
    iss = (re.search(r"(?m)^issuer=\s*(.*)$", info) or [None, ""])[1].strip()
    na_raw = (re.search(r"(?m)^notAfter=(.*)$", info) or [None, ""])[1].strip()
    nb_raw = (re.search(r"(?m)^notBefore=(.*)$", info) or [None, ""])[1].strip()

    def _iso(v):
        try:
            return datetime.strptime(v.replace("  ", " "), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) \
                .strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return ""
    na = _iso(na_raw)
    sans = list(dict.fromkeys(x.strip()[4:].lower() for x in re.findall(r"DNS:[^,\n]+", info)))[:100]
    ips = list(dict.fromkeys(x.strip() for x in re.findall(r"IP Address:([0-9A-Fa-f:.]+)", info)))[:20]
    sig = (re.search(r"(?m)^\s*Signature Algorithm:\s*(\S+)", info) or [None, ""])[1]
    kalgo = (re.search(r"(?m)^\s*Public Key Algorithm:\s*(\S+)", info) or [None, ""])[1]
    kbits = int((re.search(r"Public-Key:\s*\((\d+) bit\)", info) or [None, 0])[1] or 0)
    ktype = "RSA" if "rsa" in kalgo.lower() else "EC" if ("ec" in kalgo.lower() or "ecPublicKey" in kalgo) else \
        "DSA" if "dsa" in kalgo.lower() else ("ED25519" if "25519" in kalgo else kalgo.upper())
    proto = (re.search(r"(?m)^\s*Protocol\s*:\s*(\S+)", out) or re.search(r"New, (TLSv[\d.]+|SSLv3)", out) or [None, ""])[1]
    cipher = (re.search(r"Cipher is (\S+)", out) or re.search(r"(?m)^\s*Cipher\s*:\s*(\S+)", out) or [None, ""])[1]
    expired = False
    if na:
        expired = datetime.fromisoformat(na.replace("Z", "+00:00")) < datetime.now(timezone.utc)
    return {"host": ip, "port": str(port), "not_before": _iso(nb_raw), "not_after": na, "expired": expired,
            "self_signed": bool(subj) and subj == iss, "subject_dn": subj, "subject_cn": (_dn_part(subj, "CN") or [""])[0],
            "subject_org": _dn_part(subj, "O"), "subject_an": sans, "issuer_dn": iss,
            "issuer_cn": (_dn_part(iss, "CN") or [""])[0], "issuer_org": _dn_part(iss, "O"),
            "tls_version": _OPENSSL_VER.get(proto, proto.lower()), "cipher": cipher if cipher not in ("(NONE)", "0000") else "",
            "sig_algo": sig, "key_type": ktype if kbits else "", "key_bits": kbits, "ip_sans": ips}


def sslscan_probe(ip, port):
    exe = sources.tool_exe("sslscan")
    if not exe:
        return None
    out = _run([exe, "--no-colour", "--no-failed", "--xml=-", f"{ip}:{port}"], timeout=_tset("sslscan_timeout", 90))
    i = out.find("<?xml")
    if i < 0:
        return None
    try:
        root = ET.fromstring(out[i:])
    except ET.ParseError:
        return None
    res = {"protocols": {}, "weak": [], "heartbleed": False, "ciphers": []}
    for p in root.iter("protocol"):
        res["protocols"][f"{p.get('type')} {p.get('version')}"] = p.get("enabled") == "1"
    for c in root.iter("cipher"):
        name, bits = c.get("cipher") or "", int(c.get("bits") or 0)
        if name:
            res["ciphers"].append(name)
        if c.get("strength") in ("weak", "null", "anonymous") or WEAK_CIPHER.search(name) or 0 < bits < 112:
            res["weak"].append(f"{name} ({c.get('sslversion')})")
    res["ciphers"] = list(dict.fromkeys(res["ciphers"]))[:80]
    res["heartbleed"] = any(h.get("vulnerable") == "1" for h in root.iter("heartbleed"))
    # the served certificate: sslscan reports key, signature algorithm and identity as child elements, so the
    # inventory can show measured values (and still name the issuer when tlsx did not run).
    short = next((c for c in root.iter("certificate") if (c.get("type") or "") == "short"), None)
    if short is not None:
        pk = short.find("pk")
        if pk is not None:
            ctype, bits = (pk.get("type") or "").strip(), int(pk.get("bits") or 0)
            curve = (pk.get("curve_name") or "").strip()
            if ctype and bits:
                res["key"] = f"{bits} bit {ctype}" + (f" ({curve})" if curve else "")
                res["key_type"], res["key_bits"] = ctype.upper(), bits
        res["sig_algo"] = (short.findtext("signature-algorithm") or "").strip()
        res["subject"] = (short.findtext("subject") or "").strip()
        res["issuer"] = (short.findtext("issuer") or "").strip()
        res["self_signed"] = (short.findtext("self-signed") or "").strip().lower() == "true"
        res["not_after"] = (short.findtext("not-valid-after") or "").strip()
    return res


TESTSSL_TIMEOUT = 90
# testssl.sh sections, chosen for what the findings read: protocols (-p), cipher categories (-s), server defaults /
# certificate (-S) and the vulnerability checks one by one instead of -U. Measured on the lab TLS server behind a
# 250 ms-per-connection delay (a slow WAN host), the old `-p -s -f -S -U` took 99 s, past the 90 s limit, and was
# killed in the vulnerability checks; this set takes ~62 s there. Left out:
#   -f        forward secrecy: 46 of the 99 s (30 s of it enumerating TLS 1.2 / 1.3 signature algorithms, which no
#             finding reads). sslscan (or the openssl probe) already reports forward secrecy and the key-exchange groups.
#   --BB      ROBOT: dozens of malformed RSA key exchanges, each waiting out its socket timeout on a server that
#             answers slowly or not at all; the check the owner's laptop runs were killed in. No finding maps it.
#   --WS      Winshock (experimental, one Windows-only 2014 bug), -c client simulation, -P server cipher order,
#             -h HTTP headers (the curl probe reads them), the rating: read by nothing here.
# --fast is not used: testssl.sh itself warns it "can have some undesired side effects". --nodns none: the target is an
# address (or a name pinned to it with --ip), so no rDNS / MX / CAA lookup waits out a resolver on a network without
# outside DNS. --sneaky: a plain user agent and no referer. --connect-timeout / --openssl-timeout: each connect and each
# openssl call gives up after 5 s instead of waiting forever. The flat --jsonfile is one row per check
# (id / severity / finding), the shape testssl_items reads, and testssl.sh appends each row as the check finishes and
# closes the array when it is stopped (SIGTERM writes a "scanTime: Scan interrupted" row), so a run cut short by the
# time limit still leaves every check it finished.
TESTSSL_VULN_FLAGS = ["-H", "-I", "-T", "-R", "-C", "-B", "-O", "-Z", "-W", "-F", "-D", "-J", "-A", "-L", "-4"]
TESTSSL_ARGS = ["--quiet", "--warnings", "off", "--nodns", "none", "--sneaky", "--connect-timeout", "5",
                "--openssl-timeout", "5", "-p", "-s", "-S", *TESTSSL_VULN_FLAGS, "--overwrite"]
# where a row id comes in a run, to say where a run that was cut short stopped
_TESTSSL_STAGES = (
    ("protocols", re.compile(r"(?i)^(service|pre_128cipher|sslv2|sslv3|tls1(_\d)?|npn|alpn)$")),
    ("cipher categories", re.compile(r"(?i)^cipherlist_")),
    ("forward secrecy", re.compile(r"(?i)^(fs|fs_.*|dh_groups)$")),
    ("server defaults / certificate", re.compile(
        r"(?i)^(tls_extensions|tls_session_ticket|ssl_sessionid_support|sessionresumption_.*|tls_timestamp|"
        r"certificate_compression|clientauth|cert.*|ocsp_.*|dns_caarecord|intermediate_.*|.*_cert_.*)$")),
)


def _testssl_stage(test_id):
    for name, rx in _TESTSSL_STAGES:
        if rx.match(test_id or ""):
            return name
    return "vulnerability checks"


def read_partial_json_array(text):
    """The rows of a JSON array that may have been cut off mid-write (a tool killed while it appended to its report):
    every complete object up to the cut. -> (rows, complete)."""
    text = (text or "").strip()
    if not text:
        return [], False
    try:
        data = json.loads(text)
        return (data if isinstance(data, list) else [data]), True
    except ValueError:
        pass
    end = len(text)
    for _ in range(200):   # back off one closing brace at a time until the prefix parses
        end = text.rfind("}", 0, end)
        if end < 0:
            break
        try:
            data = json.loads(text[:end + 1].rstrip().rstrip(",") + "]")
            return (data if isinstance(data, list) else [data]), False
        except ValueError:
            continue
    return [], False


def testssl_probe(ip, port, timeout=None, sni=None):
    """Run testssl.sh's finding-bearing checks for one TLS endpoint and retain actionable results.

    testssl.sh runs one `openssl s_client` after another; each connect and each openssl call has its own 5 s limit, and
    the run as a whole gets `testssl_timeout` (90 s), after which its process group is ended. The JSON rows written up
    to then are still read (a cut run keeps every check it finished) and a scan note says where it stopped; the engine
    is still recorded as not having answered, so last scan's testssl findings are not closed by checks that never ran.
    `sni`: a name the scan was given for this host, sent as SNI with the connection pinned to `ip` (--ip)."""
    exe = sources.tool_exe("testssl")
    if not exe:
        return []
    if timeout is None:
        timeout = TESTSSL_TIMEOUT
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    name = sni if (sni and re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", sni) and sni != ip) else None
    target = f"{name}:{port}" if name else (f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}")
    started = time.time()
    try:
        # through `_run` rather than a bare subprocess.run: a testssl that timed out must be named as an engine that
        # did not answer, or its silence reads as a completed measurement and last scan's finding on this port is closed
        _run([exe, *TESTSSL_ARGS, *(["--ip", str(ip)] if name else []), "--jsonfile", path, target],
             timeout=timeout, engine="testssl")
        try:
            with open(path, errors="replace") as fh:
                rows, closed = read_partial_json_array(fh.read())
        except OSError:
            rows, closed = [], False
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    checks = [r for r in rows if isinstance(r, dict) and str(r.get("id") or "").lower() not in ("scantime", "scanproblem")]
    interrupted = (not closed and bool(rows)) or any(
        isinstance(r, dict) and str(r.get("id") or "").lower() == "scantime"
        and re.search(r"interrupt", str(r.get("finding") or ""), re.I) for r in rows)
    if interrupted:
        last = str((checks[-1] if checks else {}).get("id") or "")
        sink = _engine_sink.get()
        if sink is not None:   # a run cut short proves nothing about the checks it never reached
            sink.add("testssl")
        _note("testssl", f"testssl stopped on {ip}:{port} after {int(time.time() - started)} s in "
                         f"{_testssl_stage(last) if last else 'its start'}"
                         + (f" (last finished check: {last})" if last else "")
                         + f" · {len(checks)} check(s) kept")
    elif not rows and time.time() - started >= timeout - 1:
        _note("testssl", f"testssl gave no result on {ip}:{port} within its {int(timeout)} s limit")
    return testssl_items(checks, ip, port)


def testssl_rows(data):
    """testssl.sh's check rows from either JSON shape: the flat --jsonfile array ([{id, severity, finding}, ...]) or the
    --jsonfile-pretty object, whose scanResult holds ONE record per target with the rows grouped under section keys
    ({"protocols": [...], "vulnerabilities": [...], ...}). The pretty shape used to be read as if it were flat: the
    one target record has no id, so every testssl run (60-70 s per host) produced no finding at all."""
    if isinstance(data, dict):
        data = data.get("scanResult") or data.get("results") or []
    rows = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            rows.append(item)
        elif "id" in item:
            rows.append(item)
        else:   # a pretty target record: its sections' rows
            for val in item.values():
                if isinstance(val, list):
                    rows += [x for x in val if isinstance(x, dict)]
    return rows


SEV_ORDER = ["info", "low", "medium", "high", "critical"]
# testssl.sh grades certificate facts much harder than the other TLS engines do (a self-signed certificate is
# CRITICAL, no OCSP / CRL URI is HIGH), and the merge keeps the worse grade of two engines, so a port would read
# critical for the same fact openssl calls medium. Certificate rows that state a fact the openssl / sslscan probe
# already reports become that finding, with its grade; identity rows that only mean "scanned by IP address" go.
_TESTSSL_CERT_CAP = {"cert_subjectaltname": "low", "cert_revocation": "low", "cert_extlifespan": "low",
                     "cert_chain_of_trust": "medium"}
_TESTSSL_DROP = {"cert_notafter", "cert_notbefore"}   # the expiration status row says it (beast_cbc_*: BEAST's cipher list)


def _testssl_house_id(test_id, finding):
    tid = test_id.lower()
    if tid == "cert_chain_of_trust" and re.search(r"self.?signed", finding, re.I):
        return "tls-self-signed"
    if tid == "cert_expirationstatus" and re.search(r"\bexpired\b", finding, re.I):
        return "tls-expired-cert"
    if tid == "cert_trust" and re.search(r"does(n't| not) match", finding, re.I):
        return "tls-hostname-mismatch"   # the name the scan was given is not on the certificate
    try:   # the merge's own alias table (testssl-tls1 -> ssl-proto-tls10, ...); lazy: scanner imports this module
        from .scanner import VULN_ALIASES
    except ImportError:
        return None
    return VULN_ALIASES.get("testssl-" + re.sub(r"[^a-z0-9]+", "-", tid).strip("-")[:60])


def testssl_items(data, ip, port):
    """testssl.sh's JSON (flat or pretty) as finding records."""
    out = []
    by_ip = bool(re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", str(ip or "")))
    for item in testssl_rows(data):
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity") or "").lower()
        finding = str(item.get("finding") or item.get("cve") or "").strip()
        test_id = str(item.get("id") or "")
        # testssl.sh grades its own checks with a different vocabulary than "low/medium/high/critical": a failed
        # connect lands in the SAME array as findings as `{"id": "scanProblem", "severity": "FATAL", "finding":
        # "Can't connect to '45.33.32.156:443' ..."}` (measured 2026-10-20 against a filtered 443), and the two
        # grades that mean "this is worth looking at, possibly not" are FPR and WARN. So: the engine's own failure
        # and its meta rows never become a finding, a graded row keeps the grade the tool gave it, and an FPR/WARN
        # is stored as informational under the tool's own words instead of inventing a severity for it.
        if not test_id or not finding or severity in ("fatal", "error", "ok", "info", "none", "na", "n/a") \
                or test_id.lower() in ("scantime", "scanproblem"):   # the run's own bookkeeping ("Scan interrupted")
            continue
        if severity not in ("low", "medium", "high", "critical"):
            if severity not in ("fpr", "warn"):
                continue
            severity = "info"
        if re.search(r"not vulnerable|not offered|not present|not supported|no vulnerability", finding, re.I):
            continue
        low_id = test_id.lower()
        if low_id in _TESTSSL_DROP or low_id.startswith("beast_cbc_") or (low_id == "cert_trust" and by_ip):
            continue   # cert_trust: "does not match supplied URI" — the URI was an IP address, never a name
        vid = "testssl-" + re.sub(r"[^a-z0-9]+", "-", low_id).strip("-")[:60]
        house = _testssl_house_id(test_id, finding)
        if house in META:   # the other engines' finding of the same fact: its id, name and grade
            name, sev, cvss, cat, fix = META[house]
            out.append({"port": port, "vuln_id": house, "name": name, "severity": sev, "cvss": cvss, "source": "testssl",
                        "category": cat, "kev": 0, "epss": 0, "remediation": fix,
                        "info": {"test": test_id, "finding": finding[:160], "ip": ip, "port": port}})
        else:
            cap = _TESTSSL_CERT_CAP.get(low_id)
            if cap and SEV_ORDER.index(severity) > SEV_ORDER.index(cap):
                severity = cap
            out.append({"port": port, "vuln_id": vid, "name": finding[:160], "severity": severity, "cvss": 0,
                        "source": "testssl", "category": "TLS configuration", "kev": 0, "epss": 0,
                        "remediation": "Review the TLS setting reported by testssl.sh and disable obsolete protocols or weak cryptography.",
                        "info": {"test": test_id, "ip": ip, "port": port}})
        if len(out) >= 30:
            break
    seen, uniq = set(), []
    for r in out:   # TLS 1.0 and TLS 1.1 rows are one house finding
        if r["vuln_id"] not in seen:
            seen.add(r["vuln_id"])
            uniq.append(r)
    return uniq


def _grade(expired, self_signed, ssl23, heartbleed, tls10, weak):
    if expired or ssl23 or heartbleed:
        return "F"
    if self_signed or weak:
        return "C"
    if tls10:
        return "B"
    return "A"


def _issuer_text(t, ss):
    t = t or {}
    parts = [t.get("issuer_cn"), t.get("issuer_dn")]
    org = t.get("issuer_org")
    parts += org if isinstance(org, list) else [org]
    parts.append((ss or {}).get("issuer"))
    return " ".join(str(x) for x in parts if x)


def intercepted_by(t, ss):
    """The product that re-signed this TLS session (Zscaler, Netskope ...), read from the leaf's issuer, or None."""
    from . import nettrust   # lazy: nettrust is only needed when a certificate was read
    issuer = _issuer_text(t, ss)
    return nettrust.interceptor_name(issuer) if issuer else None


def _which_openssl():
    import shutil as _sh
    return _sh.which("openssl")


def _cert_name_matches(name, sans, cn="", ip_sans=()):
    """True when `name` is covered by the certificate: an exact SAN, a one-label wildcard SAN, an IP SAN, or (only when
    the certificate has no DNS SAN at all) the subject CN, as browsers check it."""
    name = str(name or "").strip().lower().rstrip(".")
    if not name:
        return True
    if re.fullmatch(r"[0-9.]+|[0-9a-f:]+", name):
        return name in {str(x).lower() for x in ip_sans or ()}
    pats = [str(x).strip().lower().rstrip(".") for x in (sans or []) if x] or ([str(cn).strip().lower()] if cn else [])
    for pat in pats:
        if pat == name:
            return True
        if pat.startswith("*.") and "*" not in pat[2:] and name.endswith(pat[1:]) and "." not in name[:-len(pat) + 1]:
            return True
    return False


def legacy_tls_probe(ip, port, hostname=None, timeout=None):
    """Three short openssl handshakes for the facts sslscan would give, for policies without sslscan (Basic): does the
    port still accept TLS 1.0 / TLS 1.1, and does it accept a weak cipher suite (NULL / EXPORT / anonymous / RC4 / DES /
    3DES)? Each is one ClientHello to this port; a refusal costs a round trip. -> {"tls10", "tls11", "weak_cipher"}."""
    exe = _which_openssl()
    if not exe:
        return {}
    timeout = timeout or min(6, _tset("openssl_timeout", 15))
    base = [exe, "s_client", "-connect", f"{ip}:{port}"]
    if hostname and re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", hostname):
        base += ["-servername", hostname]

    def _cipher(extra):
        out = _run(base + extra, stdin="", timeout=timeout, engine="openssl")
        m = re.search(r"Cipher is (\S+)", out or "") or re.search(r"(?m)^\s*Cipher\s*:\s*(\S+)", out or "")
        c = m.group(1) if m else ""
        return "" if c in ("", "(NONE)", "0000") else c
    res = {"tls10": bool(_cipher(["-tls1", "-cipher", "ALL:@SECLEVEL=0"])),
           "tls11": bool(_cipher(["-tls1_1", "-cipher", "ALL:@SECLEVEL=0"]))}
    res["weak_cipher"] = _cipher(["-no_tls1_3", "-cipher", "NULL:EXPORT:aNULL:eNULL:RC4:3DES:DES:@SECLEVEL=0"])
    return res


def _sig_weakness(sig_algo):
    a = str(sig_algo or "").lower().replace("-", "")
    if re.search(r"md5|md2|md4", a):
        return "high"
    if re.search(r"sha1(?!\d)|sha1with|withsha1", a) or a in ("sha1", "dsawithsha1", "ecdsawithsha1"):
        return "medium"
    return None


def tls_findings(port, t, ss, legacy=None, verify_name=None, warn_days=30, now=None):
    """Every TLS finding one port earns from what openssl / sslscan (and the legacy handshakes) measured. Pure: the
    unit tests drive it with recorded tool output. -> ([findings], facts) where facts feeds the port's tls record."""
    cert_eng = "tlsx" if "probe_status" in (t or {}) else "openssl"   # which tool read the certificate
    t, ss, legacy = t or {}, ss or {}, legacy or {}
    now = now or datetime.now(timezone.utc)
    vulns, days = [], None
    na = t.get("not_after")
    if na:
        try:
            days = (datetime.fromisoformat(str(na).replace("Z", "+00:00")) - now).days
        except ValueError:
            days = None
    expired = bool(t.get("expired")) or (days is not None and days < 0)
    self_signed = bool(t.get("self_signed")) or bool(ss.get("self_signed"))
    protos = ss.get("protocols") or {}
    ssl23 = any(v for k, v in protos.items() if k in ("ssl 2", "ssl 3"))
    old_tls = [k.upper().replace("TLS ", "TLS ") for k, v in protos.items() if k in ("tls 1.0", "tls 1.1") and v]
    if legacy.get("tls10"):
        old_tls.append("TLS 1.0")
    if legacy.get("tls11"):
        old_tls.append("TLS 1.1")
    old_tls = sorted(set(old_tls))
    weak = list(ss.get("weak") or [])
    if legacy.get("weak_cipher"):
        weak.append(legacy["weak_cipher"])
    heart = bool(ss.get("heartbleed"))
    if expired:
        vulns.append(_rec("tls-expired-cert", port, cert_eng, info={"not_after": na, "days_left": days}))
    elif days is not None and days <= int(warn_days or 30):
        vulns.append(_rec("tls-cert-expiring", port, cert_eng, severity="medium" if days <= 7 else "low",
                          name=f"TLS certificate expires in {days} day(s)", info={"not_after": na, "days_left": days}))
    if self_signed:
        vulns.append(_rec("tls-self-signed", port, cert_eng if t.get("self_signed") else "sslscan",
                          info={"subject": t.get("subject_cn") or ss.get("subject") or ""}))
    if verify_name and (t.get("subject_an") or t.get("subject_cn")) and not _cert_name_matches(
            verify_name, t.get("subject_an"), t.get("subject_cn"), t.get("ip_sans")):
        vulns.append(_rec("tls-hostname-mismatch", port, cert_eng,
                          info={"host": verify_name, "subject": t.get("subject_cn") or "", "sans": (t.get("subject_an") or [])[:10]}))
    sig = ss.get("sig_algo") or t.get("sig_algo") or ""
    sig_sev = _sig_weakness(sig)
    if sig_sev and not self_signed or sig_sev == "high":
        # a self-signed certificate is already a finding, and nobody validates its signature: only MD5 adds to it
        vulns.append(_rec("tls-weak-signature", port, "sslscan" if ss.get("sig_algo") else cert_eng, severity=sig_sev,
                          info={"signature_algorithm": sig}))
    ktype = str(ss.get("key_type") or t.get("key_type") or "").upper()
    kbits = int(ss.get("key_bits") or t.get("key_bits") or 0)
    if kbits and ((ktype in ("RSA", "DSA", "DH") and kbits < 2048) or (ktype in ("EC", "ECDSA") and kbits < 224)):
        vulns.append(_rec("tls-weak-key", port, "sslscan" if ss.get("key_bits") else cert_eng,
                          severity="high" if ktype in ("RSA", "DSA", "DH") and kbits < 1024 else "medium",
                          name=f"TLS certificate key is too short ({kbits}-bit {ktype})", info={"key_type": ktype, "key_bits": kbits}))
    if ssl23:
        vulns.append(_rec("ssl-proto-ssl", port, "sslscan", info={"protocols": [k.upper() for k, v in protos.items() if v and k.startswith("ssl")]}))
    if old_tls:
        vulns.append(_rec("ssl-proto-tls10", port, "sslscan" if protos else "openssl", name=f"Deprecated {' and '.join(old_tls)} enabled",
                          info={"protocols": old_tls}))
    if weak:
        sev = "high" if any(_CIPHER_HIGH.search(w) for w in weak) else "medium" if any(_CIPHER_MEDIUM.search(w) for w in weak) else "low"
        vulns.append(_rec("ssl-weak-cipher", port, "sslscan" if ss.get("weak") else "openssl", severity=sev,
                          info={"ciphers": list(dict.fromkeys(weak))[:8]}))
    ciphers = list(ss.get("ciphers") or [])
    tls13 = bool(protos.get("tls 1.3")) or str(t.get("tls_version") or "") == "tls13"
    if not tls13:
        if ciphers:
            no_fs = not any(_FS_CIPHER.search(c) for c in ciphers)
        else:   # openssl only: the suite the server chose while the client offered ECDHE first
            neg = str(t.get("cipher") or "")
            no_fs = bool(neg) and not _FS_CIPHER.search(neg)
        if no_fs:
            vulns.append(_rec("tls-no-forward-secrecy", port, "sslscan" if ciphers else "openssl",
                              info={"ciphers": ciphers[:6] or [t.get("cipher")]}))
    if heart:
        vulns.append(_rec("CVE-2014-0160", port, "sslscan", severity="critical", kev=1, epss=0.94))
    facts = {"days": days, "expired": expired, "self_signed": self_signed, "ssl23": ssl23, "tls10": bool(old_tls),
             "weak": weak, "heartbleed": heart, "na": na, "weak_key": any(v["vuln_id"] == "tls-weak-key" for v in vulns),
             "weak_sig": bool(sig_sev), "sig": sig, "key": f"{kbits} bit {ktype}" if kbits else ""}
    return vulns, facts


def tls_probe(ip, port, use_tlsx=True, use_sslscan=True, include_testssl=False, testssl_timeout=None, hostname=None,
              verify_name=None, legacy_probe=False, warn_days=30):
    """Combine openssl (certificate) + sslscan for one TLS port. Returns (tls dict for the port, [findings]) or
    (None, []). `legacy_probe` adds the three openssl handshakes of legacy_tls_probe (for policies without sslscan);
    `verify_name` is a name the scan was given for this host, checked against the certificate."""
    t = tlsx_probe(ip, port, hostname=hostname) if use_tlsx else None
    if use_tlsx and t is None and (_which_openssl() or sources.tool_exe("tlsx")):
        _silent(ip, port, "tlsx / openssl: no TLS certificate")
        # openssl got no certificate: the port answered but spoke no TLS (a plain-HTTP port, or a proxy such as Zscaler
        # answering for the host and closing the handshake). sslscan and testssl would only spend their full time
        # limits on the same silence, so they are skipped for this port.
        return None, []
    ss = sslscan_probe(ip, port) if use_sslscan else None
    proxy = intercepted_by(t, ss)
    if proxy:
        # The certificate was issued by a TLS-inspecting proxy (Zscaler on the scanning laptop): every TLS fact below
        # would describe the proxy, not the target. No findings, no grade; the TLS engines are recorded as "no answer"
        # for this host so last scan's real TLS findings stay open, and the port carries the reason.
        sink = _engine_sink.get()
        if sink is not None:
            sink.update({"openssl", "tlsx", "sslscan", "testssl"})
        return {"intercepted": proxy, "grade": "", "issuer": _issuer_text(t, ss)[:200], "subject": "", "protocols": []}, []
    testssl_vulns = testssl_probe(ip, port, timeout=testssl_timeout, sni=verify_name) if include_testssl else []
    if not t and not ss and not testssl_vulns:
        return None, []
    legacy = legacy_tls_probe(ip, port, hostname=hostname) if (legacy_probe and t and not ss) else None
    vulns, f = tls_findings(port, t, ss, legacy, verify_name=verify_name, warn_days=warn_days)
    days, expired, self_signed, na = f["days"], f["expired"], f["self_signed"], f["na"]
    ssl23, tls10, weak, heart = f["ssl23"], f["tls10"], f["weak"], f["heartbleed"]
    protos = (ss or {}).get("protocols", {})
    if legacy:
        protos = dict(protos)
        neg = {"tls13": "tls 1.3", "tls12": "tls 1.2", "tls11": "tls 1.1", "tls10": "tls 1.0"}.get(str((t or {}).get("tls_version")))
        if neg:
            protos[neg] = True
        if legacy.get("tls10"):
            protos["tls 1.0"] = True
        if legacy.get("tls11"):
            protos["tls 1.1"] = True
    vulns += testssl_vulns
    enabled = [k.upper().replace("SSL ", "SSLv").replace("TLS ", "TLS ") for k, v in protos.items() if v]
    ss = ss or {}
    tls = {"subject": (t or {}).get("subject_cn") or ss.get("subject") or "",
           "issuer": (t or {}).get("issuer_cn") or ss.get("issuer") or "",
           "expires": na, "days_left": days,
           "grade": _grade(expired, self_signed, ssl23, heart, tls10, weak or f["weak_key"] or f["weak_sig"]),
           "protocols": enabled or ([str((t or {}).get("tls_version"))] if t else []),
           "cipher": (t or {}).get("cipher") or "", "self_signed": self_signed or bool(ss.get("self_signed")),
           "key": ss.get("key") or f["key"], "sig_algo": ss.get("sig_algo") or f["sig"]}
    # certificate identity for attribution pivots (easm/attribution.py): the SAN list and the subject organisation
    sans = (t or {}).get("subject_an") or []
    if isinstance(sans, list) and sans:
        tls["sans"] = [str(x).strip().lower() for x in sans if x][:100]
    org = (t or {}).get("subject_org") or ""
    if isinstance(org, list):
        org = org[0] if org else ""
    if org:
        tls["org"] = str(org)[:200]
    return tls, vulns


# ------------------------------------------------------------------ nikto (bounded safe checks)
_NIKTO_SELF_ERROR_RE = re.compile(r"^(unable to|could not|failed to|connection (refused|failed|reset)|timed out|"
                                  r"error:|no response)", re.I)


def nikto_items(data):
    """Nikto's JSON vulnerability entries that are findings.

    Nikto reports its own failures in the SAME array as findings: `{"id": "FAIL", "msg": "Unable to connect to
    45.33.32.156:80."}` was stored, alerted on and shown as a low-severity "web server misconfiguration" — the
    engine not reaching the port is not a finding on the asset. The missing-security-header notes are dropped as
    well: the web probe already reports them, on every host."""
    out = []
    for h in (data if isinstance(data, list) else [data]) or []:
        for v in (h or {}).get("vulnerabilities", []):
            msg = (v.get("msg") or "").strip()
            if not msg or "Suggested security header missing" in msg \
                    or _NIKTO_SELF_ERROR_RE.match(msg) or str(v.get("id") or "").upper() == "FAIL":
                continue
            out.append(v)
    return out


NIKTO_REQUEST_TIMEOUT = 5
# A finding line on nikto's stdout: "+ [000287] /: Retrieved x-powered-by header: PHP/7.4.3." (its JSON report is
# written only when the run ends; stdout is flushed line by line, so a run the time limit ended is read from it)
_NIKTO_LINE = re.compile(r"^\+ \[(\d+)\] (\S*?): (.+)$")


def nikto_stdout_items(text):
    """Nikto's finding lines from its stdout, shaped like its JSON entries ({id, url, msg, references})."""
    out = []
    for line in (text or "").splitlines():
        m = _NIKTO_LINE.match(line.strip())
        if not m:
            continue
        msg, refs = m.group(3).strip(), ""
        if " See: " in msg:   # stdout appends the reference the JSON keeps apart
            msg, _, refs = msg.partition(" See: ")
            refs = refs.strip().rstrip(":").strip()
        out.append({"id": m.group(1), "url": m.group(2), "msg": msg.strip(), "references": refs})
    return [{"vulnerabilities": out}]


def nikto_command(exe, ip, port, scheme, maxtime, report_path):
    """Nikto, bounded: -maxtime ends the host's tests (checked before every request), -timeout bounds each request,
    -ssl / -nossl names the scheme the web probe got an answer with (without it nikto tries plain HTTP and then HTTPS
    on the port, and its HTTPS handshake has no time limit of its own, which is where a port that holds connections hung
    it past every limit), -nocheck skips the update check (a call out to the internet), -nolookup any DNS lookup.
    Tuning 1 interesting files, 2 misconfiguration, 3 info disclosure, b software id, d web-service, e admin console.
    Left out on purpose: 4 injection, 5 remote retrieval, 6 DoS, 7 retrieval, 8 command exec, 9 SQLi, 0 upload,
    a auth bypass, c source inclusion."""
    host = f"[{ip}]" if ":" in str(ip) else str(ip)
    return [exe, "-h", f"{scheme}://{host}:{port}", "-ssl" if scheme == "https" else "-nossl",
            "-maxtime", f"{int(maxtime)}s", "-timeout", str(NIKTO_REQUEST_TIMEOUT), "-Tuning", "123bde",
            "-nointeractive", "-ask", "no", "-nocheck", "-nolookup", "-Format", "json", "-o", report_path]


def nikto_probe(ip, port, scheme, maxtime=None):
    """Nikto's bounded checks on one web service -> finding records. The run gets -maxtime `nikto_timeout` (40 s) and
    is ended 25 s after that if it is still in a request. A run that was ended leaves no JSON report; what it found
    up to then is read from its stdout, kept, and the engine is recorded as not having answered (the tests it never
    reached prove nothing). A run that used up its -maxtime is a bounded measurement and says so in a scan note."""
    maxtime = maxtime or _tset("nikto_timeout", 40)
    exe = sources.tool_exe("nikto")
    if not exe:
        return []
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    started = time.time()
    try:
        stdout = _run(nikto_command(exe, ip, port, scheme, maxtime, path), timeout=maxtime + 25, engine="nikto",
                      partial=True)
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            data = None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    took = int(time.time() - started)
    if data is None:
        data = nikto_stdout_items(stdout)
        kept = len(nikto_items(data))
        err = re.search(r"(?m)^[-+] ERROR: (?!Host maximum execution time)(.+)$", stdout or "")
        if kept or took >= maxtime or err:
            sink = _engine_sink.get()
            if sink is not None:
                sink.add("nikto")
            _note("nikto", f"nikto failed on {scheme}://{ip}:{port}: {err.group(1).strip()[:120]}" if err and not kept else
                           f"nikto was ended on {scheme}://{ip}:{port} after {took} s · {kept} item(s) kept from its output")
    elif any(str(v.get("id") or "").upper() == "FAIL" for h in (data if isinstance(data, list) else [data])
             for v in ((h or {}).get("vulnerabilities") or []) if isinstance(v, dict)):
        # {"id": "FAIL", "msg": "Unable to connect to 1.2.3.4:80."}: nikto never got an answer, so it measured nothing
        sink = _engine_sink.get()
        if sink is not None:
            sink.add("nikto")
        _note("nikto", f"nikto could not connect to {scheme}://{ip}:{port} within its {NIKTO_REQUEST_TIMEOUT} s request limit")
    elif re.search(r"(?m)^\+ Scan terminated:|maximum execution time of \d+ seconds reached", stdout or ""):
        _note("nikto", f"nikto used its full {int(maxtime)} s on {scheme}://{ip}:{port} (Connectors: nikto time limit) "
                       f"· {len(nikto_items(data))} item(s)")
    out, seen = [], set()
    for v in nikto_items(data):
        msg = (v.get("msg") or "").strip()
        vid = f"nikto-{v.get('id') or v.get('OSVDB') or v.get('CheckID')}-{hashlib.md5(msg.encode()).hexdigest()[:6]}"
        if vid in seen:
            continue
        seen.add(vid)
        low = msg.lower()
        sev = "high" if re.search(r"\.git|\.env|backup|\.bak|\.sql|passwd|credentials|private key", low) else \
              "medium" if re.search(r"directory (indexing|listing)|default|admin|login|phpinfo|debug|exposed", low) else \
              "info" if re.search(r"header|allowed http methods|uncommon|x-frame|deprecated", low) else "low"  # hygiene notes, not findings
        out.append({"port": port, "vuln_id": vid, "name": msg[:140], "severity": sev, "cvss": 0, "source": "nikto",
                    "category": "Web server misconfiguration", "kev": 0, "epss": 0, "remediation": "Review the nikto finding and harden the web server.",
                    "info": {"url": f"{scheme}://{ip}:{port}{v.get('url') or ''}", "refs": v.get("references") or ""}})
        if len(out) >= 15:
            return out
    return out


# ------------------------------------------------------------------ OWASP ZAP passive baseline (Complete profile)
# A spider of the site (one minute, same site, no forms submitted) and ZAP's passive rules on what it fetched: the
# zap-baseline equivalent, run through ZAP's automation framework (-cmd -autorun <plan>). No active scan job is in the
# plan and the image deletes the active-rule add-ons, so nothing here sends attack payloads.
# Nothing may call out (egress.py): the image deletes the OAST add-on (interactsh / BOAST callbacks) and the call-home
# add-on (update checks, news, telemetry); -silent is ZAP's own switch for "no unsolicited requests"; the update
# options below are off as a third line; and egress.py's DNS filter answers 0.0.0.0 for zaproxy.org and the OAST hosts.
ZAP_RISK = {3: "high", 2: "medium", 1: "low", 0: "info"}
ZAP_HEAP = "-Xmx512m"
ZAP_SPIDER_MINUTES = 1
ZAP_PASSIVE_WAIT_MINUTES = 1
ZAP_MAX_FINDINGS = 25
# Time budget of one run (seconds). JVM start + add-on load is ~13 s on a lab box with ZAP 2.17.1 and slower on a busy
# laptop; the spider's maxDuration is checked between requests, so one more request timeout can pass before it stops;
# the report and the JVM exit take a few seconds. The spider phase and its report must fit in the time limit (else a
# run can never give anything), so a shorter `zap_timeout` is raised to ZAP_MIN_TIMEOUT. The passive wait is the part
# the limit may cut: the report written right after the spider keeps what was found by then.
ZAP_STARTUP_SECS = 30
ZAP_REQUEST_TIMEOUT = 10
ZAP_EXIT_SECS = 20
ZAP_MIN_TIMEOUT = ZAP_STARTUP_SECS + ZAP_SPIDER_MINUTES * 60 + ZAP_REQUEST_TIMEOUT + ZAP_EXIT_SECS   # 120 s
# ZAP plugins whose alert the web probe already reports on every host (http-missing-csp / -hsts / clickjacking):
# kept out so one missing header is not two findings.
ZAP_DUPLICATE_PLUGINS = {"10038", "10035", "10020"}
# ZAP plugins that match a banner's version number against a CVE list ("Apache HTTP Server Version with Known
# Vulnerabilities", pscanrules 20020, new in ZAP 2.17): a version-only CVE match, which this tool does not report as
# a finding (the owner's rule; nmap vulners and cvematch were retired for the same reason).
ZAP_VERSION_ONLY_PLUGINS = {"20020"}
# Options set on every run. Unknown keys are ignored by ZAP; the add-on removal in the image does not depend on them.
# ZAP's own call-outs, all off (the egress DNS filter also blocks zaproxy.org): -silent (no unsolicited request at all,
# ZAP_SILENT=1 in the environment too), -notel + callhome.tel.enabled=false (the call-home add-on's telemetry; the add-on
# itself is mandatory in ZAP 2.16 and 2.17, deleting it stops ZAP from starting), and the update / news checks of the core
# (start.*, names from ZAP's OptionsParamCheckForUpdates).
ZAP_CONFIG = (
    "start.checkForUpdates=false", "start.checkAddonUpdates=false", "start.installAddonUpdates=false",
    "start.installScannerRules=false", "start.downloadNewRelease=false",
    "start.reportReleaseAddons=false", "start.reportBetaAddons=false", "start.reportAlphaAddons=false",
    "start.reportReleases=false", "start.reportAddons=false", "start.reportScanRules=false",
    "callhome.tel.enabled=false",
    "database.recoverylog=false", "database.compact=false",
    # each connection / read gives up after 10 s instead of ZAP's 20 s default (network add-on key; the core's
    # legacy key is set too for a ZAP without that add-on)
    f"network.connection.timeoutInSecs={ZAP_REQUEST_TIMEOUT}", f"connection.timeoutInSecs={ZAP_REQUEST_TIMEOUT}",
)
# ZAP prints "This ZAP installation is over a year old - its probably very out of date" on stderr when its release
# date is more than a year back (ExtensionAutoUpdate, command-line mode). It is a warning only, no option turns it off,
# and with every update check off it changes nothing. The image carries the newest ZAP (Dockerfile ZAP_VERSIONS), and
# the line is dropped from what the owner sees (_artifact, Scan Artifacts) so an image that ages past a year does not
# read as a scan problem.
_ZAP_STALE_LINE = re.compile(r"^[^\n]*This ZAP installation is over a year old[^\n]*(?:\n|$)", re.M)
_ZAP_SPIDER_FAIL = re.compile(r"Job spider failed to access URL (\S+) : (.+)")
_ZAP_SEM = {"sem": None}
_ZAP_SEM_LOCK = threading.Lock()


def _zap_semaphore():
    """ZAP is a JVM (up to 512 MB each): at most `zap_parallel` (default 2) run at once in this process, whatever the
    number of hosts enriched at once."""
    with _ZAP_SEM_LOCK:
        if _ZAP_SEM["sem"] is None:
            _ZAP_SEM["sem"] = threading.BoundedSemaphore(max(1, min(8, _tset("zap_parallel", 2))))
        return _ZAP_SEM["sem"]


def _yaml_str(v):
    """A YAML double-quoted scalar (JSON strings are valid YAML)."""
    return json.dumps(str(v))


def _zap_report_job(report_dir, report_file, risks):
    return [
        "  - type: report",
        "    parameters:",
        "      template: \"traditional-json\"",
        f"      reportDir: {_yaml_str(report_dir)}",
        f"      reportFile: {_yaml_str(report_file)}",
        "      displayReport: false",
        "    risks:",
        *[f"      - {r}" for r in risks],
        "    confidences:",
        *[f"      - {c}" for c in ("low", "medium", "high", "confirmed")],
    ]


def zap_plan(url, report_dir, report_file, spider_minutes=ZAP_SPIDER_MINUTES, wait_minutes=ZAP_PASSIVE_WAIT_MINUTES,
             include_info=False, partial_file=None):
    """The automation-framework plan (YAML) for one web service: spider (same site, bounded, no form posts, no ajax
    spider), passiveScan-wait, report (traditional-json). No activeScan job. With `partial_file`, a first report is
    written right after the spider too, so a run stopped by its time limit during the passive wait keeps what the
    passive rules had found by then."""
    scope = re.escape(url.rstrip("/")) + ".*"
    risks = (["info"] if include_info else []) + ["low", "medium", "high"]
    lines = [
        "env:",
        "  contexts:",
        "    - name: \"easm\"",
        "      urls:",
        f"        - {_yaml_str(url)}",
        "      includePaths:",
        f"        - {_yaml_str(scope)}",
        "  parameters:",
        "    failOnError: false",
        "    failOnWarning: false",
        "    progressToStdout: true",
        "jobs:",
        "  - type: passiveScan-config",
        "    parameters:",
        "      maxAlertsPerRule: 10",
        "      scanOnlyInScope: true",
        "      maxBodySizeInBytesToScan: 1048576",
        "      enableTags: false",
        "  - type: spider",
        "    parameters:",
        "      context: \"easm\"",
        f"      url: {_yaml_str(url)}",
        f"      maxDuration: {max(1, int(spider_minutes))}",
        "      maxDepth: 3",
        "      maxChildren: 50",
        "      threadCount: 4",
        "      postForm: false",
        "      processForm: false",
        "      parseComments: true",
        "      parseRobotsTxt: true",
        "      parseSitemapXml: true",
        "      maxParseSizeBytes: 1048576",
        *(_zap_report_job(report_dir, partial_file, risks) if partial_file else []),
        "  - type: passiveScan-wait",
        "    parameters:",
        f"      maxDuration: {max(1, int(wait_minutes))}",
        *_zap_report_job(report_dir, report_file, risks),
    ]
    return "\n".join(lines) + "\n"


def _zap_text(html, cap):
    """ZAP's description / solution fields are HTML paragraphs: plain text, capped."""
    txt = re.sub(r"<[^>]+>", " ", str(html or ""))
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt if len(txt) <= cap else txt[: cap - 1].rstrip() + "…"


def zap_items(report, port, include_info=False):
    """Finding records from a ZAP traditional-json report. One record per ZAP plugin (vuln_id zap-<pluginId>): the
    highest risk wins and the instances of the plugin's alerts are counted together. Info alerts only with
    `include_info`; the header alerts the web probe already reports are left out."""
    sites = (report or {}).get("site") if isinstance(report, dict) else None
    if isinstance(sites, dict):
        sites = [sites]
    by_id = {}
    for site in sites or []:
        for a in (site or {}).get("alerts") or []:
            if not isinstance(a, dict):
                continue
            pid = str(a.get("pluginid") or a.get("pluginId") or "").strip()
            try:
                risk = int(str(a.get("riskcode", "")).strip())
            except ValueError:
                continue
            if not pid or risk not in ZAP_RISK or pid in ZAP_DUPLICATE_PLUGINS or pid in ZAP_VERSION_ONLY_PLUGINS:
                continue
            if risk == 0 and not include_info:
                continue
            inst = [i for i in (a.get("instances") or []) if isinstance(i, dict)]
            try:
                count = int(a.get("count") or len(inst))
            except (TypeError, ValueError):
                count = len(inst)
            first = inst[0] if inst else {}
            name = _zap_text(a.get("alert") or a.get("name"), 140) or f"ZAP alert {pid}"
            cur = by_id.get(pid)
            if cur is not None:
                cur["info"]["instances"] += count
                if risk <= cur["_risk"]:
                    continue
                count = cur["info"]["instances"]
            by_id[pid] = {
                "_risk": risk, "port": port, "vuln_id": f"zap-{pid}", "name": name, "severity": ZAP_RISK[risk], "cvss": 0,
                "source": "zap", "category": "Web finding (ZAP passive)", "kev": 0, "epss": 0,
                "remediation": _zap_text(a.get("solution"), 300) or "Review the ZAP alert and fix the web application.",
                "info": {"url": str(first.get("uri") or site.get("@name") or "")[:500],
                         "evidence": str(first.get("evidence") or "")[:300],
                         "cweid": str(a.get("cweid") or ""), "wascid": str(a.get("wascid") or ""),
                         "instances": count, "alert_ref": str(a.get("alertRef") or "")},
            }
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    out = sorted(by_id.values(), key=lambda r: (order[r["severity"]], -r["info"]["instances"], r["vuln_id"]))
    for r in out:
        r.pop("_risk", None)
    return out[:ZAP_MAX_FINDINGS]


def _zap_launcher(exe):
    """(argv prefix, cwd, env). The release tarball's jar is run with java directly, so the heap limit is exactly
    ZAP_HEAP; anything else (a packaged zap.sh wrapper) runs zap.sh with the limit in _JAVA_OPTIONS, which the JVM
    applies after the wrapper's own -Xmx."""
    import glob
    import shutil as _sh
    real = os.path.realpath(exe)
    home = os.path.dirname(real)
    jars = sorted(glob.glob(os.path.join(home, "zap-*.jar")))
    java = _sh.which("java")
    if jars and java:
        return [java, ZAP_HEAP, "-jar", jars[-1], "-installdir", home], home, dict(os.environ, ZAP_SILENT="1")
    return [exe], home, dict(os.environ, _JAVA_OPTIONS=ZAP_HEAP, ZAP_SILENT="1")


def _free_port():
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so:
        so.bind(("127.0.0.1", 0))
        return so.getsockname()[1]


def zap_command(exe, plan_path, home_dir, port=None):
    """(argv, cwd, env) of one ZAP run: command line, no GUI, no unsolicited requests, its own home directory and
    proxy port (two runs at once must not share either), then the plan."""
    prefix, cwd, env = _zap_launcher(exe)
    cmd = prefix + ["-cmd", "-silent", "-notel", "-dir", home_dir, "-host", "127.0.0.1", "-port", str(port or _free_port())]
    for c in ZAP_CONFIG:
        cmd += ["-config", c]
    return cmd + ["-autorun", plan_path], cwd, env


def zap_probe(ip, port, scheme, timeout=None, include_info=None):
    """OWASP ZAP passive baseline of one web service -> finding records. Bounded by `zap_timeout` (default 180 s,
    at least ZAP_MIN_TIMEOUT): the plan's one-minute spider, a report right after it, a passive wait of at most a
    minute and the final report fit inside it. A run that runs out keeps the alerts of the report written after the
    spider (a scan note says so); it, a run that never reached the site (no report, the spider found no URL, or the
    spider could not fetch its start URL) marks the engine as not having answered, so last scan's ZAP findings on this
    host are not closed by its silence. A spider that could not reach the site is a scan note, not a failed step."""
    exe = sources.tool_exe("zap")
    if not exe:
        return []
    timeout = max(ZAP_MIN_TIMEOUT, int(timeout or _tset("zap_timeout", 180)))   # also refreshes the settings below
    if include_info is None:
        include_info = str((_TSET["s"] or {}).get("zap_include_info") or "0") == "1"
    url = f"{scheme}://{ip}:{port}"
    work = tempfile.mkdtemp(prefix="easm-zap-")
    final_path = os.path.join(work, "zap-report.json")
    partial_path = os.path.join(work, "zap-report-spider.json")
    try:
        plan = os.path.join(work, "plan.yaml")
        with open(plan, "w") as fh:
            fh.write(zap_plan(url, work, os.path.basename(final_path), include_info=include_info,
                              partial_file=os.path.basename(partial_path)))
        cmd, cwd, env = zap_command(exe, plan, os.path.join(work, "home"))
        with _zap_semaphore():
            started = time.time()
            # partial=True: a run ended by its limit still hands back what it printed (the spider's lines)
            out = _run(cmd, timeout=timeout, engine="zap", cwd=cwd, env=env, partial=True)
        report, complete = None, False
        for path, whole in ((final_path, True), (partial_path, False)):
            try:
                with open(path) as fh:
                    report, complete = json.load(fh), whole
                break
            except (OSError, ValueError):
                continue
        sink = _engine_sink.get()
        if report is None:
            if sink is not None:
                sink.add("zap")
            if time.time() - started >= timeout - 1:
                _note("zap", f"ZAP stopped at its {timeout} s limit on {url} before the spider finished: no alerts kept")
            return []
        found = [int(n) for n in re.findall(r"(?i)job spider found (\d+) urls", out or "")]
        failed = _ZAP_SPIDER_FAIL.search(out or "")
        if failed:
            # "Job spider failed to access URL http://h:80 : Connect to https://h:443 [/h] failed: Connect timed out"
            # — the start URL (or the page it redirected to) never answered ZAP: nothing was spidered
            _note("zap", f"ZAP spider could not reach {url}: {failed.group(2).strip()[:120]}")
        if (found and max(found) == 0) or failed or not complete:
            # the site never answered (an empty report proves nothing), or the run was cut before its final report
            if sink is not None:
                sink.add("zap")
            if (found and max(found) == 0) and not failed:
                return []
        items = zap_items(report, port, include_info=include_info)
        if not complete:
            _note("zap", f"ZAP stopped at its {timeout} s limit on {url} during the passive wait: "
                         f"{len(items)} alert{'s' if len(items) != 1 else ''} kept from the spider phase")
        return items
    finally:
        import shutil as _sh
        _sh.rmtree(work, ignore_errors=True)


def _zap_host(ip, web_t, include_info=False):
    """ZAP on a host's first two web services, one after another (one JVM per host at a time)."""
    out = []
    for port, scheme, *_ in web_t[:2]:
        out += zap_probe(ip, port, scheme, include_info=include_info)
    return out


def _origin(url):
    from urllib.parse import urlsplit
    try:
        u = urlsplit(str(url or ""))
        sch = (u.scheme or "").lower()
        return sch, (u.hostname or "").lower(), u.port or {"https": 443, "http": 80}.get(sch)
    except ValueError:
        return None


def deep_web_targets(ip, web_rows, web_t, probed):
    """[(port, scheme, moved_to)] for nikto and ZAP: the web services the web probe got an HTTP answer from, with the
    scheme that answered (not the one guessed from the port), services whose landing page stays on the same origin
    first. `moved_to` is the final URL of a landing page that redirects to another origin (http://h:80 -> https://h:443),
    else None. Without a web probe (`probed` False) the guessed list is all there is."""
    if not probed:
        return [(p, sch, None) for p, sch in web_t]
    stay, moved = [], []
    for w in web_rows:
        port, sch = w.get("port"), w.get("scheme") or "http"
        if not port or not w.get("status"):
            continue
        start = _origin(f"{sch}://{ip}:{port}/")
        fin = _origin(w.get("_final"))
        if fin and start and fin[0] and fin != start:
            moved.append((port, sch, str(w.get("_final"))))
        else:
            stay.append((port, sch, None))
    return stay + moved


# ------------------------------------------------------------------ per-host entry point
def enrich_host(ip, rec, s, profile, phase=lambda m: None, allow_shot=True):
    """Run the enabled web / TLS engines on one host record. Returns a record to merge ({ports, vulns, web}) and,
    under `failed`, the engine binaries that never answered — the scanner must not read their silence as proof
    that last scan's finding on this host is fixed."""
    ports = rec.get("ports") or []
    web_t = web_targets(ports)
    out = {"ports": [], "vulns": [], "web": []}
    silent_ports(ip)   # start clean for this host
    bad = set()
    _engine_sink.set(bad)
    tool_notes = []
    _note_sink.set(tool_notes)
    name = rec.get("hostname") or ""
    probed = bool(web_t and s.get("httpx_enabled", "1") == "1")
    if probed:
        phase(f"web probe ({'httpx' if sources.tool_exe('httpx') else 'curl + whatweb'}) {ip}")
        out["web"], hv = httpx_probe(ip, web_t, hostname=name, s=s)
        out["vulns"] += hv
    if web_t and out["web"] and allow_shot and s.get("screenshot_enabled", "1") == "1":
        phase(f"screenshot {ip}")
        # only the services that answered HTTP: a port curl got nothing from has no page to render
        live = {w["port"] for w in out["web"]}
        shot_why = {}
        shots = screenshot_probe(ip, [(p_, sch) for p_, sch in web_t if p_ in live], hostname=name, why=shot_why)
        if shot_why:
            out["shot_errors"] = shot_why
        for w in out["web"]:
            if w["port"] in shots:
                w["screenshot"] = shots[w["port"]]
    # After httpx, the TLS audit, nikto and the WAF / tech fingerprint are independent of one another. Run one after
    # another they summed to ~110s per host (testssl 45s + nikto 40s per port + wafw00f 40s + whatweb 40s caps); run
    # together the host costs the slowest of them. Results are collected first and merged here, on one thread.
    from .jobctx import JobPool as ThreadPoolExecutor
    tl = tls_ports(ports, web_t)
    tls_on = tl and (s.get("tlsx_enabled", "1") == "1" or s.get("sslscan_enabled", "1") == "1" or s.get("testssl_enabled", "1") == "1")

    # a name the scan was given for this host (a domain seed, nmap's "user" hostname) is checked against the
    # certificate; a reverse-DNS name is not: providers' PTR names rarely appear on a tenant's certificate
    verify_name = name if name and rec.get("hostname_type") == "user" else None
    sslscan_on = s.get("sslscan_enabled", "1") == "1"

    def _one_tls(idx, port):
        return port, tls_probe(ip, port, use_tlsx=s.get("tlsx_enabled", "1") == "1",
                               use_sslscan=sslscan_on,
                               include_testssl=(idx == 0 and s.get("testssl_enabled", "1") == "1"),
                               testssl_timeout=_int(s.get("testssl_timeout"), TESTSSL_TIMEOUT),
                               hostname=name or None, verify_name=verify_name,
                               legacy_probe=not sslscan_on and s.get("tls_legacy_probe", "1") == "1",
                               warn_days=_int(s.get("alert_cert_days"), 30))

    jobs = []

    def _submit(ex, fn, *args):
        # A worker thread has its own context, so the sink set on this thread would be invisible there and a probe
        # that times out in the pool would be lost. Re-binding the host's `bad` set inside the task keeps the
        # failure accounting per host even though pool threads are reused across hosts.
        def _task():
            _engine_sink.set(bad)
            _note_sink.set(tool_notes)
            return fn(*args)
        return ex.submit(_task)

    with ThreadPoolExecutor(max_workers=6) as ex:
        if tls_on:
            phase(f"tls {ip} · {len(tl[:6])} port(s)")
            jobs += [("tls", _submit(ex, _one_tls, i, p)) for i, p in enumerate(tl[:6])]
        # nikto and ZAP go to what answered HTTP, with the scheme it answered with: a guessed http://ip:443, or a port
        # that accepts connections and then says nothing, only ran them into their time limits (nikto's HTTPS
        # handshake has no limit of its own; ZAP's spider waited out a redirect to an https port that never answered).
        deep_t = deep_web_targets(ip, out["web"], web_t, probed)
        if probed and len(deep_t) < len(web_t):
            # a web port the probe got nothing from: nikto / ZAP were not run there, so they prove nothing about it
            bad.update(e for e, on in (("nikto", s.get("nikto_enabled", "1") == "1"),
                                       ("zap", s.get("zap_enabled", "0") == "1" and sources.tool_exe("zap"))) if on)
        if s.get("nikto_enabled", "1") == "1" and deep_t:
            phase(f"nikto {ip}")
            jobs += [("nikto", _submit(ex, nikto_probe, ip, port, scheme)) for port, scheme, _m in deep_t[:2]]
        if s.get("zap_enabled", "0") == "1" and deep_t and sources.tool_exe("zap"):
            answered = {p_ for p_, _s, _m in deep_t}
            zap_t = []
            for port, scheme, moved in deep_t:
                if not moved:
                    zap_t.append((port, scheme))
                    continue
                # a landing page that only redirects: its target is spidered on its own when it is one of this host's
                # answering services; anywhere else (another host, or a port that did not answer) ZAP would only
                # wait on it, so it is skipped and said so
                fin = _origin(moved)
                if not (fin and fin[1] == str(ip).lower() and fin[2] in answered):
                    tool_notes.append({"engine": "zap", "text": f"ZAP skipped {scheme}://{ip}:{port}: it only redirects to "
                                                                f"{moved[:120]}, which the web probe did not reach on this host"})
            if zap_t:
                phase(f"zap {ip}")
                jobs.append(("zap", _submit(ex, _zap_host, ip, zap_t, s.get("zap_include_info") == "1")))
        if out["web"]:
            # works on the httpx rows in place (waf / tech fields only); the TLS merge below touches other fields
            jobs.append(("fp", _submit(ex, _augment_web_fingerprint, ip, out["web"], s, phase)))
        for kind, fut in jobs:
            try:
                res = fut.result()
            except Exception:  # noqa: BLE001 — one probe failing must not drop the others' results
                # The job died, so every engine that job was going to answer for answered with nothing.
                bad.update(_JOB_ENGINES.get(kind, ()))
                continue
            if kind == "tls":
                port, (tls, tv) = res
                if tls and tls.get("intercepted"):
                    out.setdefault("intercepted", {})[port] = tls["intercepted"]
                    for w in out["web"]:
                        if w["port"] == port:
                            w["tls"] = tls
                    continue
                if tls:
                    out["ports"].append({"port": port, "proto": "tcp", "service": "", "product": "", "version": "", "tls": tls,
                                         "source": "tlsx" if sources.tool_exe("tlsx") else "openssl"})
                    out["vulns"] += tv
                    for w in out["web"]:
                        if w["port"] == port:
                            w["tls_grade"] = tls["grade"]
                            w["tls"] = tls
            elif kind in ("nikto", "zap"):
                out["vulns"] += res or []
    for w in out["web"]:
        w.pop("_final", None)   # only for picking nikto / ZAP targets above; not stored
    out["failed"] = bad
    out["silent"] = silent_ports(ip)
    if tool_notes:
        out["tool_notes"] = tool_notes
    return out


def _stamp_web_source(w, engine):
    srcs = {x for x in str(w.get("source") or "").split("+") if x}
    srcs.add(engine)
    w["source"] = "+".join(sorted(srcs))


def _augment_web_fingerprint(ip, web_rows, s, phase):
    """Use-if-installed extras on the primary web service: wafw00f (WAF), whatweb at more depth (tech). The CDN comes
    from the web probe's response headers (cdncheck, a ProjectDiscovery tool, is not used)."""
    primary = web_rows[0]
    url = f"{primary.get('scheme', 'https')}://{ip}:{primary.get('port')}"
    if s.get("wafw00f_enabled", "1") == "1" and sources.tool_exe("wafw00f"):
        phase(f"wafw00f {ip}")
        o = _run([sources.tool_exe("wafw00f"), "-a", "-o", "-", url], timeout=_tset("wafw00f_timeout", 40))
        m = re.search(r"is behind (.+?)(?: WAF| \()", o) or re.search(r"is behind (.+)", o)
        if m:
            waf = m.group(1).strip().rstrip(".")
            for w in web_rows:
                w["waf"] = w.get("waf") or waf
                _stamp_web_source(w, "wafw00f")
    if s.get("whatweb_enabled", "1") == "1" and sources.tool_exe("whatweb"):
        phase(f"whatweb {ip}")
        o = _run([sources.tool_exe("whatweb"), "--log-json=-", "--no-errors", "-a", "1", url], timeout=_tset("whatweb_timeout", 40))
        techs = set()
        for line in o.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            techs |= set((d.get("plugins") or {}).keys())
        drop = {"HTTPServer", "Title", "IP", "Country", "RedirectLocation", "UncommonHeaders", "Strict-Transport-Security"}
        techs = [t for t in sorted(techs) if t not in drop]
        if techs:
            cur = list(primary.get("tech") or [])
            primary["tech"] = list(dict.fromkeys(cur + techs))[:20]
            _stamp_web_source(primary, "whatweb")


# ------------------------------------------------------------------ sub-domain recon (domain targets only)
def _theharvester(osint, domain, emails):
    """theHarvester's (hosts, e-mails) shaped like every other name source here: {host: source}. The e-mails are
    handed to the caller's list on the way, which is why this is a function and not a lambda."""
    hosts, mails = osint.theharvester(domain)
    if emails is not None:
        emails.extend(mails)
    return {n: "theHarvester" for n in hosts}


def subdomains(domain, s, phase=lambda m: None, emails=None, records=None):
    """Passive sub-domain discovery (assetfinder, crt.sh and the keyless OSINT feeds) and resolution (dig). Returns
    [{host, ips, source}].
    Intelligence only — a discovered name is recorded, never auto-scanned, because it is not in the seed list.
    Pass a list as `emails` to also receive the e-mail addresses theHarvester harvested for the same domain, and a list
    as `records` to receive every DNS record (A / AAAA / CNAME / MX / NS / TXT) of the domain and all its names — one
    dnsx pass serves both the address list and the takeover check."""
    domain = (domain or "").lower()
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        return []
    found = {}  # host -> source
    af = sources.tool_exe("assetfinder")
    sfx = sources.tool_exe("subfinder")
    names_on = s.get("subfinder_enabled", "1") == "1"   # the policy's "subfinder" step: subfinder + assetfinder
    sf_on = bool(af) and names_on
    passive_sources = {x.strip().lower() for x in (s.get("passive_sources") or "").split(",")}
    ct_on = "crtsh" in passive_sources

    def _pdsf():
        acc = {}
        for l in _run(subfinder_cmd(sfx, domain, s), timeout=_tset("subfinder_timeout", 150), engine="subfinder").splitlines():
            n = l.strip().lower().lstrip("*.")
            if n == domain or n.endswith("." + domain):
                acc[n] = "subfinder"
        return acc

    def _sf():
        acc = {}
        for l in _run([af, "--subs-only", domain], timeout=_tset("assetfinder_timeout", 120), engine="assetfinder").splitlines():
            n = l.strip().lower().lstrip("*.")
            if n == domain or n.endswith("." + domain):
                acc[n] = "assetfinder"
        return acc

    def _ct():
        return {n: "crt.sh" for n in cached_call("crtsh-subdomains", domain, 86400, lambda: sources.crtsh_names(domain, limit=500))}

    # Every name-harvesting source runs at once: they are independent HTTP/DNS lookups whose results are only unioned
    # afterwards, and serialising them stacked 84 s (subfinder + crt.sh) on top of 57 s (the free OSINT chain) for the
    # same answer. The nested OSINT gather keeps its own pool, so the wall clock is the slowest group, not the sum.
    jobs = []
    if sfx and names_on:
        jobs.append(("subfinder", _pdsf))
    if sf_on:
        jobs.append(("assetfinder", _sf))
    if ct_on:
        jobs.append(("crt.sh", _ct))
    try:
        from . import osint
    except Exception:  # noqa: BLE001 - OSINT breadth is best-effort, never break the scan
        osint = None
    if osint is not None:
        jobs.append(("osint", lambda: osint.gather_subdomains(domain, s, lambda m: None)))
        if s.get("theharvester_enabled", "1") == "1":
            jobs.append(("theHarvester", lambda: _theharvester(osint, domain, emails)))
    if jobs:
        phase("passive sub-domain discovery · " + " + ".join(name for name, _fn in jobs))
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            futs = [ex.submit(fn) for _name, fn in jobs]
            parts = []
            for fut in futs:
                try:
                    parts.append(fut.result() or {})
                except Exception:  # noqa: BLE001 - one source failing must not lose the others' names
                    continue
    else:
        parts = []
    for part in parts:
        for n, src in part.items():
            found.setdefault(n, src)
    names = sorted(found)[:2000]
    ips = {}
    if s.get("dnsx_enabled", "1") == "1":
        # ONE dig pass over the domain and every name found, with every record type. It used to be two: an A-only pass
        # here, then a full-record pass capped at the first 200 names (resolving ones first) — so the names that do NOT
        # resolve, typically dangling CNAMEs, never reached the takeover check.
        recs = dns_records([domain] + names, s, phase, cap=2001)
        for r in recs:
            if r["type"] == "A":
                ips.setdefault(r["host"], []).append(r["value"])
        if records is not None:
            records.extend(recs)
    if not names:
        return []
    # names that resolve first (they are the live ones), then the rest alphabetically
    return [{"host": n, "ips": ips.get(n, []), "source": found.get(n, "assetfinder")}
            for n in sorted(names, key=lambda n: (not ips.get(n), n))]


def pd_resolvers():
    """This machine's own DNS servers as a resolver file for the ProjectDiscovery tools (-r), or None. They default to
    public resolvers (1.1.1.1, 8.8.8.8 ...); asking the machine's own keeps the container's DNS filter (egress.py,
    dnsmasq on 127.0.0.1) in the path of every lookup they make."""
    from . import scanner   # lazy: scanner imports this module
    return scanner.system_resolvers_file()


def subfinder_cmd(exe, domain, s=None):
    """ProjectDiscovery subfinder, passive sources only (no resolution), chaos (ProjectDiscovery's cloud) excluded,
    -duc: no update check."""
    cmd = [exe, "-d", domain, "-silent", "-duc", "-nc", "-timeout", "20", "-max-time", "2", "-es", "chaos"]
    return cmd


def dnsx_cmd(exe, s=None):
    """ProjectDiscovery dnsx over names on stdin: A / AAAA / CNAME / MX / NS / TXT, JSON, through this machine's own
    resolvers. -duc: no update check."""
    cmd = [exe, "-silent", "-json", "-duc", "-nc", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-retry", "2",
           "-t", "50"]
    res = pd_resolvers()
    if res:
        cmd += ["-r", res]
    return cmd


def _dnsx_records(exe, hosts, s, phase):
    phase(f"dnsx records · {len(hosts)} names")
    raw = _run(dnsx_cmd(exe, s), stdin="\n".join(hosts), timeout=_tset("dnsx_timeout", 300), engine="dnsx")
    want, seen, out = set(hosts), set(), []
    for line in (raw or "").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        host = str((d or {}).get("host") or "").lower().rstrip(".")
        if host not in want:
            continue
        for typ, key in (("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname"), ("MX", "mx"), ("NS", "ns"), ("TXT", "txt")):
            for val in (d.get(key) or []):
                val = str(val).strip()
                if typ in ("MX", "NS", "CNAME"):
                    val = val.rstrip(".").lower()
                k = (host, typ, val)
                if val and k not in seen:
                    seen.add(k)
                    out.append({"host": host, "type": typ, "value": val[:300]})
    return out


def dns_records(hosts, s, phase=lambda m: None, cap=2001):
    """Resolve A / AAAA / CNAME / MX / NS / TXT for a set of host names: ProjectDiscovery dnsx when installed (one
    concurrent run), else dig in a few parallel `dig -f` batches; both through this machine's own resolver. Returns
    [{host, type, value}]."""
    import shutil as _sh
    hosts = [h.strip().lower().rstrip(".") for h in dict.fromkeys(hosts) if h and h.strip()][:cap]
    if not hosts:
        return []
    dx = sources.tool_exe("dnsx")
    if dx:
        return _dnsx_records(dx, hosts, s, phase)
    exe = _sh.which("dig")
    if not exe:
        return []
    phase(f"dig records · {len(hosts)} names")
    types = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")
    lines = [f"{h} {t} +noall +answer +time=3 +tries=2" for h in hosts for t in types]
    batches = max(1, min(16, len(lines) // 200 + 1))
    chunks = [lines[i::batches] for i in range(batches)]

    def _batch(chunk):
        tf = tempfile.NamedTemporaryFile("w", suffix=".dig", delete=False)
        try:
            tf.write("\n".join(chunk) + "\n")
            tf.close()
            return _run([exe, "-f", tf.name], timeout=_tset("dig_timeout", 60) + len(chunk) // 4, engine="dig")
        finally:
            try:
                os.unlink(tf.name)
            except OSError:
                pass
    from .jobctx import JobPool
    with JobPool(max_workers=len(chunks)) as ex:
        outs = list(ex.map(_batch, chunks))
    want, seen, out = set(hosts), set(), []
    for text in outs:
        for line in text.splitlines():
            parts = line.split(None, 4)
            if len(parts) < 5 or parts[2] != "IN" or parts[3] not in types:
                continue
            host, typ, val = parts[0].lower().rstrip("."), parts[3], parts[4].strip()
            if host not in want:
                continue
            if typ == "MX":
                val = val.split()[-1]
            if typ in ("MX", "NS", "CNAME"):
                val = val.rstrip(".").lower()
            if typ == "TXT":
                val = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', val)) or val
            key = (host, typ, val)
            if key in seen:
                continue
            seen.add(key)
            out.append({"host": host, "type": typ, "value": val[:300]})
    return out


def _ripestat_prefixes(asn):
    """Announced IPv4 prefixes for an AS number via RIPEstat (keyless, reliable). Returns [cidr, ...]."""
    data, _ = sources._get(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}", timeout=25, retries=2)
    pref = ((data or {}).get("data") or {}).get("prefixes") or []
    return [p["prefix"] for p in pref if p.get("prefix") and ":" not in p["prefix"]]


def _asn_of_ip(ip):
    from . import intel
    if not intel.may_lookup(ip)[0]:
        return None   # no routing record outside the public address space (or an offline install)
    data, _ = sources._get(f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}", timeout=20, retries=2)
    asns = ((data or {}).get("data") or {}).get("asns") or []
    return str(asns[0]["asn"]) if asns else None


def asn_cidrs(seed, s):
    """Expand an ASN (AS9498), an IP, or an org name to its announced CIDRs. Returns [cidr, ...].
    Source is RIPEstat (keyless). An organisation name is not expanded: that needed ProjectDiscovery asnmap."""
    seed = (seed or "").strip()
    if not seed or s.get("asnmap_enabled", "1") != "1":
        return []

    def _compute():
        asn = None
        m = re.fullmatch(r"(?i)as(\d+)", seed)
        if m:
            asn = m.group(1)
        elif re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", seed):
            asn = _asn_of_ip(seed)
        if asn:
            return _ripestat_prefixes(asn)
        return []
    cidrs = cached_call("asn-cidrs", seed.lower(), 86400, _compute) or []
    return sorted({c for c in cidrs if not c.startswith(("0.", "127."))})


def _int(value, default):
    try:
        return int(value) if value not in (None, "") else default
    except (TypeError, ValueError):
        return default


def _on(s, key, default="0"):
    return str((s or {}).get(key, default)) == "1"


def crawl_ready(s):
    """True when the crawl step has something to run: the step is on and hakrawler, or a switched-on gospider /
    xnLinkFinder, is installed."""
    if not _on(s, "katana_enabled", "1"):
        return False
    return bool(sources.tool_exe("hakrawler")
                or (_on(s, "gospider_enabled") and sources.tool_exe("gospider"))
                or (_on(s, "xnlinkfinder_enabled") and sources.tool_exe("xnlinkfinder")))


def _url_host(u):
    from urllib.parse import urlparse
    try:
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


def _http_urls(text):
    """Every http(s) URL in a tool's output, one per line at most (the last one: gospider without -q prefixes its
    lines with "[source] - [code-200] - ")."""
    out = []
    for line in (text or "").splitlines():
        hits = re.findall(r"https?://[^\s\"'<>]+", line)
        if hits:
            out.append(hits[-1].rstrip(".,;)]"))
    return out


def katana_cmd(exe, listfile, timeout):
    """ProjectDiscovery katana, standard (non-headless) mode: same host only (-fs fqdn), 2 levels, JavaScript files
    parsed for endpoints, no form filling, stops by itself after `timeout` - 15 s (-ct) and prints what it found.
    -duc: no update check; DNS through this machine's own resolvers."""
    cmd = [exe, "-list", listfile, "-silent", "-duc", "-nc", "-jc", "-d", "2", "-c", "10", "-timeout", "10", "-rl", "80",
           "-fs", "fqdn", "-ct", f"{max(10, int(timeout) - 15)}s"]
    res = pd_resolvers()
    if res:
        cmd += ["-r", res]
    return cmd


def _katana(exe, base_urls, timeout):
    tf = tempfile.NamedTemporaryFile("w", suffix=".txt", prefix="katana-", delete=False)
    try:
        tf.write("\n".join(base_urls) + "\n")
        tf.close()
        out = _run(katana_cmd(exe, tf.name, timeout), timeout=timeout, engine="katana")
        return [l.strip() for l in (out or "").splitlines() if l.strip().lower().startswith("http")]
    finally:
        try:
            os.unlink(tf.name)
        except OSError:
            pass


def _hakrawler(exe, base_urls, timeout):
    # -timeout is per start URL, so hakrawler stops each crawl by itself and prints what it found; the outer limit is
    # only the backstop. -d 2 like katana, -u unique URLs, same host only (no -subs).
    per_url = max(10, int(timeout) // max(1, len(base_urls)) - 5)
    out = _run([exe, "-d", "2", "-t", "8", "-insecure", "-u", "-timeout", str(per_url)], stdin="\n".join(base_urls),
               timeout=timeout, engine="hakrawler")
    return [l.strip() for l in out.splitlines() if l.strip().lower().startswith("http")]


def gospider_crawl(base_urls, timeout=None):
    """gospider (jaeles-project/gospider) over the start URLs: links, forms, JS files and the URLs inside them,
    robots.txt. Stays on each start URL's own site: no -a / --other-source (Wayback, CommonCrawl, VirusTotal, OTX),
    no --include-subs / --subs, no redirects followed (--no-redirect), and --whitelist-domain when every start URL is
    on the same host. What it printed before its time limit is kept."""
    exe = sources.tool_exe("gospider")
    if not exe or not base_urls:
        return []
    timeout = timeout or _tset("gospider_timeout", 60)
    hosts = {_url_host(u) for u in base_urls}
    with tempfile.NamedTemporaryFile("w", suffix=".txt", prefix="gospider-", delete=False) as tf:
        tf.write("\n".join(base_urls) + "\n")
    try:
        cmd = [exe, "-S", tf.name, "-d", "2", "-c", "5", "-t", str(min(8, max(1, len(base_urls)))),
               "-m", "10", "-q", "--no-redirect"]
        if len(hosts) == 1 and next(iter(hosts)):
            cmd += ["--whitelist-domain", next(iter(hosts))]
        out = _run(cmd, timeout=timeout, engine="gospider", partial=True)
    finally:
        try:
            os.remove(tf.name)
        except OSError:
            pass
    return [u for u in _http_urls(out) if _url_host(u) in hosts]


_LINKFIND_SKIP = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|bmp|css|woff2?|ttf|eot|otf|mp4|mp3|webm|pdf|zip|gz|"
                            r"tar|rar|7z|exe|dmg|iso)(?:[?#]|$)", re.I)


def _page_ext(url, ctype):
    from urllib.parse import urlparse
    path = urlparse(url).path.lower()
    if "javascript" in ctype or path.endswith((".js", ".mjs")):
        return ".js"
    if path.endswith(".json") or "json" in ctype:
        return ".json"
    return ".html"


def xnlinkfinder_links(page_urls, timeout=None, max_pages=None):
    """Endpoints that xnLinkFinder finds in the HTML / JavaScript of the given pages. The pages are fetched here with
    `_get_same_host` (a redirect off the host ends the fetch) and handed to xnLinkFinder as a folder of files, so
    xnLinkFinder itself requests nothing; its output is scoped to the page's own host (-sp / -sf) and anything off
    that host is dropped. Returns absolute same-host URLs."""
    from urllib.parse import urljoin, urlparse
    exe = sources.tool_exe("xnlinkfinder")
    page_urls = [u for u in dict.fromkeys(page_urls or []) if u.lower().startswith("http") and not _LINKFIND_SKIP.search(u)]
    if not exe or not page_urls:
        return []
    budget = timeout or _tset("xnlinkfinder_timeout", 60)
    deadline = time.monotonic() + budget
    page_urls = page_urls[:max_pages or _tset("xnlinkfinder_pages", 30)]
    by_origin = {}
    for u in page_urls:
        p = urlparse(u)
        by_origin.setdefault(f"{p.scheme}://{p.netloc}", []).append(u)
    found = []
    with tempfile.TemporaryDirectory(prefix="xnlf-") as root:
        def fetch(arg):
            i, url, folder = arg
            if time.monotonic() > deadline:
                return
            try:
                r = _get_same_host(url, timeout=min(8, max(2, int(deadline - time.monotonic()))))
                if r is None or r.status_code >= 400:
                    return
                body = r.raw.read(_SNAP_BYTES, decode_content=True) or b""
                ext = _page_ext(url, (r.headers.get("content-type") or "").lower())
                r.close()
            except Exception:  # noqa: BLE001 - one page failing never stops the others
                return
            if body:
                with open(os.path.join(folder, f"p{i:04d}{ext}"), "wb") as fh:
                    fh.write(body)
        jobs = []
        for n, (origin, urls) in enumerate(by_origin.items()):
            folder = os.path.join(root, f"o{n}")
            os.makedirs(folder)
            jobs += [(i, u, folder) for i, u in enumerate(urls)]
        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(fetch, jobs))
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TZ", "PYTHONPATH")}
        env["HOME"] = root
        for n, origin in enumerate(by_origin):
            folder = os.path.join(root, f"o{n}")
            left = int(deadline - time.monotonic())
            if left < 3 or not os.listdir(folder):
                continue
            host = urlparse(origin).hostname or ""
            out = _run([exe, "-i", folder, "-sp", origin, "-sf", host, "-d", "1", "-o", "cli",
                        "-op", os.path.join(root, f"params{n}.txt"), "-nb"],
                       timeout=left, engine="xnlinkfinder", partial=True, env=env, cwd=root)
            for line in out.splitlines():
                link = line.strip()
                if not link or " " in link:
                    continue
                if link.startswith("//"):
                    link = urlparse(origin).scheme + ":" + link
                elif link.startswith("/"):
                    link = urljoin(origin + "/", link)
                elif not link.lower().startswith(("http://", "https://")):
                    continue
                if _url_host(link) == host.lower() and not _LINKFIND_SKIP.search(link):
                    found.append(link)
    return list(dict.fromkeys(found))


def katana_crawl(base_urls, s, timeout=None, cap=1000):
    """Crawl live web services for extra same-site pages. ProjectDiscovery katana (hakrawler when katana is
    missing); gospider beside it when `gospider_enabled` is 1, both at once; then,
    when `xnlinkfinder_enabled` is 1, xnLinkFinder pulls the endpoints out of the start pages and the crawled HTML /
    JavaScript. Returns a de-duped list of discovered URLs on the start URLs' own hosts."""
    if not base_urls or not _on(s, "katana_enabled", "1"):
        return []
    if timeout is None:
        timeout = _int(s.get("katana_timeout"), 90)
    kat = sources.tool_exe("katana")
    hak = None if kat else sources.tool_exe("hakrawler")   # hakrawler is katana's fallback
    gos = _on(s, "gospider_enabled") and sources.tool_exe("gospider")
    xnl = _on(s, "xnlinkfinder_enabled") and sources.tool_exe("xnlinkfinder")
    if not (kat or hak or gos or xnl):
        return []
    hosts = {_url_host(u) for u in base_urls}
    urls = []
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = []
        if kat:
            futs.append(ex.submit(_katana, kat, base_urls, timeout))
        if hak:
            futs.append(ex.submit(_hakrawler, hak, base_urls, timeout))
        if gos:
            futs.append(ex.submit(gospider_crawl, base_urls, _int(s.get("gospider_timeout"), 0) or None))
        for f in futs:
            try:
                urls += f.result()
            except Exception:  # noqa: BLE001 - one crawler failing keeps the other's pages
                pass
    urls = [u for u in dict.fromkeys(urls) if _url_host(u) in hosts]
    if xnl:
        try:
            urls += xnlinkfinder_links(list(base_urls) + urls, _int(s.get("xnlinkfinder_timeout"), 0) or None,
                                       _int(s.get("xnlinkfinder_pages"), 0) or None)
        except Exception:  # noqa: BLE001
            pass
    return [u for u in dict.fromkeys(urls) if _url_host(u) in hosts][:cap]


# ------------------------------------------------------------------ page snapshots (HTML, favicon, login form, e-mails)
_SNAP_BYTES = 300_000      # cap per page: a snapshot is evidence, not a crawl
_FAV_BYTES = 200_000
_UA = "Mozilla/5.0 (compatible; AetherEASM/1.0; +attack-surface-inventory)"


def _murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32 — the favicon hash format used by Shodan and Censys (hash of the base64 of the icon)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & 0xFFFFFFFF
    n = len(data)
    rounded = n & ~3
    for i in range(0, rounded, 4):
        k = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    k = 0
    tail = n & 3
    if tail >= 3:
        k ^= data[rounded + 2] << 16
    if tail >= 2:
        k ^= data[rounded + 1] << 8
    if tail >= 1:
        k ^= data[rounded]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def favicon_hash(content: bytes):
    """Shodan-style favicon hash: signed murmur3 of the base64 (with newlines) of the icon bytes."""
    import base64
    h = _murmur3_32(base64.encodebytes(content))
    return h - 0x100000000 if h >= 0x80000000 else h


def _text_of(html: str) -> str:
    """Visible text only (scripts, styles and tags removed, whitespace collapsed) — the basis of change detection."""
    t = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", html)
    t = re.sub(r"(?s)<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", t).strip().lower()


def _get_same_host(url, timeout=8, max_redirects=5):
    """GET that follows redirects ONLY while they stay on the same host name (scheme / port may change).

    requests' allow_redirects=True follows a Location anywhere — a scanned service answering 302 to
    http://169.254.169.254/latest/meta-data/ (cloud metadata), to localhost, or to any third party would have been
    fetched from inside the scanner and its body stored and served back by /api/easm/page-html (SSRF). A redirect
    off the host ends the fetch. Returns the final streamed Response, or None."""
    import requests
    from urllib.parse import urljoin, urlparse
    host = (urlparse(url).hostname or "").lower()
    cur = url
    for _ in range(max_redirects + 1):
        r = requests.get(cur, timeout=timeout, verify=False, allow_redirects=False, headers={"User-Agent": _UA}, stream=True)
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
            nxt = urljoin(cur, r.headers["location"])
            p = urlparse(nxt)
            r.close()
            if p.scheme not in ("http", "https") or (p.hostname or "").lower() != host:
                return None
            cur = nxt
            continue
        return r
    return None


def page_snapshot(ip, port, scheme, hostname=None, domains=(), snap_dir=None, timeout=8):
    """Fetch one web service's landing page once and record what it shows: a hash of its visible text (change
    detection), a gzipped HTML copy, the favicon hash, whether it presents a login form, and any e-mail addresses on
    it that belong to the seed's domains. Passive-safe: one GET per URL, no forms submitted, no credentials tried.
    Returns a dict, or None when the service did not answer."""
    import gzip
    import urllib3
    from urllib.parse import urljoin, urlparse
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    host = hostname or ip
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    base = f"{scheme}://{host}:{port}/"
    try:
        r = _get_same_host(base, timeout=timeout)
        if r is None:
            return None
        raw = r.raw.read(_SNAP_BYTES, decode_content=True) if r.raw else b""
        r.close()
    except Exception:  # noqa: BLE001
        return None
    html = raw.decode("utf-8", errors="ignore")
    text = _text_of(html)
    out = {"url": r.url or base, "status": r.status_code, "body_hash": hashlib.sha256(text.encode("utf-8")).hexdigest(),
           "login_form": 1 if re.search(r"<input[^>]+type\s*=\s*[\"']?password", html, re.I) else 0,
           "favicon_hash": None, "snapshot_path": None, "emails": []}
    # favicon: the declared icon, else the conventional /favicon.ico
    m = re.search(r"<link[^>]+rel\s*=\s*[\"'](?:shortcut )?icon[\"'][^>]*href\s*=\s*[\"']([^\"']+)", html, re.I)
    fav_url = urljoin(out["url"], m.group(1)) if m else urljoin(out["url"], "/favicon.ico")
    try:
        # the favicon may be declared on any host (a CDN); only fetch it from the scanned service itself
        fr = _get_same_host(fav_url, timeout=timeout) if (urlparse(fav_url).hostname or "").lower() == (urlparse(base).hostname or "").lower() else None
        if fr is None:
            raise ValueError("off-host favicon")
        fbytes = fr.raw.read(_FAV_BYTES, decode_content=True) if fr.raw else b""
        fr.close()
        if fr.status_code == 200 and fbytes and not fbytes.lstrip().startswith(b"<"):
            out["favicon_hash"] = favicon_hash(fbytes)
    except Exception:  # noqa: BLE001
        pass
    # e-mail addresses printed on the page, kept only when they belong to one of the seed's domains
    doms = {d.lower().lstrip("@") for d in domains if d}
    found = set()
    for em in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html):
        dom = em.split("@", 1)[1].lower().rstrip(".")
        if any(dom == d or dom.endswith("." + d) for d in doms):
            found.add(em.lower())
    out["emails"] = sorted(found)[:50]
    # the HTML itself, gzipped, so the operator can look at exactly what was served
    if snap_dir:
        try:
            os.makedirs(snap_dir, exist_ok=True)
            path = os.path.join(snap_dir, f"{ip.replace(':', '_')}_{port}.html.gz")
            with gzip.open(path, "wb") as fh:
                fh.write(raw)
            out["snapshot_path"] = path
        except OSError:
            pass
    return out


# ------------------------------------------------------------------ site mirror: every HTML page a site serves
_LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#>]+)""", re.I)
_SKIP_EXT = re.compile(r"\.(css|m?js|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|otf|eot|pdf|zip|gz|json|xml|txt|mp4|mp3|avi|mov)(\?|$)", re.I)


def _norm_url(u):
    """Comparable form of a URL: lower-case scheme and host, default port and fragment dropped, no trailing slash."""
    from urllib.parse import urlparse
    p = urlparse(u)
    scheme = p.scheme.lower()
    netloc = p.netloc.lower()
    if (scheme == "http" and netloc.endswith(":80")) or (scheme == "https" and netloc.endswith(":443")):
        netloc = netloc.rsplit(":", 1)[0]
    path = p.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    return f"{scheme}://{netloc}{path}" + (f"?{p.query}" if p.query else "")


def _fetch_html(url, snap_dir, timeout=8):
    """One GET of a page. Returns (info, html): info is None when the URL is not an HTML page or did not answer."""
    import gzip
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        r = _get_same_host(url, timeout=timeout)
        if r is None:
            return None, ""
        raw = r.raw.read(_SNAP_BYTES, decode_content=True) if r.raw else b""
        r.close()
    except Exception:  # noqa: BLE001
        return None, ""
    ctype = (r.headers.get("content-type") or "").split(";")[0].strip().lower()
    if r.status_code >= 400:   # an error page is not the site's content: never mirror it
        return None, ""
    if not raw or ("html" not in ctype and not raw.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))):
        return None, ""
    html = raw.decode("utf-8", errors="ignore")
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    path = None
    try:
        os.makedirs(snap_dir, exist_ok=True)
        path = os.path.join(snap_dir, f"{hashlib.sha1(_norm_url(r.url or url).encode()).hexdigest()}.html.gz")
        with gzip.open(path, "wb") as fh:
            fh.write(raw)
    except OSError:
        path = None
    info = {"url": url, "final_url": r.url or url, "html_path": path, "body_hash": hashlib.sha256(_text_of(html).encode()).hexdigest(),
            "size": len(raw), "status": r.status_code, "title": (m.group(1).strip() if m else "")[:200],
            "content_type": ctype or "text/html"}
    return info, html


def mirror_site(start, snap_dir, max_pages=100, max_depth=3, timeout=8):
    """Follow a site's own links (same host only, HTML pages only, no forms submitted) from `start`, up to `max_depth`
    clicks deep and `max_pages` pages, and keep each page's HTML. Returns {url: info}."""
    from collections import deque
    from urllib.parse import urljoin, urlparse
    host = urlparse(start).netloc.lower()
    seen, out = set(), {}
    queue = deque([(start, 0)])
    while queue and len(out) < max_pages:
        url, depth = queue.popleft()
        key = _norm_url(url)
        if key in seen:
            continue
        seen.add(key)
        info, html = _fetch_html(url, snap_dir, timeout)
        if not info:
            continue
        out[url] = info
        if depth >= max_depth:
            continue
        for m in _LINK_RE.finditer(html):
            href = m.group(1).strip()
            if not href or href.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
                continue
            absu = urljoin(info["final_url"], href)
            p = urlparse(absu)
            if p.scheme not in ("http", "https") or p.netloc.lower() != host or _SKIP_EXT.search(p.path or ""):
                continue
            if _norm_url(absu) not in seen:
                queue.append((absu, depth + 1))
    return out


def mirror_pages(urls, snap_dir, workers=4):
    """HTML for a list of already-known page URLs (for example what katana found). Returns {url: info}."""
    from .jobctx import JobPool as _TPE

    def one(url):
        info, _html = _fetch_html(url, snap_dir)
        return url, info
    out = {}
    with _TPE(max_workers=max(1, min(workers, len(urls) or 1))) as ex:
        for url, info in ex.map(one, list(dict.fromkeys(urls))):
            if info:
                out[url] = info
    return out
