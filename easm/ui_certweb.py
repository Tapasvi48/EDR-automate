"""Certificates and web-exposure views (read-only).

GET /api/easm/certificates      every certificate the scans read (ports.tls, plus web.tls where the port has none),
                                paged / sorted / searched on the server, with summary buckets for the whole scope:
                                expiry (expired, <7d, <30d, <90d, later, unknown), self-signed, wildcard, weak
                                protocol, grade, issuer and certificates shared by several endpoints (same serial).
GET /api/easm/web/summary       web services at a glance: status codes, missing security headers, TLS grades, top
                                technologies, top page titles (admin / login panels), plain-HTTP services.
GET /api/easm/web/exposure      the web services behind any of those numbers (filtered list for the drill-down).

The certificate list used to be assembled in the browser from /web?size=500 and /ports?size=500, so a surface with
more than 500 TLS ports silently lost certificates. Everything here reads the database directly and never writes."""
import json
import math
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Request

from . import db

router = APIRouter()

# expiry buckets, in display order: key, label, test on days-left (None = no expiry date known)
BUCKETS = [
    ("expired", "Expired", lambda d: d < 0),
    ("d7", "< 7 days", lambda d: 0 <= d < 7),
    ("d30", "7–30 days", lambda d: 7 <= d < 30),
    ("d90", "30–90 days", lambda d: 30 <= d < 90),
    ("later", "90+ days", lambda d: d >= 90),
]
_WEAK_PROTOS = {"SSL2", "SSL3", "TLS1", "TLS1.0", "TLS1.1"}
_CN_RE = re.compile(r"(?i)(?:^|[,/]\s*)CN\s*=\s*([^,/]+)")
_SIZE_MAX = 1000


def _int(v, default, lo, hi):
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _jload(raw, default=None):
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def _jlist(raw):
    v = _jload(raw, [])
    return [x for x in v if isinstance(x, (str, int, float))] if isinstance(v, list) else []


def _parse_dt(v):
    """An expiry date as the engines store it (ISO 8601, 'Z' suffix, or openssl's 'Jan  5 09:07:40 2027 GMT')."""
    if not v:
        return None
    s = str(v).strip()
    for fn in (lambda x: datetime.fromisoformat(x.replace("Z", "+00:00")),
               lambda x: datetime.strptime(x.replace("  ", " "), "%b %d %H:%M:%S %Y %Z"),
               lambda x: datetime.strptime(x[:10], "%Y-%m-%d")):
        try:
            d = fn(s)
        except (ValueError, TypeError):
            continue
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    return None


def _norm_proto(p):
    return str(p or "").upper().replace(" ", "").replace("V", "").replace("_", ".")


def _common_name(subject):
    s = str(subject or "").strip()
    m = _CN_RE.search(s)
    if m:
        return m.group(1).strip()
    if "=" in s and "," not in s:
        return s.split("=", 1)[1].strip()
    return s


def bucket_of(days):
    if days is None:
        return "unknown"
    for key, _label, test in BUCKETS:
        if test(days):
            return key
    return "unknown"


def cert_from(raw, ip, port, now=None):
    """One certificate record from a stored TLS blob, or None when the blob holds no certificate (empty, malformed,
    or a TLS-inspecting proxy's re-signed session). Days left are counted from the expiry date when one is stored, so
    they stay right between scans; the scan-time days_left is the fallback."""
    t = _jload(raw, None)
    if not isinstance(t, dict) or not t or t.get("intercepted"):
        return None
    if not any(t.get(k) for k in ("subject", "issuer", "expires", "not_valid_after", "not_after", "serial", "days_left")):
        return None
    now = now or datetime.now(timezone.utc)
    exp = t.get("expires") or t.get("not_valid_after") or t.get("not_after") or None
    days = None
    dt = _parse_dt(exp)
    if dt is not None:
        days = math.floor((dt - now).total_seconds() / 86400)
    elif t.get("days_left") is not None:
        try:
            days = int(float(t["days_left"]))
        except (TypeError, ValueError):
            days = None
    cn = _common_name(t.get("subject"))
    sans = t.get("sans") if isinstance(t.get("sans"), list) else []
    protos = t.get("protocols") if isinstance(t.get("protocols"), list) else []
    if not protos and t.get("tls_version"):
        protos = [str(t["tls_version"])]
    weak = sorted({str(p) for p in protos if _norm_proto(p) in _WEAK_PROTOS})
    self_signed = bool(t.get("self_signed"))
    issuer = str(t.get("issuer") or "").strip()[:200]
    serial = str(t.get("serial") or "").strip()
    sig = str(t.get("sig_algo") or "")
    return {
        "key": f"{ip}:{port}", "ip": ip, "port": port, "name": f"{ip}-tcp-{port}",
        "cn": cn or f"CN={ip}", "sans": [str(x) for x in sans[:20]],
        "issuer": "Self-signed" if self_signed else (issuer or "Unknown issuer"), "issuer_raw": issuer,
        "self_signed": self_signed,
        "wild": cn.startswith("*") or any(str(x).startswith("*") for x in sans),
        "expires": exp, "days": days, "bucket": bucket_of(days),
        "serial": serial or "—", "ksize": str(t.get("key") or "") or "—",
        "sig": sig.upper().replace("-WITH-", " with ") if sig else "—",
        "proto": str(protos[0]) if protos else "—", "protocols": [str(p) for p in protos],
        "weak": bool(weak), "weak_protocols": weak,
        "grade": str(t.get("grade") or "").strip().upper(),
    }


def _load_certs(ips=None):
    """Every certificate in scope: open TLS ports, plus web rows that carry TLS for a port without it."""
    where_ip, prm = "", []
    if ips:
        where_ip = f" AND {{a}}.ip IN ({','.join('?' * len(ips))})"
        prm = list(ips)
    q1 = f"""SELECT p.ip, p.port, p.tls, p.first_seen, p.last_seen, h.asn, h.hostname FROM ports p LEFT JOIN hosts h ON h.ip=p.ip
             WHERE p.state='open' AND p.tls IS NOT NULL AND p.tls NOT IN ('', '{{}}', 'null'){where_ip.format(a='p')}"""
    q2 = f"""SELECT w.ip, w.port, w.tls, w.first_seen, w.last_seen, h.asn, h.hostname FROM web w LEFT JOIN hosts h ON h.ip=w.ip
             WHERE w.tls IS NOT NULL AND w.tls NOT IN ('', '{{}}', 'null'){where_ip.format(a='w')}
               AND NOT EXISTS (SELECT 1 FROM ports p WHERE p.ip=w.ip AND p.port=w.port AND p.state='open'
                               AND p.tls IS NOT NULL AND p.tls NOT IN ('', '{{}}', 'null'))"""
    now = datetime.now(timezone.utc)
    out, intercepted = [], 0
    for r in db.rows(q1, prm) + db.rows(q2, prm):
        c = cert_from(r["tls"], r["ip"], r["port"], now)
        if c is None:
            if '"intercepted"' in str(r["tls"] or ""):
                intercepted += 1
            continue
        c.update({"first": r.get("first_seen"), "last": r.get("last_seen"), "asn": r.get("asn") or "",
                  "hostname": r.get("hostname") or ""})
        out.append(c)
    # certificates seen on more than one endpoint: same serial from the same issuer
    groups = {}
    for c in out:
        if c["serial"] != "—":
            groups.setdefault((c["issuer_raw"].lower(), c["serial"].lower()), []).append(c)
    for g in groups.values():
        for c in g:
            c["shared_n"] = len(g)
    for c in out:
        c.setdefault("shared_n", 1)
    return out, groups, intercepted


def _summary(certs, groups, intercepted):
    b = {k: 0 for k, _l, _t in BUCKETS}
    b["unknown"] = 0
    grades, issuers = {}, {}
    for c in certs:
        b[c["bucket"]] += 1
        grades[c["grade"] or "—"] = grades.get(c["grade"] or "—", 0) + 1
        issuers[c["issuer"]] = issuers.get(c["issuer"], 0) + 1
    shared = [g for g in groups.values() if len(g) > 1]
    shared.sort(key=lambda g: (-len(g), g[0]["cn"]))
    return {
        "total": len(certs),
        "buckets": b,
        "bucket_labels": dict([(k, l) for k, l, _t in BUCKETS] + [("unknown", "No expiry date")]),
        "self_signed": sum(1 for c in certs if c["self_signed"]),
        "wildcard": sum(1 for c in certs if c["wild"]),
        "weak": sum(1 for c in certs if c["weak"]),
        "grades": dict(sorted(grades.items(), key=lambda kv: (kv[0] == "—", kv[0]))),
        "issuers": [{"name": k, "n": n} for k, n in sorted(issuers.items(), key=lambda kv: (-kv[1], kv[0].lower()))],
        "shared_certs": len(shared),
        "shared_endpoints": sum(len(g) for g in shared),
        "shared": [{"serial": g[0]["serial"], "cn": g[0]["cn"], "issuer": g[0]["issuer"], "n": len(g),
                    "hosts": len({c["ip"] for c in g}), "endpoints": [c["key"] for c in g[:12]]} for g in shared[:25]],
        "intercepted": intercepted,
    }


_SORTS = {
    "days": lambda c: (c["days"] is None, c["days"] if c["days"] is not None else 0),
    "cn": lambda c: c["cn"].lower(), "name": lambda c: (c["ip"], c["port"]), "ip": lambda c: (c["ip"], c["port"]),
    "issuer": lambda c: c["issuer"].lower(), "asn": lambda c: c["asn"], "expires": lambda c: (c["days"] is None, c["days"] or 0),
    "grade": lambda c: (not c["grade"], c["grade"]), "proto": lambda c: c["proto"], "sig": lambda c: c["sig"],
    "ksize": lambda c: c["ksize"], "first": lambda c: c["first"] or "", "last": lambda c: c["last"] or "",
    "shared": lambda c: -c["shared_n"],
}


def _ip_key(ip):
    try:
        return tuple(int(x) for x in str(ip).split("."))
    except ValueError:
        return (999, str(ip))


@router.get("/api/easm/certificates")
def certificates(request: Request):
    """All certificates, filtered / sorted / paged on the server, with summary buckets over the whole scope.

    Scope: `ips` (comma list, e.g. a domain's addresses). Filters: `bucket` (expired|d7|d30|d90|later|unknown, several
    joined with |), `issuer` (exact, | for several), `self_signed=1`, `wildcard=1`, `weak=1`, `shared=1`, `serial`,
    `grade` (| for several), `q` (address, host name, CN, SAN, issuer, serial). Sort: `sort` + `dir`.
    Column filters cf_<col> / cq_<col> and ?values=<col> as in ui_filters."""
    from . import ui_filters
    p = ui_filters.strip_own(dict(request.query_params), "certs")
    ips = [x.strip() for x in str(p.get("ips") or "").split(",") if x.strip()][:5000]
    from .ui_dashboards import _scope_ips, scope_params   # seed / ASN / country scope, as a Dashboards link carries it
    sc = scope_params(p)
    if sc:
        scoped = set(_scope_ips(sc) or [])
        ips = [x for x in ips if x in scoped] if ips else sorted(scoped)
        ips = ips or ["-"]          # a scope with no hosts has no certificates (never "no scope = everything")
    certs, groups, intercepted = _load_certs(ips or None)
    summary = _summary(certs, groups, intercepted)
    rows = certs
    if p.get("bucket"):
        want = {x for x in str(p["bucket"]).split("|") if x}
        rows = [c for c in rows if c["bucket"] in want]
    if p.get("issuer"):
        want = {x.lower() for x in str(p["issuer"]).split("|") if x}
        rows = [c for c in rows if c["issuer"].lower() in want]
    if p.get("grade"):
        want = {x.upper() for x in str(p["grade"]).split("|") if x}
        rows = [c for c in rows if (c["grade"] or "—") in want]
    for flag, test in (("self_signed", lambda c: c["self_signed"]), ("wildcard", lambda c: c["wild"]),
                       ("weak", lambda c: c["weak"]), ("shared", lambda c: c["shared_n"] > 1)):
        if str(p.get(flag) or "") in ("1", "true"):
            rows = [c for c in rows if test(c)]
    if p.get("serial"):
        s = str(p["serial"]).lower()
        rows = [c for c in rows if c["serial"].lower() == s]
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [c for c in rows if q in " ".join([c["ip"], f"{c['ip']}:{c['port']}", c["name"], c["cn"], c["hostname"],
                                                  c["issuer"], c["issuer_raw"], c["serial"], c["proto"], c["sig"],
                                                  c["asn"], " ".join(c["sans"])]).lower()]
    rows = ui_filters.py_apply(rows, p, "certs")
    if p.get("values"):
        return ui_filters.py_values(rows, p, "certs")
    sort = p.get("sort") if p.get("sort") in _SORTS else "days"
    desc = p.get("dir") == "desc"
    rows = sorted(rows, key=lambda c: (_ip_key(c["ip"]), c["port"]))            # stable tie-break
    if sort == "days":
        known = sorted((c for c in rows if c["days"] is not None), key=lambda c: c["days"], reverse=desc)
        rows = known + [c for c in rows if c["days"] is None]                    # no expiry date: always last
    elif sort in ("ip", "name"):
        rows = sorted(rows, key=lambda c: (_ip_key(c["ip"]), c["port"]), reverse=desc)
    else:
        rows = sorted(rows, key=_SORTS[sort], reverse=desc)
    size = _int(p.get("size"), 50, 1, _SIZE_MAX)
    pages = max(1, -(-len(rows) // size))
    page = _int(p.get("page"), 1, 1, pages)
    out_rows = []
    for c in rows[(page - 1) * size: page * size]:
        c = dict(c)
        c.pop("issuer_raw", None)
        out_rows.append(c)
    return {"total": len(rows), "page": page, "size": size, "rows": out_rows, "summary": summary,
            "sort": sort, "dir": "desc" if desc else "asc"}


# ------------------------------------------------------------------ web exposure
_HEADER_NAMES = {
    "strict-transport-security": "Strict-Transport-Security", "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options", "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy", "permissions-policy": "Permissions-Policy",
}
# page titles that are a login or administration surface (exposed panels)
PANEL_RE = re.compile(r"(?i)\b(admin|administration|administrator|login|log ?in|sign ?in|signin|logon|router|dashboard|"
                      r"console|management|manager|control panel|cpanel|plesk|webmin|phpmyadmin|jenkins|grafana|"
                      r"kibana|portainer|gitlab|vpn|remote access|fortigate|fortinet|sonicwall|pfsense|mikrotik|"
                      r"routeros|ilo|idrac|ipmi|zabbix|nagios|prometheus|rabbitmq|tomcat|outlook web|owa|citrix|"
                      r"vcenter|vsphere|esxi|synology|qnap|setup)\b")
_VER_RE = re.compile(r"(?:[\s/:]+v?\d[\w.\-]*)+$")


def _tech_name(v):
    s = str(v or "").strip()
    s = s.split(":", 1)[0] if re.match(r"^[^:]+:\s*v?\d", s) else s
    return _VER_RE.sub("", s).strip() or s


def _jarr(col):
    """SQL for a JSON array column that tolerates NULL and malformed text."""
    return f"CASE WHEN json_valid({col}) AND json_type({col})='array' THEN {col} ELSE '[]' END"


def _status_class(st):
    try:
        n = int(st)
    except (TypeError, ValueError):
        return "none"
    return f"{n // 100}xx" if 100 <= n < 600 else "none"


@router.get("/api/easm/web/summary")
def web_summary():
    conn = db.get_conn()
    one = lambda sql, prm=(): conn.execute(sql, prm).fetchone()   # noqa: E731
    tot = one("""SELECT COUNT(*), COUNT(DISTINCT ip), SUM(scheme='https'), SUM(scheme='http'),
                        SUM(scheme='http' AND status BETWEEN 300 AND 399),
                        SUM(scheme='http' AND status BETWEEN 200 AND 299),
                        SUM(status BETWEEN 200 AND 399) FROM web""")
    total, hosts, https, http, http_redirect, http_clear, checked = [x or 0 for x in tot]
    status_codes = [{"status": r[0], "n": r[1]} for r in conn.execute(
        "SELECT status, COUNT(*) n FROM web GROUP BY status ORDER BY n DESC, status LIMIT 20")]
    classes = {}
    for r in conn.execute("SELECT status, COUNT(*) FROM web GROUP BY status"):
        k = _status_class(r[0])
        classes[k] = classes.get(k, 0) + r[1]
    hdr = {}
    for r in conn.execute(f"""SELECT LOWER(TRIM(j.value)) h, COUNT(DISTINCT web.ip || ':' || web.port) n
                              FROM web, json_each({_jarr('web.missing_headers')}) j GROUP BY h"""):
        if not r[0]:
            continue
        hdr[r[0]] = hdr.get(r[0], 0) + r[1]
    missing = [{"key": k, "header": _HEADER_NAMES.get(k, k.title()), "n": n,
                "of": https if k == "strict-transport-security" else checked}
               for k, n in sorted(hdr.items(), key=lambda kv: -kv[1])]
    grades = [{"grade": r[0], "n": r[1]} for r in conn.execute(
        "SELECT UPPER(TRIM(tls_grade)) g, COUNT(*) FROM web WHERE COALESCE(TRIM(tls_grade),'')<>'' GROUP BY g ORDER BY g")]
    no_grade_https = one("SELECT COUNT(*) FROM web WHERE scheme='https' AND COALESCE(TRIM(tls_grade),'')=''")[0]
    tech = {}
    for r in conn.execute(f"""SELECT TRIM(j.value) v, COUNT(DISTINCT web.ip || ':' || web.port) n
                              FROM web, json_each({_jarr('web.tech')}) j GROUP BY v"""):
        name = _tech_name(r[0])
        if name and len(name) <= 80:
            k = name.lower()
            rec = tech.setdefault(k, {"name": name, "n": 0})
            rec["n"] += r[1]
    top_tech = sorted(tech.values(), key=lambda x: (-x["n"], x["name"].lower()))[:15]
    servers = {}
    for r in conn.execute("SELECT TRIM(server) s, COUNT(*) n FROM web WHERE COALESCE(TRIM(server),'')<>'' GROUP BY s"):
        name = _tech_name(r[0].split("/", 1)[0]) or r[0]
        rec = servers.setdefault(name.lower(), {"name": name, "n": 0})
        rec["n"] += r[1]
    top_servers = sorted(servers.values(), key=lambda x: (-x["n"], x["name"].lower()))[:10]
    titles, panels = [], 0
    for r in conn.execute("""SELECT TRIM(title) t, COUNT(*) n, COUNT(DISTINCT ip) h FROM web
                             WHERE COALESCE(TRIM(title),'')<>'' GROUP BY t ORDER BY n DESC"""):
        is_panel = bool(PANEL_RE.search(r[0]))
        if is_panel:
            panels += r[1]
        if len(titles) < 15:
            titles.append({"title": r[0], "n": r[1], "hosts": r[2], "panel": is_panel})
    panel_hosts = len({r[1] for r in conn.execute("SELECT DISTINCT TRIM(title), ip FROM web WHERE COALESCE(TRIM(title),'')<>''")
                       if PANEL_RE.search(r[0])}) if panels else 0
    return {
        "total": total, "hosts": hosts, "https": https, "http": http,
        "status_classes": classes, "status_codes": status_codes,
        "headers_checked": checked, "missing_headers": missing,
        "tls_grades": grades, "https_ungraded": no_grade_https,
        "top_tech": top_tech, "top_servers": top_servers,
        "top_titles": titles, "panels": panels, "panel_hosts": panel_hosts,
        "http_redirect": http_redirect, "http_cleartext": http_clear,
    }


def _webcell(v):
    """A JSON list column of a web row (technologies, missing headers) as the names the table shows."""
    return [_tech_name(t) if isinstance(t, str) else str(t) for t in _jlist(v)]


@router.get("/api/easm/web/exposure")
def web_exposure(request: Request):
    """The web services behind a number on the Web exposure page. Filters (all optional, combined with AND):
    `status` (200|403 or 2xx|4xx), `header` (a missing header, lower case), `grade` (A|F, or `none` for HTTPS without a
    grade), `title` (exact), `tech` (technology name, version ignored), `server`, `panel=1` (login / admin titles),
    `cleartext=1` (plain-HTTP 2xx), `scheme`, `q`, scope `target` / `asn` / `country` (| for several). Paged: page, size.
    Column filters cf_<col> / cq_<col> and ?values=<col> as in ui_filters."""
    from . import ui_filters
    p = ui_filters.strip_own(dict(request.query_params), "web")
    w, prm = ["1=1"], []
    from .ui_dashboards import _ip_scope, scope_params   # seed / ASN / country scope, as a Dashboards link carries it
    sc = scope_params(p)
    if sc:
        s_, p_ = _ip_scope(sc, "web.ip")
        w.append(s_)
        prm += p_
    if p.get("status"):
        parts, cl = [], []
        for s in str(p["status"]).split("|"):
            s = s.strip().lower()
            if re.fullmatch(r"\d{3}", s):
                parts.append("web.status=?")
                prm.append(int(s))
            elif re.fullmatch(r"[1-5]xx", s):
                parts.append("web.status BETWEEN ? AND ?")
                prm += [int(s[0]) * 100, int(s[0]) * 100 + 99]
            elif s == "none":
                parts.append("(web.status IS NULL OR web.status<100 OR web.status>=600)")
        if parts:
            w.append("(" + " OR ".join(parts) + ")")
    if p.get("header"):
        w.append(f"EXISTS (SELECT 1 FROM json_each({_jarr('web.missing_headers')}) j WHERE LOWER(TRIM(j.value))=?)")
        prm.append(str(p["header"]).strip().lower())
    if p.get("grade"):
        g = str(p["grade"]).strip().upper()
        if g == "NONE":
            w.append("web.scheme='https' AND COALESCE(TRIM(web.tls_grade),'')=''")
        else:
            gs = [x for x in g.split("|") if x]
            w.append(f"UPPER(TRIM(web.tls_grade)) IN ({','.join('?' * len(gs))})")
            prm += gs
    if p.get("title"):
        w.append("TRIM(web.title)=?")
        prm.append(str(p["title"]).strip())
    if p.get("server"):
        w.append("LOWER(web.server) LIKE ?")
        prm.append(str(p["server"]).strip().lower() + "%")
    if p.get("scheme") in ("http", "https"):
        w.append("web.scheme=?")
        prm.append(p["scheme"])
    if str(p.get("cleartext") or "") == "1":
        w.append("web.scheme='http' AND web.status BETWEEN 200 AND 299")
    if str(p.get("panel") or "") == "1":   # titles are matched with the panel pattern below, in Python
        w.append("COALESCE(TRIM(web.title),'')<>''")
    if p.get("q"):
        w.append("(web.ip LIKE ? OR web.title LIKE ? OR web.server LIKE ? OR web.tech LIKE ? OR web.url LIKE ?)")
        prm += [f"%{p['q']}%"] * 5
    tech = str(p.get("tech") or "").strip().lower()
    if tech:   # coarse SQL match, exact (version-less) match in Python
        w.append("LOWER(web.tech) LIKE ?")
        prm.append(f"%{tech}%")
    sql = f"""SELECT web.ip, web.port, web.scheme, web.url, web.status, web.title, web.server, web.tech, web.missing_headers,
                     web.tls_grade, web.cdn, web.waf, web.screenshot, web.first_seen, web.last_seen, h.asn, h.hostname
              FROM web LEFT JOIN hosts h ON h.ip=web.ip WHERE {' AND '.join(w)} ORDER BY web.ip, web.port"""
    rows = db.rows(sql, prm)
    if tech:
        rows = [r for r in rows if any(_tech_name(t).lower() == tech for t in _jlist(r["tech"]))]
    if str(p.get("panel") or "") == "1":
        rows = [r for r in rows if PANEL_RE.search(r.get("title") or "")]
    rows = ui_filters.py_apply(rows, p, "web", listify=_webcell)
    if p.get("values"):
        return ui_filters.py_values(rows, p, "web", listify=_webcell)
    rows.sort(key=lambda r: (_ip_key(r["ip"]), r["port"]))
    size = _int(p.get("size"), 50, 1, _SIZE_MAX)
    pages = max(1, -(-len(rows) // size))
    page = _int(p.get("page"), 1, 1, pages)
    out = []
    for r in rows[(page - 1) * size: page * size]:
        r = dict(r)
        r["tech"] = _jlist(r.get("tech"))
        r["missing_headers"] = _jlist(r.get("missing_headers"))
        r["panel"] = bool(PANEL_RE.search(r.get("title") or ""))
        out.append(r)
    return {"total": len(rows), "page": page, "size": size, "rows": out}
