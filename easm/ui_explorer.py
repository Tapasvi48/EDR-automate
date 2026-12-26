"""Explorer API: server-side search, facets, sorting, paging and CSV export for the inventory views.

The Assets, IP Addresses, Network Services, Vulnerabilities and Technologies pages used to fetch a capped slice
(size=500, one page of 25, 250 assets per technology) and then filter, sort or export only what was loaded, so a
1,500-host surface silently lost rows. Everything here runs in SQLite over the whole inventory and returns the
facet counts the filter chips show, computed over the same filtered set (each facet ignores its own selection, so
picking "22" still shows how many hosts have 80).

Read-only. Endpoints:
    GET /api/easm/explore/hosts          one row per live host            (?format=csv for every matching row)
    GET /api/easm/explore/services       one row per port/protocol
    GET /api/easm/explore/findings       one row per finding (the /vulns filters plus host facets)
    GET /api/easm/explore/web            one row per web service, filtered by technology
    GET /api/easm/explore/technologies   technology names with service / host counts (no asset lists)

Search (`q`) is tokenised: an IP, a CIDR, an IP prefix ("198.18.3."), a port number, a CVE id, an AS number, or a
`key:value` pair (port: svc: product: cve: asn: cc: host: tech: seed: ip:). Tokens of the same kind are OR-ed
(paste a list of IPs or CVEs), different kinds and free words are AND-ed.

Finding counts and finding filters count the kind of easm/vulnview.py: active by default | passive | all. Findings and
hosts read it from ?evidence=; services (whose own `evidence` filters ports by engine) from ?vuln_evidence=. Rows carry
<count>_active / <count>_all beside the chosen count.
"""
import csv
import io
import ipaddress
import json
import re
import time
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from . import db, evidence, vulnview
from . import table_query as tq

router = APIRouter()

PAGE_MAX = 500          # one page on screen; the CSV export is the way to get everything
CSV_MAX = 100_000
FACET_LIMIT = 40
NOT_TELCO = "v.vuln_id NOT LIKE 'telco-exposure-%'"
SEV_RANK = "CASE {c} WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END"


def _cert_days(col):
    """Days until the certificate stored in a ports.tls JSON blob expires (negative = expired). `expires` is the
    source of truth; the scan-time `days_left` is only a fallback because it goes stale between scans."""
    return (f"(CASE WHEN json_valid({col}) THEN COALESCE(julianday(json_extract({col},'$.expires')) - julianday('now'),"
            f" json_extract({col},'$.days_left')) END)")


CERT_BUCKETS = {"expired": "{d} < 0", "30": "{d} >= 0 AND {d} <= 30", "90": "{d} >= 0 AND {d} <= 90"}
CERT_LABELS = {"expired": "Expired", "30": "Expires ≤ 30 days", "90": "Expires ≤ 90 days"}


# ------------------------------------------------------------------ small helpers
def _int(v, default, lo, hi):
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _multi(p, key):
    """'a|b' -> ['a', 'b'] (the chip and column-filter convention used across the console)."""
    return [x.strip() for x in str(p.get(key) or "").split("|") if x.strip()]


def _in(col, vals):
    return f"{col} IN ({','.join('?' * len(vals))})", list(vals)


def _ports_list(vals):
    return [int(x) for x in vals if x.isdigit() and 0 <= int(x) <= 65535]


# Named WHERE clauses live in table_query (shared with every console table); the name stays importable from here.
Where = tq.Where


# ------------------------------------------------------------------ search tokens
_CVE = re.compile(r"(?i)^cve-\d{4}-\d{4,7}$")
_ASN = re.compile(r"(?i)^as\d{1,10}$")
# only the unambiguous form "198.18.3." is an address prefix; "8.9" or "2.4.57" may be a version and stays free text
# (free text matches the IP column too, so "198.18" still finds the hosts)
_IP_PREFIX = re.compile(r"^\d{1,3}(\.\d{1,3}){0,2}\.$")
_KEYS = {"ip": "ip", "port": "port", "p": "port", "svc": "service", "service": "service", "product": "product",
         "prod": "product", "cve": "cve", "asn": "asn", "as": "asn", "cc": "country", "country": "country",
         "host": "host", "hostname": "host", "tech": "tech", "seed": "seed"}


def parse_search(q):
    """Split a search box into typed tokens: [(kind, value)]. Never raises; anything unrecognised is free text."""
    out = []
    for raw in re.split(r"[\s,;]+", str(q or "").strip())[:16]:
        raw = raw.strip().strip("\"'")
        if not raw:
            continue
        try:
            out.append(("ip", str(ipaddress.ip_address(raw))))
            continue
        except ValueError:
            pass
        if "/" in raw:
            try:
                out.append(("cidr", ipaddress.ip_network(raw, strict=False)))
                continue
            except ValueError:
                pass
        key, sep, val = raw.partition(":")
        if sep and key.lower() in _KEYS and val:
            kind = _KEYS[key.lower()]
            if kind == "port":
                if val.isdigit() and int(val) <= 65535:
                    out.append(("port", int(val)))
                continue
            if kind == "ip":
                try:
                    out.append(("cidr", ipaddress.ip_network(val, strict=False)) if "/" in val else ("ip", str(ipaddress.ip_address(val))))
                except ValueError:
                    out.append(("ipprefix", val))
                continue
            out.append((kind, val.upper() if kind in ("cve", "asn", "country") else val))
        elif _CVE.match(raw):
            out.append(("cve", raw.upper()))
        elif _ASN.match(raw):
            out.append(("asn", raw.upper()))
        elif raw.isdigit() and 0 < int(raw) <= 65535:
            out.append(("port", int(raw)))
        elif _IP_PREFIX.match(raw):
            out.append(("ipprefix", raw))
        else:
            out.append(("text", raw))
    return out


def _host_ip_sql(kind, val, ipcol, h="h"):
    """Address tokens. `ipcol` is the IP column of the row being filtered (h.ip, p.ip or v.ip)."""
    if kind == "ip":
        return f"{ipcol}=?", [val]
    if kind == "ipprefix":
        return f"{ipcol} LIKE ?", [val + "%"]
    if kind == "cidr":
        if val.version == 4:
            return f"{ipcol} IN (SELECT ip FROM hosts WHERE ip_num BETWEEN ? AND ?)", [int(val.network_address), int(val.broadcast_address)]
        return f"{ipcol} LIKE ?", [str(val.network_address).rstrip(":") + "%"]
    return None, []


_HOST_TEXT = ("h.ip", "h.hostname", "h.asn", "h.asn_holder", "h.org", "h.netname", "h.country", "h.os_guess", "h.tags")


def _token_sql(kind, val, level):
    """One token as SQL for a level: host (alias h), service (p + h) or finding (v + h)."""
    ipcol = {"host": "h.ip", "service": "p.ip", "finding": "v.ip"}[level]
    if kind in ("ip", "ipprefix", "cidr"):
        return _host_ip_sql(kind, val, ipcol)
    like = f"%{val}%"
    if kind == "asn":
        return ("UPPER(COALESCE(h.asn,''))=?", [val]) if _ASN.match(val) else ("(h.asn LIKE ? OR h.asn_holder LIKE ?)", [like, like])
    if kind == "country":
        return "UPPER(COALESCE(h.country,''))=?", [val]
    if kind == "host":
        return "h.hostname LIKE ?", [like]
    if kind == "seed":
        return f"{ipcol} IN (SELECT ip FROM hosts WHERE target_id IN (SELECT id FROM targets WHERE label LIKE ? OR value LIKE ?))", [like, like]
    if level == "host":
        if kind == "port":
            return "EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=h.ip AND p2.state='open' AND p2.port=?)", [val]
        if kind == "service":
            return "EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=h.ip AND p2.state='open' AND p2.service LIKE ?)", [like]
        if kind == "product":
            return "EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=h.ip AND p2.state='open' AND (p2.product LIKE ? OR p2.version LIKE ?))", [like, like]
        if kind == "cve":
            return "EXISTS (SELECT 1 FROM vulns v2 WHERE v2.ip=h.ip AND v2.vuln_id=? AND v2.status NOT IN ('fixed','retired'))", [val]
        if kind == "tech":
            return "EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=h.ip AND (w2.tech LIKE ? OR w2.server LIKE ?))", [like, like]
        cols = " OR ".join(f"{c} LIKE ?" for c in _HOST_TEXT)
        return (f"({cols} OR EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=h.ip AND p2.state='open' AND (p2.service LIKE ? OR p2.product LIKE ?)))",
                [like] * (len(_HOST_TEXT) + 2))
    if level == "service":
        if kind == "port":
            return "p.port=?", [val]
        if kind == "service":
            return "p.service LIKE ?", [like]
        if kind == "product":
            return "(p.product LIKE ? OR p.version LIKE ?)", [like, like]
        if kind == "cve":
            return "EXISTS (SELECT 1 FROM vulns v2 WHERE v2.ip=p.ip AND v2.port=p.port AND v2.vuln_id=? AND v2.status NOT IN ('fixed','retired'))", [val]
        if kind == "tech":
            return "EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=p.ip AND w2.port=p.port AND (w2.tech LIKE ? OR w2.server LIKE ?))", [like, like]
        cols = " OR ".join(f"{c} LIKE ?" for c in _HOST_TEXT[1:])
        return (f"(p.ip LIKE ? OR p.service LIKE ? OR p.product LIKE ? OR p.version LIKE ? OR p.http LIKE ? OR CAST(p.port AS TEXT)=? OR {cols})",
                [like] * 5 + [val] + [like] * (len(_HOST_TEXT) - 1))
    # finding level
    if kind == "port":
        return "v.port=?", [val]
    if kind == "service":
        return "EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=v.ip AND p2.port=v.port AND p2.service LIKE ?)", [like]
    if kind == "product":
        return "EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=v.ip AND p2.port=v.port AND (p2.product LIKE ? OR p2.version LIKE ?))", [like, like]
    if kind == "cve":
        return "v.vuln_id=?", [val]
    if kind == "tech":
        return "EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=v.ip AND (w2.tech LIKE ? OR w2.server LIKE ?))", [like, like]
    return ("(v.ip LIKE ? OR v.name LIKE ? OR v.vuln_id LIKE ? OR h.hostname LIKE ? OR h.asn LIKE ? OR h.asn_holder LIKE ?)",
            [like] * 6)


_OR_KINDS = ("ip", "ipprefix", "cidr", "cve", "port", "asn", "country")


def add_search(w, q, level):
    """Search tokens into the Where: same-kind address / port / CVE / ASN tokens are OR-ed, the rest AND-ed."""
    toks = parse_search(q)
    groups = {}
    for kind, val in toks:
        sql, prm = _token_sql(kind, val, level)
        if not sql:
            continue
        g = "addr" if kind in ("ip", "ipprefix", "cidr") else kind
        if kind in _OR_KINDS:
            groups.setdefault(g, []).append((sql, prm))
        else:
            w.add("q", sql, prm)
    for parts in groups.values():
        w.add("q", " OR ".join(f"({s})" for s, _ in parts), [v for _, ps in parts for v in ps])
    return toks


# ------------------------------------------------------------------ shared host-level filters
def _host_filters(w, p, level):
    """Facet filters that describe the HOST behind a row. For a service or finding row the port-level facets
    (port, service, severity, KEV, web, cert) narrow to that row's own port instead of "the host has one"."""
    ipcol = {"host": "h.ip", "service": "p.ip", "finding": "v.ip"}[level]
    if _multi(p, "asn"):
        s, prm = _in("h.asn", _multi(p, "asn"))
        w.add("asn", s, prm)
    if _multi(p, "country"):
        s, prm = _in("h.country", _multi(p, "country"))
        w.add("country", s, prm)
    tg = [int(x) for x in _multi(p, "target") if x.isdigit()]
    if tg:
        # a seed's assets: scanned under it, inside its IP / CIDR / range, or under its domain (db.seed_match_sql) —
        # a subnet seed listed only the hosts it had scanned itself, not those a batch or another seed found in it
        seeds = db.rows(f"SELECT id, value FROM targets WHERE id IN ({','.join('?' * len(tg))})", tg)
        s, prm = db.seed_match_sql(seeds, "h") if seeds else _in("h.target_id", tg)
        w.add("target", s, prm)
    ports = _ports_list(_multi(p, "port"))
    if ports:
        if level == "host":
            s, prm = _in("p2.port", ports)
            w.add("port", f"EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=h.ip AND p2.state='open' AND {s})", prm)
        else:
            s, prm = _in(f"{'p' if level == 'service' else 'v'}.port", ports)
            w.add("port", s, prm)
    svcs = [x.lower() for x in _multi(p, "service")]
    if svcs:
        s, prm = _in("LOWER(COALESCE(NULLIF(p2.service,''),'unknown'))", svcs)
        if level == "host":
            w.add("service", f"EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=h.ip AND p2.state='open' AND {s})", prm)
        elif level == "service":
            s, prm = _in("LOWER(COALESCE(NULLIF(p.service,''),'unknown'))", svcs)
            w.add("service", s, prm)
        else:
            w.add("service", f"EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=v.ip AND p2.port=v.port AND {s})", prm)
    if level != "finding":
        at_port = " AND v2.port=p.port" if level == "service" else ""
        vk2 = vulnview.sql(_vkind(p, level), "v2")
        sevs = [x for x in _multi(p, "severity") if x in ("critical", "high", "medium", "low", "info", "unknown")]
        if "info" in sevs and "unknown" not in sevs:
            sevs.append("unknown")
        if sevs:
            s, prm = _in("v2.severity", sevs)
            w.add("severity", f"EXISTS (SELECT 1 FROM vulns v2 WHERE v2.ip={ipcol}{at_port} AND {vk2} AND {s})", prm)
        if str(p.get("kev") or "") == "1":
            w.add("kev", f"EXISTS (SELECT 1 FROM vulns v2 WHERE v2.ip={ipcol}{at_port} AND {vk2} AND v2.kev=1)")
    web = str(p.get("web") or "")
    if web in ("1", "0"):
        at = " AND w2.port=p.port" if level == "service" else ""
        sql = f"EXISTS (SELECT 1 FROM web w2 WHERE w2.ip={ipcol}{at})"
        w.add("web", sql if web == "1" else f"NOT {sql}")
    certs = [x for x in _multi(p, "cert") if x in CERT_BUCKETS]
    if certs:
        if level == "service":
            d = _cert_days("p.tls")
            w.add("cert", " OR ".join(f"({CERT_BUCKETS[c].format(d=d)})" for c in certs))
        else:
            d = _cert_days("p2.tls")
            w.add("cert", f"EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip={ipcol} AND p2.state='open' AND p2.tls IS NOT NULL AND ("
                          + " OR ".join(f"({CERT_BUCKETS[c].format(d=d)})" for c in certs) + "))")


def _vkind(p, level):
    """The finding kind a page counts: ?vuln_evidence= wins; hosts and findings also take ?evidence= (services do not:
    their `evidence` filters the ports). Default active (easm/vulnview.py)."""
    return vulnview.kind(p, key="vuln_evidence" if level == "service" else "evidence")


def _hosts_compat(w, p):
    """The /api/easm/hosts parameters, so pages and deep links that already use them keep working here."""
    if p.get("ip"):
        w.add("ip", "h.ip=?", [p["ip"]])
    ips = [x.strip() for x in str(p.get("ips") or "").split(",") if x.strip()]
    if ips:
        s, prm = _in("h.ip", ips)
        w.add("ips", s, prm)
    if p.get("org"):
        w.add("org", "COALESCE(NULLIF(h.org,''),h.asn_holder)=?", [p["org"]])
    if p.get("risky") == "1":
        w.add("risky", "h.risk>=80")
    vals = _multi(p, "netname")
    if vals:
        w.add("netname", " OR ".join("(h.netname=? OR h.netname LIKE ?)" for _ in vals), [y for x in vals for y in (x, f"%{x}%")])
    vals = _multi(p, "os")
    if vals:
        w.add("os", " OR ".join("h.os_guess LIKE ?" for _ in vals), [f"%{x}%" for x in vals])
    vals = [x.lower() for x in _multi(p, "attribution")]
    if vals:
        s, prm = _in("LOWER(COALESCE(h.attribution,'unverified'))", vals)
        w.add("attribution", s, prm)
    if p.get("watched") == "1":
        w.add("watched", "h.watched=1")
    if p.get("vt") == "flagged":
        w.add("vt", "EXISTS (SELECT 1 FROM threat_intel t WHERE t.ip=h.ip AND t.source='virustotal' AND t.malicious+t.suspicious>0)")
    elif p.get("vt") == "unchecked":
        w.add("vt", "NOT EXISTS (SELECT 1 FROM threat_intel t WHERE t.ip=h.ip AND t.source='virustotal')")
    if p.get("critical") == "1":
        w.add("critical", f"""(EXISTS (SELECT 1 FROM vulns v WHERE v.ip=h.ip AND v.severity='critical'
                                     AND {vulnview.sql(_vkind(p, 'host'), 'v')})
                             OR EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.risk>=80))""")
    if p.get("new_ports") == "1":
        w.add("new_ports", "EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.first_seen>=?)",
              [db.iso(db.now() - timedelta(days=7))])
    if p.get("new30") == "1":
        w.add("new30", "h.first_seen>=?", [db.iso(db.now() - timedelta(days=30))])
    vals = _multi(p, "tag")
    if vals:
        w.add("tag", " OR ".join("(',' || COALESCE(h.tags,'') || ',') LIKE ?" for _ in vals), [f"%,{x},%" for x in vals])
    if p.get("domain"):
        w.add("domain", "LOWER(h.hostname) LIKE ?", [f"%{p['domain'].strip().lower()}"])
    if p.get("cidr"):
        try:
            net = ipaddress.ip_network(p["cidr"].strip(), strict=False)
            if net.version == 4:
                w.add("cidr", "h.ip_num BETWEEN ? AND ?", [int(net.network_address), int(net.broadcast_address)])
        except ValueError:
            pass


# ------------------------------------------------------------------ facets
def _rows_kv(sql, prm, label=None):
    out = []
    for r in db.rows(sql, prm):
        k = r["k"]
        if k is None or k == "":
            continue
        e = {"value": str(k), "n": r["n"]}
        if label and r.get(label):
            e["label"] = r[label]
        out.append(e)
    return out


def _seed_labels():
    return {r["id"]: (r["label"] or r["value"] or f"Seed {r['id']}") for r in db.rows("SELECT id, label, value FROM targets")}


def _want(p, default):
    raw = p.get("facets")
    if raw in (None, ""):
        return set(default)
    if raw in ("0", "none"):
        return set()
    return {x.strip() for x in str(raw).split(",") if x.strip()}


HOST_FACETS = ("port", "service", "severity", "asn", "country", "target", "kev", "web", "cert")


def _host_facets(w, want, kind="active"):
    """Facet counts in hosts. Each facet is counted over every active filter except its own. Finding facets count the
    findings of `kind` (easm/vulnview.py)."""
    out = {}

    def hw(name):
        return w.sql(exclude=name)

    if "port" in want:
        s, prm = hw("port")
        out["port"] = _rows_kv(f"""SELECT p.port k, COUNT(DISTINCT p.ip) n FROM ports p WHERE p.state='open'
                                  AND p.ip IN (SELECT h.ip FROM hosts h WHERE {s}) GROUP BY p.port ORDER BY n DESC, k LIMIT {FACET_LIMIT}""", prm)
    if "service" in want:
        s, prm = hw("service")
        out["service"] = _rows_kv(f"""SELECT LOWER(COALESCE(NULLIF(p.service,''),'unknown')) k, COUNT(DISTINCT p.ip) n FROM ports p
                                     WHERE p.state='open' AND p.ip IN (SELECT h.ip FROM hosts h WHERE {s})
                                     GROUP BY 1 ORDER BY n DESC, k LIMIT {FACET_LIMIT}""", prm)
    if "severity" in want:
        s, prm = hw("severity")
        rows = _rows_kv(f"""SELECT CASE WHEN v.severity IN ('info','unknown') OR v.severity IS NULL THEN 'info' ELSE v.severity END k,
                               COUNT(DISTINCT v.ip) n FROM vulns v WHERE {vulnview.sql(kind, 'v')}
                               AND v.ip IN (SELECT h.ip FROM hosts h WHERE {s}) GROUP BY 1""", prm)
        out["severity"] = _sev_sorted(rows)
    if "asn" in want:
        s, prm = hw("asn")
        out["asn"] = _rows_kv(f"SELECT h.asn k, MAX(h.asn_holder) holder, COUNT(*) n FROM hosts h WHERE {s} GROUP BY h.asn ORDER BY n DESC LIMIT {FACET_LIMIT}", prm, "holder")
    if "country" in want:
        s, prm = hw("country")
        out["country"] = _rows_kv(f"SELECT h.country k, COUNT(*) n FROM hosts h WHERE {s} GROUP BY h.country ORDER BY n DESC LIMIT {FACET_LIMIT}", prm)
    if "target" in want:
        s, prm = hw("target")
        labels = _seed_labels()
        out["target"] = [dict(e, label=labels.get(int(e["value"]), "Seed " + e["value"])) for e in
                         _rows_kv(f"SELECT h.target_id k, COUNT(*) n FROM hosts h WHERE {s} GROUP BY h.target_id ORDER BY n DESC LIMIT {FACET_LIMIT}", prm)]
    if "kev" in want:
        s, prm = hw("kev")
        n = db.one(f"""SELECT COUNT(*) n FROM hosts h WHERE {s} AND EXISTS (SELECT 1 FROM vulns v2 WHERE v2.ip=h.ip
                      AND {vulnview.sql(kind, 'v2')} AND v2.kev=1)""", prm)["n"]
        out["kev"] = [{"value": "1", "label": "Known exploited (KEV)", "n": n}]
    if "web" in want:
        s, prm = hw("web")
        r = db.one(f"""SELECT SUM(EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=h.ip)) yes, COUNT(*) total FROM hosts h WHERE {s}""", prm)
        yes = r["yes"] or 0
        out["web"] = [{"value": "1", "label": "Has a web service", "n": yes}, {"value": "0", "label": "No web service", "n": (r["total"] or 0) - yes}]
    if "cert" in want:
        s, prm = hw("cert")
        d = _cert_days("p2.tls")
        sums = ", ".join(f"SUM(EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=h.ip AND p2.state='open' AND p2.tls IS NOT NULL AND "
                         f"{CERT_BUCKETS[k].format(d=d)})) \"{k}\"" for k in CERT_BUCKETS)
        r = db.one(f"SELECT {sums} FROM hosts h WHERE {s}", prm)
        out["cert"] = [{"value": k, "label": CERT_LABELS[k], "n": r[k] or 0} for k in CERT_BUCKETS]
    # extra lists for the IP Addresses page's column filters (asked for by name)
    if "os" in want:
        s, prm = hw("os")
        out["os"] = _rows_kv(f"SELECT h.os_guess k, COUNT(*) n FROM hosts h WHERE {s} GROUP BY 1 ORDER BY n DESC LIMIT 200", prm)
    if "netname" in want:
        s, prm = hw("netname")
        out["netname"] = _rows_kv(f"SELECT h.netname k, COUNT(*) n FROM hosts h WHERE {s} GROUP BY 1 ORDER BY n DESC LIMIT 200", prm)
    if "attribution" in want:
        s, prm = hw("attribution")
        out["attribution"] = _rows_kv(f"SELECT LOWER(COALESCE(NULLIF(h.attribution,''),'unverified')) k, COUNT(*) n FROM hosts h WHERE {s} GROUP BY 1 ORDER BY n DESC", prm)
    if "tag" in want:
        s, prm = hw("tag")
        cnt = {}
        for r in db.rows(f"SELECT h.tags FROM hosts h WHERE {s} AND COALESCE(h.tags,'')<>''", prm):
            for t in {x.strip() for x in str(r["tags"]).split(",") if x.strip()}:
                cnt[t] = cnt.get(t, 0) + 1
        out["tag"] = [{"value": k, "n": n} for k, n in sorted(cnt.items(), key=lambda x: (-x[1], x[0]))[:200]]
    return out


def _sev_sorted(rows):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(rows, key=lambda e: order.get(e["value"], 9))


# ------------------------------------------------------------------ CSV
def _csv_cell(x):
    if x is None:
        return ""
    if isinstance(x, (list, tuple)):
        x = "; ".join(str(i) for i in x)
    s = str(x)
    # a spreadsheet must never evaluate a hostname or banner an attacker controls as a formula
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _csv(name, header, rows):
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow([h for h, _ in header])
    for r in rows:
        wr.writerow([_csv_cell(f(r) if callable(f) else r.get(f)) for _, f in header])
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}-{time.strftime("%Y%m%d-%H%M")}.csv"',
                             "Cache-Control": "no-store"})


def _page(p):
    size = _int(p.get("size"), 50, 1, PAGE_MAX)
    page = _int(p.get("page"), 1, 1, 10_000_000)
    return page, size


def _server():
    """server.py's row helpers (console context, Nessus index, evidence tags). Imported lazily: server imports us."""
    from . import server
    return server


# ------------------------------------------------------------------ table columns (static/etable.js header filters)
# Each list below answers the generic table parameters of easm/table_query.py on top of its own: f_<col>=a|b,
# q_<col>=, min_/max_<col>, from_/to_<col>, sort=<col>, and values=<col>&vsearch=&vlimit= (distinct values with counts
# over every other filter). The column names are the field names the console tables use.
def _private_ip_sql(ip="h.ip", num="h.ip_num"):
    """'False' for loopback / RFC1918 / link-local / CGNAT / documentation addresses (the console's isPublicIp)."""
    nets = ["0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
            "100.64.0.0/10", "192.0.2.0/24", "198.18.0.0/16"]
    v4 = " OR ".join(f"{num} BETWEEN {int(n.network_address)} AND {int(n.broadcast_address)}"
                     for n in (ipaddress.ip_network(x) for x in nets))
    return (f"(CASE WHEN instr({ip},':')>0 THEN (CASE WHEN LOWER({ip}) LIKE 'fe80%' OR LOWER({ip}) LIKE 'fc%' "
            f"OR LOWER({ip}) LIKE 'fd%' OR {ip}='::1' THEN 'False' ELSE 'True' END) "
            f"WHEN {num} IS NULL THEN 'True' WHEN {v4} THEN 'False' ELSE 'True' END)")


def _cloud_sql(org):
    """The console's cloudOf(): provider name read from the owner / AS holder, '' when none."""
    o = f"(' ' || LOWER(COALESCE({org},'')) || ' ')"
    word = lambda w: f"{o} GLOB '*[^a-z0-9]{w}[^a-z0-9]*'"
    return (f"(CASE WHEN {o} LIKE '%amazon%' OR {word('aws')} THEN 'AWS' WHEN {o} LIKE '%google%' OR {word('gcp')} THEN 'Google Cloud' "
            f"WHEN {o} LIKE '%azure%' OR {o} LIKE '%microsoft%' THEN 'Azure' WHEN {o} LIKE '%cloudflare%' THEN 'Cloudflare' "
            f"WHEN {o} LIKE '%oracle%' THEN 'Oracle Cloud' ELSE '' END)")


def _tags_filter(vals):
    real = [v for v in vals if v != tq.EMPTY]
    parts = [f"(',' || REPLACE(COALESCE(h.tags,''),', ',',') || ',') LIKE ?" for _ in real]
    prm = [f"%,{x},%" for x in real]
    if tq.EMPTY in vals:
        parts.append("TRIM(COALESCE(h.tags,''))=''")
    return " OR ".join(parts) or "1=1", prm


def _tags_values(where, prm, vsearch, limit):
    cnt, none = {}, 0
    for r in db.rows(f"SELECT h.tags FROM hosts h WHERE {where}", prm):
        tags = {x.strip() for x in str(r["tags"] or "").split(",") if x.strip()}
        if not tags:
            none += 1
        for t in tags:
            cnt[t] = cnt.get(t, 0) + 1
    out = [{"value": k, "n": n} for k, n in sorted(cnt.items(), key=lambda x: (-x[1], x[0].lower()))
           if not vsearch or vsearch.lower() in k.lower()]
    if none and not vsearch:
        out.append({"value": tq.EMPTY, "n": none})
    return out[:limit]


_OPEN_PORTS = {"exists": "EXISTS (SELECT 1 FROM ports px WHERE px.ip=h.ip AND px.state='open' AND {cond})",
               "expr": "px.port", "join": "JOIN ports px ON px.ip=h.ip AND px.state='open'"}
_VT = ("(SELECT CASE WHEN t.malicious>0 THEN 'malicious' WHEN t.suspicious>0 THEN 'suspicious' ELSE 'clean' END "
       "FROM threat_intel t WHERE t.ip=h.ip AND t.source='virustotal')")


def host_cols(vk="active"):
    """Columns of the Assets and IP Addresses tables (one row per live host)."""
    org = "COALESCE(NULLIF(h.org,''),h.asn_holder)"
    return {
        "ip": tq.Col("h.ip", sort="h.ip_num", text="h.ip || ' ' || COALESCE(h.hostname,'')", legacy=("ip", "ips")),
        "hostname": tq.Col("h.hostname", legacy="domain"),
        "ipver": tq.Col("(CASE WHEN instr(h.ip,':')>0 THEN 'IPv6' ELSE 'IPv4' END)"),
        "netname": tq.Col("h.netname", legacy="netname"),
        "asn": tq.Col("h.asn", label="h.asn_holder", legacy="asn"),
        "public": tq.Col(_private_ip_sql()),
        "cloud": tq.Col(_cloud_sql(org)),
        "org": tq.Col(org, legacy="org"),
        "country": tq.Col("h.country", legacy="country"),
        "os": tq.Col("h.os_guess", legacy="os"),
        "ports": tq.Col("h.open_ports", sort="h.open_ports", many=_OPEN_PORTS, legacy="port"),
        "open_ports": tq.Col("h.open_ports"),
        "findings": tq.Col(f"(SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND {vulnview.sql(vk, 'v')})"),
        "risk": tq.Col("h.risk", legacy="risky"),
        "first_seen": tq.Col("h.first_seen", legacy="new30"),
        "last_seen": tq.Col("h.last_seen"),
        "vt": tq.Col(_VT, legacy="vt"),
        "attribution": tq.Col("LOWER(COALESCE(NULLIF(h.attribution,''),'unverified'))", legacy="attribution"),
        "tags": tq.Col("h.tags", sortable=False, legacy="tag", filter_fn=_tags_filter, values_fn=_tags_values),
        "seed": tq.Col("h.target_id", legacy="target"),
        "watched": tq.Col("h.watched", legacy="watched"),
    }


SVC_COLS = {
    "ip": tq.Col("p.ip", sort="h.ip_num", text="p.ip || ' ' || COALESCE(h.hostname,'')", legacy="ip"),
    "asn": tq.Col("h.asn", label="h.asn_holder", legacy="asn"),
    "port": tq.Col("p.port", legacy="port"),
    "proto": tq.Col("LOWER(COALESCE(p.proto,'tcp'))", legacy="proto"),
    "hostname": tq.Col("h.hostname"),
    "service": tq.Col("LOWER(COALESCE(NULLIF(p.service,''),'unknown'))", sort="p.service", legacy="service"),
    "product": tq.Col("TRIM(COALESCE(p.product,'') || ' ' || COALESCE(p.version,''))", sort="p.product", legacy="product"),
    "response": tq.Col("p.http", sortable=False),
    "state": tq.Col("p.state", legacy="state"),
    "risk": tq.Col("p.risk", legacy="risky"),
    "country": tq.Col("h.country", legacy="country"),
    "first_seen": tq.Col("p.first_seen"),
    "last_seen": tq.Col("p.last_seen"),
}

FIND_COLS = {
    "severity": tq.Col("(CASE WHEN v.severity IN ('info','unknown') OR v.severity IS NULL OR v.severity='' THEN 'info' ELSE v.severity END)",
                       sort=SEV_RANK.format(c="v.severity"), legacy="severity"),
    "vuln_id": tq.Col("v.vuln_id", legacy=("cve", "cve_id")),
    "cvss": tq.Col("v.cvss", legacy="cvss"),
    "epss": tq.Col("v.epss"),
    "name": tq.Col("v.name"),
    "ip": tq.Col("v.ip", sort="h.ip_num", text="v.ip || ' ' || COALESCE(h.hostname,'') || ' ' || COALESCE(h.asn,'') || ' ' || COALESCE(h.asn_holder,'')",
                 legacy=("ip", "asset")),
    "port": tq.Col("v.port", legacy="port"),
    "hostname": tq.Col("h.hostname"),
    "exploit": tq.Col("(CASE WHEN v.kev=1 THEN 'kev' WHEN COALESCE(v.epss,0)>=0.5 THEN 'likely' ELSE 'no' END)",
                      sort="(CASE WHEN v.kev=1 THEN 2 WHEN COALESCE(v.epss,0)>=0.5 THEN 1 ELSE 0 END)", legacy=("exploit", "kev")),
    "category": tq.Col("v.category", legacy="category"),
    "first_seen": tq.Col("v.first_seen", legacy="first_days"),
    "last_seen": tq.Col("v.last_seen", legacy="last_days"),
    "source": tq.Col("v.source", legacy="source"),
    "status": tq.Col("(CASE WHEN v.status='accepted' THEN 'in-progress' ELSE v.status END)", sort="v.status", legacy="status"),
    "asn": tq.Col("h.asn", label="h.asn_holder", legacy="asn"),
    "country": tq.Col("h.country", legacy="country"),
}


def _values_or_400(cols, p, frm, w, key=None):
    try:
        return tq.values(cols, p, frm, w, key)
    except tq.BadColumn as e:
        raise HTTPException(400, str(e))


def _order(legacy_sorts, cols, p, fallback):
    """The endpoint's own sort keys first (old links), then any whitelisted table column; unknown names fall back."""
    key = str(p.get("sort") or "")
    if key in legacy_sorts:
        return None
    return tq.order_by(cols, p) or fallback


# ------------------------------------------------------------------ hosts
_HOST_SORTS = {"ip": "h.ip_num", "risk": "h.risk", "asn": "h.asn", "org": "COALESCE(NULLIF(h.org,''),h.asn_holder)",
               "country": "h.country", "hostname": "h.hostname", "ports": "h.open_ports", "last_seen": "h.last_seen",
               "first_seen": "h.first_seen", "netname": "h.netname", "os_guess": "h.os_guess", "os": "h.os_guess",
               "attribution": "h.attribution", "seed": "h.target_id",
               "findings": "(SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND {vk})"}


def host_where(p):
    w = Where("h.up=1")
    add_search(w, p.get("q"), "host")
    _host_filters(w, p, "host")
    _hosts_compat(w, p)
    return w


def _vuln_counts_sql(qs, kind, group="v.ip"):
    """Per-host (or per-port) open-finding counts: vulns / vulns_critical / vulns_high / kev of `kind`, and
    vulns_active / vulns_all, for `v.ip IN ({qs})`."""
    vk = vulnview.sql(kind, "v")
    return f"""SELECT {group}, SUM(CASE WHEN {vk} THEN 1 ELSE 0 END) vulns,
                      SUM(CASE WHEN {vk} AND v.severity='critical' THEN 1 ELSE 0 END) vulns_critical,
                      SUM(CASE WHEN {vk} AND v.severity='high' THEN 1 ELSE 0 END) vulns_high,
                      SUM(CASE WHEN {vk} AND v.kev=1 THEN 1 ELSE 0 END) kev,
                      {vulnview.count_cols('v', 'vulns')}
               FROM vulns v WHERE v.ip IN ({qs}) AND {vulnview.open_sql('v')} GROUP BY {group}"""


def _host_rows(ips, kind="active"):
    """Everything the asset tables draw for a page of hosts, in a handful of set queries (no per-row lookups)."""
    if not ips:
        return []
    qs = ",".join("?" * len(ips))
    week_ago = db.iso(db.now() - timedelta(days=7))
    hosts = {r["ip"]: r for r in db.rows(f"SELECT h.* FROM hosts h WHERE h.ip IN ({qs})", ips)}
    vc = {r["ip"]: r for r in db.rows(_vuln_counts_sql(qs, kind), ips)}
    ports = {}
    for r in db.rows(f"""SELECT ip, port, proto, service, risk, first_seen FROM ports WHERE ip IN ({qs}) AND state='open'
                        ORDER BY ip, port""", ips):
        ports.setdefault(r["ip"], []).append(r)
    chg = {r["ip"]: r["at"] for r in db.rows(f"SELECT ip, MAX(at) at FROM changes WHERE ip IN ({qs}) GROUP BY ip", ips)}
    web = {r["ip"]: r["n"] for r in db.rows(f"SELECT ip, COUNT(*) n FROM web WHERE ip IN ({qs}) GROUP BY ip", ips)}
    labels = _seed_labels()
    srv = _server()
    ctx = srv._console_assets(set(ips))
    nessus = srv._nessus_status_index([hosts[i] for i in ips if i in hosts])
    intel = db.intel_for(ips)
    out = []
    for ip in ips:
        h = hosts.get(ip)
        if not h:
            continue
        h.pop("whois", None)
        c = vc.get(ip) or {}
        pl = ports.get(ip, [])
        h.update(vulns=c.get("vulns") or 0, vulns_critical=c.get("vulns_critical") or 0, vulns_high=c.get("vulns_high") or 0,
                 vulns_active=c.get("vulns_active") or 0, vulns_all=c.get("vulns_all") or 0,
                 kev=c.get("kev") or 0, critical_ports=sum(1 for x in pl if (x["risk"] or 0) >= 80),
                 new_ports_7d=sum(1 for x in pl if (x["first_seen"] or "") >= week_ago), last_change_at=chg.get(ip),
                 web_services=web.get(ip, 0), seed=labels.get(h.get("target_id")),
                 ports=[{k: x[k] for k in ("port", "proto", "service", "risk")} for x in pl])
        h["asset"] = ctx.get(ip)
        vt = intel.get(ip, {}).get("virustotal")
        h["vt"] = {k: vt.get(k) for k in ("malicious", "suspicious", "harmless", "undetected", "reputation", "fetched_at", "link")} if vt else None
        h["nessus_status"] = srv._nessus_match(nessus, ip, h.get("target_id"))
        out.append(h)
    return out


_HOST_CSV = [("IP", "ip"), ("Hostname", "hostname"), ("Seed", "seed"), ("ASN", "asn"), ("AS holder", "asn_holder"),
             ("Owner / org", lambda r: r.get("org") or r.get("asn_holder")), ("Country", "country"), ("Network", "netname"),
             ("Operating system", "os_guess"), ("Open ports", lambda r: len(r.get("ports") or [])),
             ("Ports", lambda r: " ".join(f"{x['port']}/{x['proto'] or 'tcp'}" + (f" {x['service']}" if x.get("service") else "") for x in r.get("ports") or [])),
             ("Open findings", "vulns"), ("Critical", "vulns_critical"), ("High", "vulns_high"), ("KEV", "kev"),
             ("Web services", "web_services"), ("Risk", "risk"), ("Attribution", "attribution"), ("Tags", "tags"),
             ("Watched", "watched"), ("First seen", "first_seen"), ("Last seen", "last_seen")]


def _csv_host_rows(ips, kind="active"):
    """Lean variant of _host_rows for exports: no console / intel / Nessus look-ups, chunked for big surfaces."""
    out = []
    labels = _seed_labels()
    for i in range(0, len(ips), 900):
        ch = ips[i:i + 900]
        qs = ",".join("?" * len(ch))
        hosts = {r["ip"]: r for r in db.rows(f"SELECT * FROM hosts WHERE ip IN ({qs})", ch)}
        vc = {r["ip"]: r for r in db.rows(_vuln_counts_sql(qs, kind), ch)}
        ports = {}
        for r in db.rows(f"SELECT ip, port, proto, service FROM ports WHERE ip IN ({qs}) AND state='open' ORDER BY ip, port", ch):
            ports.setdefault(r["ip"], []).append(r)
        web = {r["ip"]: r["n"] for r in db.rows(f"SELECT ip, COUNT(*) n FROM web WHERE ip IN ({qs}) GROUP BY ip", ch)}
        for ip in ch:
            h = hosts.get(ip)
            if h:
                h.update({"vulns": 0, "vulns_critical": 0, "vulns_high": 0, "kev": 0, "vulns_active": 0, "vulns_all": 0,
                          "vulns_passive": 0}, **{k: v or 0 for k, v in (vc.get(ip) or {}).items() if k != "ip"})
                h.update(ports=ports.get(ip, []), web_services=web.get(ip, 0), seed=labels.get(h.get("target_id")))
                out.append(h)
    return out


@router.get("/api/easm/explore/hosts")
def explore_hosts(request: Request):
    t0 = time.perf_counter()
    p = dict(request.query_params)
    w = host_where(p)
    vk = _vkind(p, "host")
    cols = host_cols(vk)
    tq.apply(w, cols, p)
    if p.get("values"):
        return _values_or_400(cols, p, "FROM hosts h", w, key="h.ip")
    s, prm = w.sql()
    col = _HOST_SORTS.get(str(p.get("sort") or ""), "h.risk").replace("{vk}", vulnview.sql(vk, "v"))
    d = "ASC" if str(p.get("dir") or "").lower() == "asc" else "DESC"
    order = (_order(_HOST_SORTS, cols, p, None) or f"{col} {d}") + ", h.ip_num ASC"
    if p.get("format") == "csv":
        ips = [r["ip"] for r in db.rows(f"SELECT h.ip FROM hosts h WHERE {s} ORDER BY {order} LIMIT {CSV_MAX}", prm)]
        return _csv("hosts", _HOST_CSV, _csv_host_rows(ips, vk))
    page, size = _page(p)
    total = db.one(f"SELECT COUNT(*) n FROM hosts h WHERE {s}", prm)["n"]
    ips = [r["ip"] for r in db.rows(f"SELECT h.ip FROM hosts h WHERE {s} ORDER BY {order} LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])]
    out = {"total": total, "total_all": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"], "page": page, "size": size,
           "rows": _host_rows(ips, vk), "query": [{"kind": k, "value": str(v)} for k, v in parse_search(p.get("q"))],
           "evidence_kind": vk}
    want = _want(p, HOST_FACETS)
    if want:
        out["facets"] = _host_facets(w, want, vk)
    out["took_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


# ------------------------------------------------------------------ services
_SVC_SORTS = {"ip": "h.ip_num", "port": "p.port", "risk": "p.risk", "last_seen": "p.last_seen", "first_seen": "p.first_seen",
              "service": "p.service", "product": "p.product", "proto": "p.proto", "asn": "h.asn", "hostname": "h.hostname",
              "cert": _cert_days("p.tls")}
SVC_FACETS = ("port", "service", "product", "severity", "asn", "country", "target", "kev", "web", "cert")


def service_where(p):
    st_raw = str(p.get("state") or "open").strip().lower()
    states = ["open", "claimed", "unverified"] if st_raw == "live" else [x for x in st_raw.split("|") if x] or ["open"]
    w = Where()
    s, prm = _in("p.state", states)
    w.add("_base", s, prm)
    add_search(w, p.get("q"), "service")
    _host_filters(w, p, "service")
    if p.get("ip"):
        w.add("ip", "p.ip=?", [p["ip"]])
    prot = [x.lower() for x in _multi(p, "proto")]
    if prot:
        s, prm = _in("LOWER(COALESCE(p.proto,'tcp'))", prot)
        w.add("proto", s, prm)
    prods = _multi(p, "product")
    if prods:
        s, prm = _in("COALESCE(NULLIF(p.product,''),'unknown')", prods)
        w.add("product", s, prm)
    if p.get("risky") == "1":
        w.add("risky", "p.risk>=80")
    if p.get("new") == "1":
        w.add("new", "p.baselined=0")
    eq, ep = _evidence(p, "p.source", "ports")
    if eq:
        w.add("evidence", eq, ep)
    return w


def _evidence(p, col, table):
    """?evidence=active|passive|unverified as `source IN (...)`: the distinct source strings are few, so they are
    classified once in Python (evidence.classify, the reference the console counts with) instead of running the
    instr() chain of evidence.clause on every row of every facet query."""
    kind = str(p.get("evidence") or "").strip().lower()
    if kind not in ("active", "passive", "unverified"):
        return None, []
    srcs = [r["s"] for r in db.rows(f"SELECT DISTINCT COALESCE(source,'') s FROM {table}")]
    if len(srcs) > 900:
        return evidence.clause(col, kind)
    keep = [x for x in srcs if evidence.classify(x) == kind]
    if not keep:
        return "0", []
    return f"COALESCE({col},'') IN ({','.join('?' * len(keep))})", keep


_SVC_FROM = "FROM ports p LEFT JOIN hosts h ON h.ip=p.ip"


def _svc_facets(w, want, kind="active"):
    out = {}
    vkv = vulnview.sql(kind, "v")

    def grp(name, expr, label=None, limit=FACET_LIMIT):
        s, prm = w.sql(exclude=name)
        lab = f", MAX({label}) lab" if label else ""
        return _rows_kv(f"SELECT {expr} k{lab}, COUNT(*) n {_SVC_FROM} WHERE {s} GROUP BY 1 ORDER BY n DESC, k LIMIT {limit}", prm, "lab" if label else None)

    if "port" in want:
        out["port"] = grp("port", "p.port")
    if "service" in want:
        out["service"] = grp("service", "LOWER(COALESCE(NULLIF(p.service,''),'unknown'))")
    if "product" in want:
        out["product"] = grp("product", "COALESCE(NULLIF(p.product,''),'unknown')")
    if "asn" in want:
        out["asn"] = grp("asn", "h.asn", "h.asn_holder")
    if "country" in want:
        out["country"] = grp("country", "h.country")
    if "proto" in want:
        out["proto"] = grp("proto", "LOWER(COALESCE(p.proto,'tcp'))")
    if "target" in want:
        labels = _seed_labels()
        out["target"] = [dict(e, label=labels.get(int(e["value"]), "Seed " + e["value"])) for e in grp("target", "h.target_id")]
    if "severity" in want:
        s, prm = w.sql(exclude="severity")
        rows = _rows_kv(f"""SELECT CASE WHEN v.severity IN ('info','unknown') OR v.severity IS NULL THEN 'info' ELSE v.severity END k,
                               COUNT(DISTINCT p.ip || ':' || p.port || '/' || COALESCE(p.proto,'tcp')) n
                               {_SVC_FROM} JOIN vulns v ON v.ip=p.ip AND v.port=p.port AND {vkv}
                               WHERE {s} GROUP BY 1""", prm)
        out["severity"] = _sev_sorted(rows)
    if "kev" in want:
        s, prm = w.sql(exclude="kev")
        n = db.one(f"""SELECT COUNT(*) n {_SVC_FROM} WHERE {s} AND EXISTS (SELECT 1 FROM vulns v2 WHERE v2.ip=p.ip
                      AND v2.port=p.port AND {vulnview.sql(kind, 'v2')} AND v2.kev=1)""", prm)["n"]
        out["kev"] = [{"value": "1", "label": "Known exploited (KEV)", "n": n}]
    if "web" in want:
        s, prm = w.sql(exclude="web")
        r = db.one(f"""SELECT SUM(EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=p.ip AND w2.port=p.port)) yes, COUNT(*) total
                      {_SVC_FROM} WHERE {s}""", prm)
        yes = r["yes"] or 0
        out["web"] = [{"value": "1", "label": "Web service", "n": yes}, {"value": "0", "label": "Not a web service", "n": (r["total"] or 0) - yes}]
    if "cert" in want:
        s, prm = w.sql(exclude="cert")
        d = _cert_days("p.tls")
        sums = ", ".join(f"SUM(CASE WHEN {CERT_BUCKETS[k].format(d=d)} THEN 1 ELSE 0 END) \"{k}\"" for k in CERT_BUCKETS)
        r = db.one(f"SELECT {sums} {_SVC_FROM} WHERE {s} AND p.tls IS NOT NULL", prm)
        out["cert"] = [{"value": k, "label": CERT_LABELS[k], "n": r[k] or 0} for k in CERT_BUCKETS]
    return out


def _svc_rows(keys, with_ctx=True, kind="active"):
    """Full rows for a page of (rowid) services, plus open-finding counts per port (of `kind`, with findings_active /
    findings_all beside), in set queries."""
    if not keys:
        return []
    out = []
    labels = _seed_labels()
    for i in range(0, len(keys), 900):
        ch = keys[i:i + 900]
        qs = ",".join("?" * len(ch))
        rows = {r["_rid"]: r for r in db.rows(f"""SELECT p.rowid _rid, p.ip, p.port, p.proto, p.service, p.product, p.version, p.http,
                     p.risk, p.baselined, p.tls, p.source, p.state, p.first_seen, p.last_seen, p.last_scan_id,
                     h.hostname, h.os_guess, h.asn, h.asn_holder, h.country, h.org, h.target_id,
                     {_cert_days('p.tls')} cert_days,
                     EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=p.ip AND w2.port=p.port) has_web
                     {_SVC_FROM} WHERE p.rowid IN ({qs})""", ch)}
        ips = sorted({r["ip"] for r in rows.values()})
        iq = ",".join("?" * len(ips))
        fc = {}
        vk = vulnview.sql(kind, "v")
        for r in db.rows(f"""SELECT v.ip, v.port, SUM(CASE WHEN {vk} THEN 1 ELSE 0 END) n,
                                GROUP_CONCAT(DISTINCT CASE WHEN {vk} THEN v.source END) src,
                                SUM(CASE WHEN {vk} AND v.kev=1 THEN 1 ELSE 0 END) kev,
                                MAX(CASE WHEN {vk} THEN {SEV_RANK.format(c='v.severity')} END) worst,
                                {vulnview.count_cols('v', 'findings')} FROM vulns v
                             WHERE v.ip IN ({iq}) AND {vulnview.open_sql('v')} GROUP BY v.ip, v.port""", ips):
            fc[(r["ip"], r["port"])] = r
        for k in ch:
            r = rows.get(k)
            if not r:
                continue
            f = fc.get((r["ip"], r["port"])) or {}
            r.update(findings=f.get("n") or 0, finding_sources=f.get("src"), kev=f.get("kev") or 0,
                     findings_active=f.get("findings_active") or 0, findings_all=f.get("findings_all") or 0,
                     worst=({5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}.get(f.get("worst")) if f else None),
                     seed=labels.get(r.get("target_id")))
            if r["cert_days"] is not None:
                r["cert_days"] = int(r["cert_days"] // 1)
            r.pop("_rid", None)
            out.append(r)
    if with_ctx:
        srv = _server()
        ctx = srv._console_assets({r["ip"] for r in out})
        for r in out:
            r["asset"] = ctx.get(r["ip"])
        srv._annotate_evidence(out)
    return out


_SVC_CSV = [("IP", "ip"), ("Port", "port"), ("Protocol", lambda r: r.get("proto") or "tcp"), ("State", "state"),
            ("Service", "service"), ("Product", "product"), ("Version", "version"), ("Hostname", "hostname"),
            ("Seed", "seed"), ("ASN", "asn"), ("Country", "country"), ("Risk", "risk"), ("Open findings", "findings"),
            ("Worst severity", "worst"), ("KEV", "kev"), ("Web", "has_web"), ("Certificate days left", "cert_days"),
            ("Response", lambda r: (r.get("http") or "")[:300]), ("Source", "source"),
            ("First seen", "first_seen"), ("Last seen", "last_seen")]


@router.get("/api/easm/explore/services")
def explore_services(request: Request):
    t0 = time.perf_counter()
    p = dict(request.query_params)
    w = service_where(p)
    tq.apply(w, SVC_COLS, p)
    if p.get("values"):
        return _values_or_400(SVC_COLS, p, _SVC_FROM, w)
    s, prm = w.sql()
    vk = _vkind(p, "service")
    col = _SVC_SORTS.get(str(p.get("sort") or ""), "p.risk")
    d = "ASC" if str(p.get("dir") or "").lower() == "asc" else "DESC"
    order = (_order(_SVC_SORTS, SVC_COLS, p, None) or f"{col} {d}") + ", h.ip_num ASC, p.port ASC, p.proto ASC"
    if p.get("format") == "csv":
        keys = [r["k"] for r in db.rows(f"SELECT p.rowid k {_SVC_FROM} WHERE {s} ORDER BY {order} LIMIT {CSV_MAX}", prm)]
        return _csv("services", _SVC_CSV, _svc_rows(keys, with_ctx=False, kind=vk))
    page, size = _page(p)
    total = db.one(f"SELECT COUNT(*) n {_SVC_FROM} WHERE {s}", prm)["n"]
    keys = [r["k"] for r in db.rows(f"SELECT p.rowid k {_SVC_FROM} WHERE {s} ORDER BY {order} LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])]
    base_s, base_p = w.sql(exclude=[n for n, _, _ in w.parts if n != "_base"])
    out = {"total": total, "total_all": db.one(f"SELECT COUNT(*) n FROM ports p WHERE {base_s}", base_p)["n"],
           "page": page, "size": size, "rows": _svc_rows(keys, kind=vk),
           "query": [{"kind": k, "value": str(v)} for k, v in parse_search(p.get("q"))], "vuln_evidence_kind": vk}
    want = _want(p, SVC_FACETS)
    if want:
        out["facets"] = _svc_facets(w, want, vk)
    out["took_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


# ------------------------------------------------------------------ findings
_VULN_STATUSES = ("open", "in-progress", "fixed", "accepted")
_FIND_SORTS = {"severity": f"{SEV_RANK.format(c='v.severity')} {{d}}, v.cvss {{d}}", "cvss": "v.cvss {d}", "epss": "v.epss {d}",
               "ip": "h.ip_num {d}, v.port", "port": "v.port {d}", "name": "v.name {d}", "cve": "v.vuln_id {d}",
               "first_seen": "v.first_seen {d}", "last_seen": "v.last_seen {d}", "status": "v.status {d}"}
FIND_FACETS = ("port", "service", "asn", "country", "target", "category", "web", "cert")


def finding_where(p):
    """The /api/easm/vulns filters (same names, same meaning) plus the explorer's host facets and token search.
    Returns (Where, severity list, status string)."""
    st = str(p.get("status") or "open").strip().lower() or "open"
    sts = [x for x in st.split("|") if x in _VULN_STATUSES + (vulnview.RETIRED,)]
    if "in-progress" in sts and "accepted" not in sts:
        sts.append("accepted")
    w = Where(NOT_TELCO)
    if sts:
        s, prm = _in("v.status", sts)
        w.add("status", s, prm)
    q = str(p.get("q") or "")
    cves = [c.upper() for c in re.findall(r"(?i)cve-\d{4}-\d{4,7}", q)]
    if len(cves) > 1 and not re.sub(r"(?i)cve-\d{4}-\d{4,7}|[\s,;]", "", q):
        s, prm = _in("v.vuln_id", cves)      # a pasted list of CVE ids: any of them, exactly (as /vulns)
        w.add("q", s, prm)
    else:
        add_search(w, q, "finding")
    if p.get("cve_id"):
        ids = [c.upper() for c in re.findall(r"(?i)cve-\d{4}-\d{4,7}", p["cve_id"])]
        if ids:
            s, prm = _in("v.vuln_id", ids)
            w.add("cve_id", s, prm)
    if p.get("cve") == "only":
        w.add("cve", "v.vuln_id LIKE 'CVE-%'")
    elif p.get("cve") == "none":
        w.add("cve", "v.vuln_id NOT LIKE 'CVE-%'")
    if p.get("cvss_min"):
        try:
            w.add("cvss", "COALESCE(v.cvss,0)>=?", [float(p["cvss_min"])])
        except ValueError:
            pass
    if p.get("ip"):
        w.add("ip", "v.ip=?", [p["ip"]])
    if p.get("new") == "1":
        w.add("new", "v.baselined=0")
    if p.get("source"):
        names = [x.strip().lower() for x in p["source"].split("|") if x.strip()]
        if names:
            s, prm = evidence.source_clause("v.source", names)
            w.add("source", s, prm)
    cats = _multi(p, "category")
    if cats:
        s, prm = _in("v.category", cats)
        w.add("category", s, prm)
    if p.get("kev") == "1":
        w.add("kev", "v.kev=1")
    if p.get("exploit"):
        parts = {"kev": "v.kev=1", "likely": "(COALESCE(v.kev,0)=0 AND COALESCE(v.epss,0)>=0.5)",
                 "no": "(COALESCE(v.kev,0)=0 AND COALESCE(v.epss,0)<0.5)"}
        sel = [parts[x] for x in p["exploit"].split("|") if x in parts]
        if sel:
            w.add("exploit", " OR ".join(sel))
    if p.get("asset"):
        w.add("asset", "(v.ip LIKE ? OR h.hostname LIKE ? OR h.asn LIKE ? OR h.asn_holder LIKE ?)", [f"%{p['asset']}%"] * 4)
    for key, col in (("first_days", "v.first_seen"), ("last_days", "v.last_seen")):
        if str(p.get(key) or "").isdigit():
            w.add(key, f"{col}>=?", [db.iso(db.now() - timedelta(days=int(p[key])))])
    _host_filters(w, p, "finding")
    # ?evidence= active (default) | passive | all (easm/vulnview.py), or the older `unverified` (the part of passive no
    # engine we can name reported)
    if str(p.get("vuln_evidence") or p.get("evidence") or "").strip().lower() == "unverified":
        eq, ep = _evidence(p, "v.source", "vulns")
        if eq:
            w.add("evidence", f"({eq}) AND NOT {vulnview.active_evidence_sql('v')}", ep)
    else:
        k = vulnview.kind(p)
        if k != "all":
            w.add("evidence", vulnview.evidence_sql(k, "v"))
    sevs = _multi(p, "severity")
    if "info" in sevs and "unknown" not in sevs:
        sevs.append("unknown")       # the console shows unknown as info
    if sevs:
        s, prm = _in("v.severity", sevs)
        w.add("severity", s, prm)
    return w, st


_FIND_FROM = "FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip"


def _find_facets(w, want):
    out = {}

    def grp(name, expr, label=None, joins=""):
        s, prm = w.sql(exclude=name)
        lab = f", MAX({label}) lab" if label else ""
        return _rows_kv(f"SELECT {expr} k{lab}, COUNT(*) n {_FIND_FROM} {joins} WHERE {s} GROUP BY 1 ORDER BY n DESC, k LIMIT {FACET_LIMIT}",
                        prm, "lab" if label else None)

    if "port" in want:
        out["port"] = grp("port", "v.port")
    if "service" in want:
        out["service"] = grp("service", "LOWER(COALESCE(NULLIF(pp.service,''),'unknown'))",
                             joins="LEFT JOIN ports pp ON pp.ip=v.ip AND pp.port=v.port AND COALESCE(pp.proto,'tcp')='tcp'")
    if "asn" in want:
        out["asn"] = grp("asn", "h.asn", "h.asn_holder")
    if "country" in want:
        out["country"] = grp("country", "h.country")
    if "category" in want:
        out["category"] = grp("category", "v.category")
    if "target" in want:
        labels = _seed_labels()
        out["target"] = [dict(e, label=labels.get(int(e["value"]), "Seed " + e["value"])) for e in grp("target", "h.target_id")]
    if "web" in want:
        s, prm = w.sql(exclude="web")
        r = db.one(f"SELECT SUM(EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=v.ip)) yes, COUNT(*) total {_FIND_FROM} WHERE {s}", prm)
        yes = r["yes"] or 0
        out["web"] = [{"value": "1", "label": "Host has a web service", "n": yes}, {"value": "0", "label": "No web service", "n": (r["total"] or 0) - yes}]
    if "cert" in want:
        s, prm = w.sql(exclude="cert")
        d = _cert_days("p2.tls")
        sums = ", ".join(f"SUM(EXISTS (SELECT 1 FROM ports p2 WHERE p2.ip=v.ip AND p2.state='open' AND p2.tls IS NOT NULL AND "
                         f"{CERT_BUCKETS[k].format(d=d)})) \"{k}\"" for k in CERT_BUCKETS)
        r = db.one(f"SELECT {sums} {_FIND_FROM} WHERE {s}", prm)
        out["cert"] = [{"value": k, "label": CERT_LABELS[k], "n": r[k] or 0} for k in CERT_BUCKETS]
    return out


_FIND_CSV = [("IP", "ip"), ("Port", "port"), ("Hostname", "hostname"), ("ASN", "asn"), ("Country", "country"),
             ("Finding id", "vuln_id"), ("Name", "name"), ("Severity", "severity"), ("CVSS", "cvss"), ("EPSS", "epss"),
             ("KEV", "kev"), ("Category", "category"), ("Source", "source"), ("Evidence", "evidence"), ("Status", "status"),
             ("Remediation", "remediation"), ("First seen", "first_seen"), ("Last seen", "last_seen")]


@router.get("/api/easm/explore/findings")
def explore_findings(request: Request):
    t0 = time.perf_counter()
    p = dict(request.query_params)
    w, st = finding_where(p)
    tq.apply(w, FIND_COLS, p)
    if p.get("values"):
        return _values_or_400(FIND_COLS, p, _FIND_FROM, w)
    s, prm = w.sql()
    d = "ASC" if str(p.get("dir") or "").lower() == "asc" else "DESC"
    order = (_order(_FIND_SORTS, FIND_COLS, p, None) or _FIND_SORTS.get(str(p.get("sort") or ""), _FIND_SORTS["severity"]).format(d=d)) + ", v.id DESC"
    sel = f"SELECT v.*, h.hostname, h.asn, h.asn_holder, h.country, h.org, h.target_id {_FIND_FROM} WHERE {s} ORDER BY {order}"
    if p.get("format") == "csv":
        rows = db.rows(f"{sel} LIMIT {CSV_MAX}", prm)
        _server()._annotate_evidence(rows)
        return _csv("findings", _FIND_CSV, rows)
    page, size = _page(p)
    total = db.one(f"SELECT COUNT(*) n {_FIND_FROM} WHERE {s}", prm)["n"]
    rows = db.rows(f"{sel} LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])
    srv = _server()
    ctx = srv._console_assets({r["ip"] for r in rows})
    labels = _seed_labels()
    for r in rows:
        r["asset"] = ctx.get(r["ip"])
        r["seed"] = labels.get(r.get("target_id"))
    srv._annotate_evidence(rows)
    out = {"total": total, "page": page, "size": size, "rows": rows, "status": st,
           "query": [{"kind": k, "value": str(v)} for k, v in parse_search(p.get("q"))]}
    # the evidence toggle counts every filter except evidence and severity (as /vulns does): active / passive (its
    # unattributed part also as unverified) / all, by the one definition of easm/vulnview.py
    es, ep = w.sql(exclude=("evidence", "severity"))
    ev = {"active": 0, "passive": 0, "unverified": 0, "all": 0}
    for r in db.rows(f"SELECT v.source source, v.confidence confidence, COUNT(*) n {_FIND_FROM} WHERE {es} "
                     f"GROUP BY v.source, v.confidence", ep):
        ev["all"] += r["n"]
        if vulnview.is_active(r):
            ev["active"] += r["n"]
        else:
            ev["passive"] += r["n"]
            ev["unverified"] += r["n"] if evidence.classify(r["source"]) == "unverified" else 0
    out["evidence"] = ev
    out["evidence_kind"] = str(p.get("evidence") or "").strip().lower() if str(p.get("evidence") or "").strip().lower() == "unverified" \
        else vulnview.kind(p)
    cs, cp = w.sql(exclude="severity")
    out["counts"] = db.one(f"""SELECT COUNT(*) total, SUM(v.severity='critical') critical, SUM(v.severity='high') high,
                              SUM(v.severity='medium') medium, SUM(v.severity='low') low,
                              SUM(v.severity IN ('info','unknown')) info, SUM(v.kev=1) kev {_FIND_FROM} WHERE {cs}""", cp)
    for k in ("critical", "high", "medium", "low", "info", "kev"):
        out["counts"][k] = out["counts"][k] or 0
    ts, tp = w.sql(exclude=[n for n, _, _ in w.parts if n not in ("_base", "status")])
    out["total_all"] = db.one(f"SELECT COUNT(*) n FROM vulns v WHERE {ts}", tp)["n"]
    out["total_active"] = db.one(f"SELECT COUNT(*) n FROM vulns v WHERE {ts} AND {vulnview.active_evidence_sql('v')}", tp)["n"]
    out["sources"] = sorted({t.split("-", 1)[0] for r in db.rows(
        "SELECT DISTINCT source FROM vulns WHERE COALESCE(source,'')<>'' AND vuln_id NOT LIKE 'telco-exposure-%'") for t in evidence.tokens(r)})
    out["categories"] = [r["category"] for r in db.rows(
        "SELECT DISTINCT category FROM vulns WHERE COALESCE(category,'')<>'' AND vuln_id NOT LIKE 'telco-exposure-%' ORDER BY category")]
    want = _want(p, FIND_FACETS)
    if want:
        out["facets"] = _find_facets(w, want)
    out["took_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


@router.get("/api/easm/explore/findings/{fid}")
def explore_finding(fid: int):
    """One finding by id, for a #vulns?open=<id> deep link (the page used to fetch 500 rows and hope it was there)."""
    r = db.one(f"SELECT v.*, h.hostname, h.asn, h.asn_holder, h.country, h.org {_FIND_FROM} WHERE v.id=?", (fid,))
    if not r:
        from fastapi import HTTPException
        raise HTTPException(404, "No such finding")
    _server()._annotate_evidence([r])
    return r


# ------------------------------------------------------------------ technologies / web
_TECH_NAMES = """SELECT w.ip, w.port, TRIM(j.value) name FROM web w,
                   json_each(CASE WHEN json_valid(w.tech) AND json_type(w.tech)='array' THEN w.tech ELSE '[]' END) j
                 WHERE j.type='text' AND TRIM(j.value)<>'' AND LENGTH(TRIM(j.value))<=80
                 UNION
                 SELECT w.ip, w.port, TRIM(substr(w.server, 1, instr(w.server || '/', '/') - 1)) FROM web w
                 WHERE TRIM(COALESCE(w.server,''))<>''"""


@router.get("/api/easm/explore/technologies")
def explore_technologies():
    """Technology names on web services with how many services and hosts run each (the same names /technologies
    derives in Python: every fingerprint entry plus the Server header product), without the capped asset lists."""
    rows = db.rows(f"""SELECT LOWER(name) k, MIN(name) name, COUNT(DISTINCT ip || ':' || port) count, COUNT(DISTINCT ip) hosts
                      FROM ({_TECH_NAMES}) WHERE TRIM(name)<>'' GROUP BY LOWER(name) ORDER BY count DESC, k""")
    tot = db.one("SELECT COUNT(*) n, COUNT(DISTINCT ip) hosts FROM web")
    return {"total": len(rows), "hosts": tot["hosts"], "web_rows": tot["n"], "rows": rows}


def _tech_match(name):
    return ("(EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(w.tech) AND json_type(w.tech)='array' THEN w.tech ELSE '[]' END) j"
            " WHERE j.type='text' AND LOWER(TRIM(j.value))=?)"
            " OR LOWER(TRIM(substr(COALESCE(w.server,''), 1, instr(COALESCE(w.server,'') || '/', '/') - 1)))=?)", [name, name])


_WEB_CSV = [("IP", "ip"), ("Port", "port"), ("Scheme", "scheme"), ("URL", "url"), ("Status", "status"), ("Title", "title"),
            ("Server", "server"), ("Technologies", "techs"), ("Hostname", "hostname"), ("ASN", "asn"),
            ("TLS grade", "tls_grade"), ("First seen", "first_seen"), ("Last seen", "last_seen")]


# console table columns of /explore/web (the Technologies page's service list)
WEBX_COLS = {
    "ip": tq.Col("w.ip", sort="h.ip_num", text="w.ip || ' ' || COALESCE(h.hostname,'')"),
    "port": tq.Col("w.port"), "scheme": tq.Col("w.scheme"), "status": tq.Col("w.status"), "title": tq.Col("w.title"),
    "server": tq.Col("w.server"), "techs": tq.Col("w.tech", sortable=False), "tls_grade": tq.Col("w.tls_grade"),
    "hostname": tq.Col("h.hostname"), "asn": tq.Col("h.asn", label="h.asn_holder"),
    "first_seen": tq.Col("w.first_seen"), "last_seen": tq.Col("w.last_seen"),
}


@router.get("/api/easm/explore/web")
def explore_web(request: Request):
    """Web services, optionally only those running the picked technologies (?tech=a|b, match=any|all)."""
    t0 = time.perf_counter()
    p = dict(request.query_params)
    w = Where()
    techs = [x.lower() for x in _multi(p, "tech")]
    if techs:
        parts = [_tech_match(t) for t in techs]
        joiner = " AND " if p.get("match") == "all" else " OR "
        w.add("tech", joiner.join(s for s, _ in parts), [v for _, ps in parts for v in ps])
    for kind, val in parse_search(p.get("q")):
        sql, prm = _host_ip_sql(kind, val, "w.ip") if kind in ("ip", "ipprefix", "cidr") else (None, [])
        if not sql:
            if kind == "port":
                sql, prm = "w.port=?", [val]
            else:
                like = f"%{val}%"
                sql, prm = "(w.ip LIKE ? OR w.title LIKE ? OR w.server LIKE ? OR w.tech LIKE ? OR w.url LIKE ? OR h.hostname LIKE ?)", [like] * 6
        w.add("q", sql, prm)
    tq.apply(w, WEBX_COLS, p)
    frm = "FROM web w LEFT JOIN hosts h ON h.ip=w.ip"
    if p.get("values"):
        return _values_or_400(WEBX_COLS, p, frm, w)
    s, prm = w.sql()
    sort = {"ip": "h.ip_num", "port": "w.port", "title": "w.title", "server": "w.server", "last_seen": "w.last_seen"}.get(str(p.get("sort") or ""))
    d = "DESC" if str(p.get("dir") or "").lower() == "desc" else "ASC"
    order = f"{sort} {d}" if sort else (tq.order_by(WEBX_COLS, p) or "h.ip_num ASC")
    sel = f"""SELECT w.ip, w.port, w.scheme, w.url, w.status, w.title, w.server, w.tech, w.tls_grade, w.first_seen, w.last_seen,
                    h.hostname, h.asn {frm} WHERE {s} ORDER BY {order}, w.ip, w.port"""

    def techs_of(r):
        try:
            t = json.loads(r.pop("tech", None) or "[]")
        except (TypeError, ValueError):
            t = []
        names = [str(x).strip() for x in t if isinstance(x, str) and str(x).strip()] if isinstance(t, list) else []
        srv = str(r.get("server") or "").split("/", 1)[0].strip()
        if srv and srv.lower() not in {x.lower() for x in names}:
            names.append(srv)
        r["techs"] = names
        return r

    if p.get("format") == "csv":
        return _csv("web-services", _WEB_CSV, [techs_of(r) for r in db.rows(f"{sel} LIMIT {CSV_MAX}", prm)])
    page, size = _page(p)
    total = db.one(f"SELECT COUNT(*) n {frm} WHERE {s}", prm)["n"]
    rows = [techs_of(r) for r in db.rows(f"{sel} LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])]
    return {"total": total, "total_all": db.one("SELECT COUNT(*) n FROM web")["n"], "page": page, "size": size, "rows": rows,
            "took_ms": round((time.perf_counter() - t0) * 1000, 1)}
