"""Discovery Seeds page: seeds with their asset counts, the assets inside one seed, input validation for Add seeds,
dynamic seed queries (seed sources the console derives from its own data) and the External discoveries review.

Nothing here starts, stops or changes a scan. Seeds are still added, edited, scanned and deleted through the existing
/api/easm/targets and /api/easm/scan endpoints. Two small tables hold only UI state:

    seed_query_state  (key, active)                 Active / Inactive flag of a dynamic seed query. The scanner does
                                                     not read it yet (see the note in the report).
    asset_review      (kind, value, status, ...)    Accepted / Rejected decision on an external discovery. Kept apart
                                                     from hosts.attribution on purpose: the scanner skips hosts marked
                                                     out-of-scope there, and a review here must not change scan scope.

Endpoints (reads need viewer, the two writes need admin through auth.required_role):
    GET  /api/easm/discovery/seeds                    seeds + assets / ports per seed + Seed Data summary
    GET  /api/easm/discovery/seeds/{id}/assets        hosts inside one seed (CIDR / range / IP span or domain), with ports
    GET  /api/easm/discovery/validate?values=...      per-entry check of an Add seeds list (no writes)
    GET  /api/easm/discovery/queries                  dynamic seed queries with counts
    GET  /api/easm/discovery/queries/{key}/download   the values behind one query, as CSV
    PUT  /api/easm/discovery/queries/{key}            {active: bool}
    GET  /api/easm/discovery/discoveries              KPI tiles + filtered, paged discoveries
    POST /api/easm/discovery/discoveries/review       {keys: ["ip:198.51.100.7", "domain:x.example"], status}
"""
import bisect
import csv
import io
import ipaddress
import json
import re
import time
from datetime import timedelta

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import Response

from . import db, vulnview

router = APIRouter()

NOT_TELCO = "v.vuln_id NOT LIKE 'telco-exposure-%'"
SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unspecified": 0}
REVIEW_STATUSES = ("not_reviewed", "accepted", "rejected")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS seed_query_state (
  key TEXT PRIMARY KEY, active INTEGER NOT NULL DEFAULT 1, updated_at TEXT, updated_by TEXT);
CREATE TABLE IF NOT EXISTS asset_review (
  kind TEXT NOT NULL, value TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'not_reviewed', reviewed_at TEXT,
  reviewed_by TEXT, note TEXT DEFAULT '', PRIMARY KEY (kind, value));
CREATE INDEX IF NOT EXISTS ix_asset_review_status ON asset_review(status);
"""
_READY = {"path": None}


def ensure():
    """Create the two UI tables once per database file (cheap no-op afterwards)."""
    if _READY["path"] == db.DB_PATH:
        return
    db.get_conn().executescript(_SCHEMA)
    _READY["path"] = db.DB_PATH


def _actor(request):
    try:
        from . import auth
        return auth.actor_name(request)
    except Exception:  # noqa: BLE001
        return "api"


def _table_exists(name):
    return bool(db.one("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)))


def _int(v, default, lo, hi):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------ seed scope helpers
def seed_span(value):
    """(first, last) IPv4 integers for an IP / CIDR / range seed, else None (host names, IPv6)."""
    kind, d, _ = db.parse_scope(value)
    try:
        if kind == "cidr" and d.version == 4:
            return int(d.network_address), int(d.broadcast_address)
        if kind == "range" and d[0].version == 4:
            return int(d[0]), int(d[1])
        if kind == "ip":
            a = ipaddress.ip_address(d[0])
            if a.version == 4:
                return int(a), int(a)
    except (ValueError, TypeError, IndexError, AttributeError):
        return None
    return None


def type_label(t):
    kind, d, _ = db.parse_scope(t.get("value"))
    if kind == "cidr":
        return "CIDR"
    if kind == "range":
        return "IP Range"
    if kind == "ip":
        return "IP Address"
    if kind == "host":
        from .attribution import registrable
        v = str(t.get("value") or "").strip().lower().rstrip(".")
        return "Domain" if registrable(v) in (v, None, "") else "Subdomain"
    return "Other"


def seed_source(t, synced):
    """Where the seed came from, as the Seed Source column shows it."""
    note = str(t.get("note") or "")
    m = re.match(r"Expanded from (AS\d+)", note)
    if m:
        return {"label": f"ASN expansion · {m.group(1)}", "icon": "share-network"}
    if note.startswith("Accepted from attribution review") or "attribution" in str(t.get("tags") or "").split(","):
        return {"label": "Attribution review", "icon": "git-fork"}
    if str(t.get("value") or "").lower() in synced:
        return {"label": f"Scanner sync · {synced[str(t['value']).lower()]}", "icon": "arrows-left-right"}
    who = str(t.get("created_by") or "")
    if who in ("", "aether.admin", "bootstrap", "api", "api-token"):
        return {"label": "Added in console", "icon": "user-circle"}
    return {"label": f"Added by {who}", "icon": "user-circle"}


def _host_match_sql(t):
    """(where, params) for the live hosts that belong to a seed: inside its address span, or named by its domain, or
    resolved from its sub-domains, or last scanned under it."""
    sp = seed_span(t["value"])
    if sp:
        return "h.up=1 AND ((h.ip_num BETWEEN ? AND ?) OR h.target_id=?)", [sp[0], sp[1], t["id"]]
    kind, _, _ = db.parse_scope(t["value"])
    if kind == "host":
        v = str(t["value"]).strip().lower()
        return ("""h.up=1 AND (h.target_id=? OR LOWER(COALESCE(h.hostname,''))=? OR LOWER(COALESCE(h.hostname,'')) LIKE ?
                   OR h.ip IN (SELECT j.value FROM subdomains s, json_each(CASE WHEN json_valid(s.ips) THEN s.ips ELSE '[]' END) j
                               WHERE s.host=? OR s.host LIKE ?))""",
                [t["id"], v, "%." + v, v, "%." + v])
    return "h.up=1 AND h.target_id=?", [t["id"]]


def _synced_values():
    if not _table_exists("sync_pushes"):
        return {}
    out = {}
    for r in db.rows("""SELECT LOWER(p.target_value) v, COALESCE(n.name, 'scanner #' || p.node_id) name FROM sync_pushes p
                        LEFT JOIN scanner_nodes n ON n.id=p.node_id WHERE p.target_value IS NOT NULL GROUP BY 1"""):
        out[r["v"]] = r["name"]
    return out


# ------------------------------------------------------------------ seeds list + Seed Data summary
@router.get("/api/easm/discovery/seeds")
def seeds_list():
    t0 = time.perf_counter()
    ensure()
    seeds = db.rows("""SELECT t.id, t.label, t.kind, t.value, t.owner, t.tags, t.lob, t.note, t.enabled, t.created_at,
                              t.created_by, t.max_ips, t.schedule_minutes, t.scanner_id, t.surface, t.last_scan_at,
                              (SELECT MAX(COALESCE(s.finished_at, s.started_at)) FROM scans s WHERE s.target_id=t.id) last_run_at,
                              (SELECT COUNT(*) FROM scans s WHERE s.target_id=t.id AND s.status IN ('running','queued')) running,
                              n.name scanner_name
                       FROM targets t LEFT JOIN scanner_nodes n ON n.id=t.scanner_id ORDER BY t.id DESC""")
    synced = _synced_values()
    for t in seeds:
        where, prm = _host_match_sql(t)
        r = db.one(f"""SELECT COUNT(*) assets, COALESCE(SUM(h.open_ports),0) ports FROM hosts h WHERE {where}""", prm)
        t["assets"], t["ports"] = r["assets"], r["ports"]
        _, _, size = db.parse_scope(t["value"])
        t["scope_size"] = size
        t["type"] = type_label(t)
        t["source"] = seed_source(t, synced)
        t["status"] = "allowed" if t["enabled"] else "blocked"
        t["last_discovery"] = max([x for x in (t.get("last_scan_at"), t.get("last_run_at")) if x], default=None)
        t["tags_list"] = [x.strip() for x in str(t.get("tags") or "").split(",") if x.strip()]
    return {"rows": seeds, "summary": seed_data_summary(seeds), "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


def seed_data_summary(seeds):
    provided = {"total": len(seeds), "ips": 0, "domains": 0, "cidrs": 0, "ranges": 0, "asns": 0}
    asns = set()
    for t in seeds:
        ty = t["type"]
        if ty == "IP Address":
            provided["ips"] += 1
        elif ty in ("Domain", "Subdomain"):
            provided["domains"] += 1
        elif ty == "CIDR":
            provided["cidrs"] += 1
        elif ty == "IP Range":
            provided["ranges"] += 1
        m = re.match(r"Expanded from (AS\d+)", str(t.get("note") or ""))
        if m:
            asns.add(m.group(1))
    provided["asns"] = len(asns)
    from .attribution import registrable
    names = {r["n"] for r in db.rows("SELECT DISTINCT LOWER(host) n FROM subdomains WHERE host IS NOT NULL AND host!=''")}
    names |= {r["n"] for r in db.rows("SELECT DISTINCT LOWER(hostname) n FROM hosts WHERE up=1 AND hostname IS NOT NULL AND hostname!=''")}
    domains = {registrable(n) for n in names if n and not re.fullmatch(r"[\d.]+", n)}
    domains.discard(None)
    domains.discard("")
    certs = db.one("""SELECT COUNT(DISTINCT COALESCE(json_extract(tls,'$.serial'), json_extract(tls,'$.subject'))) n
                      FROM ports WHERE state='open' AND tls IS NOT NULL AND json_valid(tls)""")["n"]
    disc = {"ips": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"], "domains": len(domains),
            "subdomains": len({n for n in names if n not in domains}), "certificates": certs,
            "services": db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"]}
    disc["total"] = disc["ips"] + disc["domains"] + disc["subdomains"] + disc["certificates"]
    return {"provided": provided, "discovered": disc}


# ------------------------------------------------------------------ assets inside one seed
@router.get("/api/easm/discovery/seeds/{tid}/assets")
def seed_assets(tid: int, request: Request):
    """The live hosts inside one seed, with their open ports, a page at a time (the explorer's row builder)."""
    t0 = time.perf_counter()
    t = db.one("SELECT id, label, kind, value, enabled, owner FROM targets WHERE id=?", (tid,))
    if not t:
        raise HTTPException(404, "No such seed")
    p = dict(request.query_params)
    where, prm = _host_match_sql(t)
    q = str(p.get("q") or "").strip().lower()
    if q:
        where += " AND (h.ip LIKE ? OR LOWER(COALESCE(h.hostname,'')) LIKE ? OR EXISTS (SELECT 1 FROM ports pq WHERE pq.ip=h.ip AND pq.state='open' AND (CAST(pq.port AS TEXT)=? OR LOWER(COALESCE(pq.service,'')) LIKE ?)))"
        prm = prm + [f"{q}%", f"%{q}%", q, f"%{q}%"]
    size = _int(p.get("size"), 25, 1, 200)
    page = _int(p.get("page"), 1, 1, 1_000_000)
    sort = {"ip": "h.ip_num ASC", "ports": "h.open_ports DESC, h.ip_num", "risk": "h.risk DESC, h.ip_num",
            "last_seen": "h.last_seen DESC, h.ip_num"}.get(str(p.get("sort") or ""), "h.risk DESC, h.ip_num")
    agg = db.one(f"SELECT COUNT(*) n, COALESCE(SUM(h.open_ports),0) ports FROM hosts h WHERE {where}", prm)
    ips = [r["ip"] for r in db.rows(f"SELECT h.ip FROM hosts h WHERE {where} ORDER BY {sort} LIMIT ? OFFSET ?",
                                    prm + [size, (page - 1) * size])]
    from .ui_explorer import _host_rows
    rows = [{k: r.get(k) for k in ("ip", "hostname", "asn", "asn_holder", "org", "country", "os_guess", "risk", "first_seen",
                                    "last_seen", "vulns", "vulns_critical", "vulns_high", "kev", "ports", "web_services", "seed")}
            for r in _host_rows(ips)]
    sp = seed_span(t["value"])
    subs = []
    kind, _, size_scope = db.parse_scope(t["value"])
    if kind == "host":
        v = str(t["value"]).lower()
        subs = db.rows("""SELECT host, ips, source, first_seen, last_seen FROM subdomains WHERE target_id=? OR host=? OR host LIKE ?
                          ORDER BY host LIMIT 500""", (t["id"], v, "%." + v))
        for s in subs:
            try:
                s["ips"] = json.loads(s["ips"] or "[]")
            except (TypeError, ValueError):
                s["ips"] = []
    link = (f"#assets?cidr={t['value']}" if kind == "cidr" else f"#assets?domain={t['value']}" if kind == "host"
            else f"#assets?ips={t['value']}" if kind == "ip" else f"#assets?target={t['id']}")
    return {"seed": {**t, "type": type_label(t), "scope_size": size_scope, "span": sp}, "total": agg["n"], "ports": agg["ports"],
            "page": page, "size": size, "rows": rows, "subdomains": subs, "assets_link": link,
            "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


# ------------------------------------------------------------------ Add seeds: per-entry validation (read-only)
def _cdn_hits(kind, data):
    """Provider name when (part of) an IP seed lies in a published CDN / cloud edge range, else ''."""
    try:
        from . import cdnranges
    except Exception:  # noqa: BLE001
        return ""
    probes = []
    if kind == "cidr":
        net = data
        probes = [net.network_address, net.broadcast_address]
        if net.num_addresses > 2:
            probes.append(net.network_address + net.num_addresses // 2)
    elif kind == "range":
        probes = [data[0], data[1]]
    elif kind == "ip":
        probes = [ipaddress.ip_address(data[0])]
    try:
        hits = cdnranges.classify([str(a) for a in probes])
    except Exception:  # noqa: BLE001 - a missing / broken range file is no reason to refuse validation
        return ""
    if not hits:
        return ""
    prov = sorted(set(hits.values()))[0]
    return getattr(cdnranges, "LABELS", {}).get(prov, prov)


def validate_entries(text, max_ips=1024):
    from . import seedimport
    s = db.get_settings()
    max_scope = int(s.get("max_scope") or 1048576)
    entries = []
    for tok in re.split(r"[,;\s]+", str(text or "")):
        tok = tok.strip().strip("\"'")
        if tok:
            entries.append(tok)
    if len(entries) > 2000:
        raise HTTPException(400, "Validate at most 2,000 entries at a time")
    index = seedimport._Index(db.rows("SELECT id, label, value, enabled FROM targets"))
    seen, out = set(), []
    for raw in entries:
        rec = {"input": raw[:300], "value": raw[:300], "type": "", "addresses": 0, "level": "ok", "issues": [], "suggested": ""}
        out.append(rec)

        def issue(level, text_, rec=rec):
            rec["issues"].append({"level": level, "text": text_})
            order = {"ok": 0, "info": 1, "warn": 2, "error": 3}
            if order[level] > order[rec["level"]]:
                rec["level"] = level
        if re.fullmatch(r"(?i)as(?:n:?)?\s*\d{1,10}", raw):
            rec.update(type="ASN", value="AS" + re.sub(r"\D", "", raw))
            issue("info", "You choose which of its announced subnets to add (and which to scan) in the next step")
            if rec["value"].lower() in seen:
                issue("error", "Listed twice")
            seen.add(rec["value"].lower())
            continue
        kind, data, size = db.parse_scope(raw)
        if not kind:
            rec["type"] = "Invalid"
            issue("error", "Not an IP address, CIDR, a-b range, domain or ASN")
            continue
        rec["type"] = {"cidr": "CIDR", "range": "IP Range", "ip": "IP Address", "host": "Domain"}[kind]
        rec["addresses"] = size
        if kind == "host":
            rec["value"] = raw.lower().rstrip(".")
            rec["type"] = type_label({"value": rec["value"]})
        if kind == "cidr":
            canon = str(data)
            if str(data.network_address) != raw.split("/")[0].strip() or canon != raw:
                rec["suggested"] = canon
                issue("warn", f"Host bits are set — it will be added as the network {canon}")
            rec["value"] = canon
        if kind in ("cidr", "range", "ip"):
            if kind == "cidr":
                first, last = data.network_address, data.broadcast_address
            elif kind == "range":
                first, last = data
            else:
                first = last = ipaddress.ip_address(data[0])
            if seedimport._not_public(kind, data if kind != "ip" else [str(first)]):
                issue("error", "Private, loopback, link-local or multicast space — not reachable from the internet")
            elif first.is_reserved or first.is_private or last.is_private:
                issue("warn", "Reserved / documentation address space — check it is really yours")
            if size > max_scope:
                issue("error", f"{size:,} addresses is over the console limit ({max_scope:,}) — split it")
            elif size > max_ips:
                issue("warn", f"{size:,} addresses is over the per-seed limit of {max_ips:,} — only the first {max_ips:,} are scanned unless you raise it")
            cdn = _cdn_hits(kind, data)
            if cdn:
                issue("warn", f"Inside a shared {cdn} range — those addresses serve many customers")
        key = rec["value"].lower()
        if key in seen:
            issue("error", "Listed twice")
        seen.add(key)
        try:
            sp = seedimport._span(kind, data) if kind in ("cidr", "range", "ip") else None
        except (ValueError, TypeError, AttributeError, IndexError):
            sp = None
        if sp:
            cov = index.covering(sp)
            if cov:
                issue("error", f"Already covered by seed {cov['label'] or cov['value']} ({cov['value']})")
            else:
                ins = index.inside(sp)
                if ins:
                    issue("warn", f"Contains {len(ins)} seed(s) already added ({', '.join(x['value'] for x in ins[:3])}{'…' if len(ins) > 3 else ''})")
        elif kind == "host" and key in index.names:
            issue("error", "Already added as a seed")
    counts = {k: sum(1 for r in out if r["level"] == k) for k in ("ok", "info", "warn", "error")}
    return {"rows": out, "counts": counts, "max_scope": max_scope, "max_ips": max_ips}


@router.get("/api/easm/discovery/validate")
def validate(values: str = "", max_ips: int = 1024):
    if len(values) > 200_000:
        raise HTTPException(413, "Too much text to validate at once")
    return validate_entries(values, _int(max_ips, 1024, 1, 1048576))


# ------------------------------------------------------------------ dynamic seed queries
def _json_ips_sql():
    return "SELECT DISTINCT j.value v FROM subdomains s, json_each(CASE WHEN json_valid(s.ips) THEN s.ips ELSE '[]' END) j"


def _q_dns_hosts():
    vals = {r["v"] for r in db.rows(_json_ips_sql()) if r["v"]}
    if _table_exists("dns_records"):
        vals |= {r["v"] for r in db.rows("SELECT DISTINCT value v FROM dns_records WHERE type IN ('A','AAAA')")}
    return sorted(vals)


def _q_subdomains():
    return [r["v"] for r in db.rows("SELECT DISTINCT LOWER(host) v FROM subdomains WHERE host IS NOT NULL AND host!='' ORDER BY 1")]


def _q_cert_names():
    vals = set()
    for r in db.rows("""SELECT DISTINCT json_extract(tls,'$.subject') s, json_extract(tls,'$.sans') sans FROM ports
                        WHERE state='open' AND tls IS NOT NULL AND json_valid(tls)"""):
        m = re.search(r"CN=([^,/]+)", str(r["s"] or ""))
        if m:
            vals.add(m.group(1).strip().lower())
        try:
            for n in json.loads(r["sans"]) if r["sans"] else []:
                vals.add(str(n).strip().lower())
        except (TypeError, ValueError):
            pass
    return sorted(v for v in vals if v and "." in v)


def _q_rdns():
    return [r["v"] for r in db.rows("SELECT DISTINCT LOWER(hostname) v FROM hosts WHERE up=1 AND hostname IS NOT NULL AND hostname!='' ORDER BY 1")]


def _q_attr(status):
    if not _table_exists("attribution_candidates"):
        return []
    return [r["v"] for r in db.rows("SELECT DISTINCT value v FROM attribution_candidates WHERE status=? ORDER BY score DESC, value", (status,))]


def _q_email_domains():
    vals = set()
    for r in db.rows("SELECT DISTINCT LOWER(value) v FROM identities WHERE value LIKE '%@%'"):
        vals.add(r["v"].split("@", 1)[1])
    return sorted(vals)


def _q_asns():
    return [r["v"] for r in db.rows("SELECT DISTINCT asn v FROM hosts WHERE up=1 AND asn IS NOT NULL AND asn!='' ORDER BY 1")]


def _q_synced():
    vals = set()
    if _table_exists("sync_pushes"):
        vals |= {r["v"] for r in db.rows("SELECT DISTINCT target_value v FROM sync_pushes WHERE target_value IS NOT NULL")}
    vals |= {r["v"] for r in db.rows("SELECT value v FROM targets WHERE scanner_id IS NOT NULL")}
    return sorted(vals)


def _synced_source():
    names = [r["name"] for r in db.rows("SELECT name FROM scanner_nodes ORDER BY id LIMIT 3")] if _table_exists("scanner_nodes") else []
    return ", ".join(names) if names else "Remote scanners"


# key: (name, source, icon, type, description, values-function)
QUERIES = {
    "dns_hosts": ("Domain seed DNS hosts", "DNS resolution", "tree-structure", "IP",
                  "Addresses that domain seeds and their sub-domains resolve to", _q_dns_hosts),
    "subdomains": ("Sub-domains of domain seeds", "Sub-domain enumeration", "globe-hemisphere-west", "Domain",
                   "Host names found under each domain seed (passive sources)", _q_subdomains),
    "cert_names": ("Certificate names", "Certificates", "certificate", "Domain",
                   "Names in the subject and SAN of certificates served by your hosts", _q_cert_names),
    "rdns": ("Reverse DNS names", "Reverse DNS", "arrows-counter-clockwise", "Domain",
             "PTR names of live hosts", _q_rdns),
    "attr_pending": ("Attribution proposals", "Attribution engine", "git-fork", "IP / Domain",
                     "Related assets proposed from certificates, registrant data, DNS and favicons — waiting for review",
                     lambda: _q_attr("pending")),
    "attr_owned": ("Accepted attribution", "Attribution engine", "git-fork", "IP / Domain",
                   "Proposals an analyst accepted as owned", lambda: _q_attr("owned")),
    "email_domains": ("Harvested e-mail domains", "OSINT identities", "at", "Domain",
                      "Domains of e-mail identities harvested for your seeds", _q_email_domains),
    "asns": ("Announcing networks (ASN)", "BGP / RDAP", "share-network", "ASN",
             "Autonomous systems that announce your live hosts", _q_asns),
    "synced": ("Remote scanner seeds", None, "hard-drives", "IP / Domain",
               "Seeds scanned by laptop or remote scanners and synced to this console", _q_synced),
}


def _query_state():
    ensure()
    return {r["key"]: r for r in db.rows("SELECT key, active, updated_at, updated_by FROM seed_query_state")}


@router.get("/api/easm/discovery/queries")
def queries():
    t0 = time.perf_counter()
    st = _query_state()
    rows = []
    for key, (name, source, icon, typ, desc, fn) in QUERIES.items():
        vals = fn()
        s = st.get(key) or {}
        rows.append({"key": key, "name": name, "source": source or _synced_source(), "icon": icon, "type": typ,
                     "count": len(vals), "description": desc, "active": bool(s.get("active", 1)),
                     "updated_at": s.get("updated_at"), "updated_by": s.get("updated_by"), "sample": vals[:5]})
    return {"rows": rows, "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


@router.get("/api/easm/discovery/queries/{key}/download")
def query_download(key: str):
    if key not in QUERIES:
        raise HTTPException(404, "No such seed query")
    name, _, _, typ, _, fn = QUERIES[key]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["value", "type", "seed_query"])
    for v in fn():
        cell = str(v)
        if cell[:1] in ("=", "+", "-", "@"):
            cell = "'" + cell
        w.writerow([cell, typ, name])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="seed-query-{key}.csv"'})


@router.put("/api/easm/discovery/queries/{key}")
def query_set_active(key: str, request: Request, data: dict = Body(default={})):
    if key not in QUERIES:
        raise HTTPException(404, "No such seed query")
    if not isinstance(data.get("active"), bool):
        raise HTTPException(400, "active must be true or false")
    ensure()
    db.get_conn().execute("""INSERT INTO seed_query_state(key, active, updated_at, updated_by) VALUES (?,?,?,?)
                             ON CONFLICT(key) DO UPDATE SET active=excluded.active, updated_at=excluded.updated_at,
                             updated_by=excluded.updated_by""", (key, 1 if data["active"] else 0, db.iso(), _actor(request)[:120]))
    return {"ok": True, "key": key, "active": data["active"]}


# ------------------------------------------------------------------ External discoveries
class _Spans:
    def __init__(self, seeds):
        items = sorted(sp for sp in (seed_span(t["value"]) for t in seeds) if sp)
        self.starts = [a for a, _ in items]
        self.best = []
        best = None
        for it in items:
            if best is None or it[1] > best[1]:
                best = it
            self.best.append(best)

    def covers(self, n):
        if n is None:
            return False
        i = bisect.bisect_right(self.starts, n) - 1
        return i >= 0 and self.best[i][1] >= n


def _sev_label(rank):
    for k, v in SEV_ORDER.items():
        if v == rank:
            return k
    return "unspecified"


def discoveries_all(kind=vulnview.DEFAULT_KIND):
    """Every external discovery: live hosts outside every IP / CIDR / range seed, sub-domain names that are not seeds
    themselves, and attribution proposals; each with severity, review status, dates and owner."""
    ensure()
    seeds = db.rows("SELECT id, label, value, owner FROM targets")
    spans = _Spans(seeds)
    seed_by_id = {t["id"]: t for t in seeds}
    seed_names = {str(t["value"]).strip().lower() for t in seeds if db.parse_scope(t["value"])[0] == "host"}
    sev_ip = {r["ip"]: r["r"] for r in db.rows(f"""SELECT v.ip, MAX(CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                     WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END) r FROM vulns v
                     WHERE v.status='open' AND {NOT_TELCO} AND {vulnview.evidence_sql(kind, 'v')} GROUP BY v.ip""")}
    review = {(r["kind"], r["value"]): r for r in db.rows("SELECT * FROM asset_review")}
    out = {}

    def add(kind, value, **kw):
        key = f"{kind}:{value}"
        if key in out:
            cur = out[key]
            cur["severity_rank"] = max(cur["severity_rank"], kw.get("severity_rank", 0))
            cur["first_seen"] = min(x for x in (cur["first_seen"], kw.get("first_seen")) if x) if (cur["first_seen"] or kw.get("first_seen")) else None
            cur["last_seen"] = max(x for x in (cur["last_seen"], kw.get("last_seen")) if x) if (cur["last_seen"] or kw.get("last_seen")) else None
            if kw.get("via") and kw["via"] not in cur["via"]:
                cur["via"].append(kw["via"])
            return
        out[key] = {"key": key, "kind": kind, "name": value, "type": "IP Address" if kind == "ip" else "Domain",
                    "severity_rank": kw.get("severity_rank", 0), "first_seen": kw.get("first_seen"), "last_seen": kw.get("last_seen"),
                    "owner": kw.get("owner") or "", "via": [kw["via"]] if kw.get("via") else [], "seed": kw.get("seed") or "",
                    "attr_status": kw.get("attr_status") or "", "hostname": kw.get("hostname") or ""}

    for h in db.rows("SELECT ip, ip_num, target_id, hostname, first_seen, last_seen FROM hosts WHERE up=1"):
        if spans.covers(h["ip_num"]) or ":" in h["ip"]:
            continue
        t = seed_by_id.get(h["target_id"]) or {}
        add("ip", h["ip"], severity_rank=sev_ip.get(h["ip"], 0), first_seen=h["first_seen"], last_seen=h["last_seen"],
            owner=t.get("owner"), via="DNS of " + (t.get("label") or t.get("value") or "a seed") if t else "Scan", seed=t.get("value", ""),
            hostname=h["hostname"] or "")
    for s in db.rows("SELECT target_id, LOWER(host) host, ips, source, first_seen, last_seen FROM subdomains WHERE host IS NOT NULL AND host!=''"):
        if s["host"] in seed_names:
            continue
        try:
            ips = json.loads(s["ips"] or "[]")
        except (TypeError, ValueError):
            ips = []
        t = seed_by_id.get(s["target_id"]) or {}
        add("domain", s["host"], severity_rank=max([sev_ip.get(i, 0) for i in ips] or [0]), first_seen=s["first_seen"],
            last_seen=s["last_seen"], owner=t.get("owner"), via=s["source"] or "Sub-domain enumeration", seed=t.get("value", ""))
    if _table_exists("attribution_candidates"):
        for a in db.rows("""SELECT a.kind, LOWER(a.value) value, a.status, a.score, a.first_seen, a.last_seen, t.owner, t.value seed
                            FROM attribution_candidates a LEFT JOIN targets t ON t.id=a.seed_id"""):
            kind = "ip" if a["kind"] == "ip" else "domain"
            if kind == "ip":
                if spans.covers(db.ip_to_num(a["value"])):
                    continue
            elif a["value"] in seed_names:
                continue
            add(kind, a["value"], severity_rank=sev_ip.get(a["value"], 0) if kind == "ip" else 0, first_seen=a["first_seen"],
                last_seen=a["last_seen"], owner=a["owner"], via=f"Attribution (score {a['score']})", seed=a["seed"] or "",
                attr_status=a["status"])
    rows = list(out.values())
    for r in rows:
        rv = review.get((r["kind"], r["name"]))
        if rv and rv["status"] != "not_reviewed":
            r["status"], r["reviewed_by"], r["reviewed_at"] = rv["status"], rv["reviewed_by"], rv["reviewed_at"]
        elif r["attr_status"] == "owned":
            r["status"] = "accepted"
        elif r["attr_status"] in ("third-party", "out-of-scope"):
            r["status"] = "rejected"
        else:
            r["status"] = "not_reviewed"
        r["severity"] = _sev_label(r["severity_rank"])
        r["via"] = ", ".join(r["via"])
        if rv and rv.get("reviewed_by") and not r["owner"]:
            r["owner"] = rv["reviewed_by"]
    return rows


def _day(v):
    v = str(v or "").strip()
    return v[:10] if re.fullmatch(r"\d{4}-\d{2}-\d{2}.*", v) else ""


@router.get("/api/easm/discovery/discoveries")
def discoveries(request: Request):
    t0 = time.perf_counter()
    p = dict(request.query_params)
    rows = discoveries_all(vulnview.kind(p))   # severity of the ?evidence= findings (easm/vulnview.py)
    month_ago = db.iso(db.now() - timedelta(days=30))
    kpis = {"not_reviewed": sum(1 for r in rows if r["status"] == "not_reviewed"),
            "critical": sum(1 for r in rows if r["severity"] == "critical"),
            "high": sum(1 for r in rows if r["severity"] == "high"),
            "domains": sum(1 for r in rows if r["kind"] == "domain"),
            "ips": sum(1 for r in rows if r["kind"] == "ip"),
            "recent": sum(1 for r in rows if (r["first_seen"] or "") >= month_ago),
            "total": len(rows)}

    def multi(k):
        return [x for x in str(p.get(k) or "").split(",") if x]
    types, sevs, stats = multi("type"), multi("severity"), multi("status")
    if types:
        rows = [r for r in rows if r["kind"] in types]
    if sevs:
        rows = [r for r in rows if r["severity"] in sevs]
    if stats:
        rows = [r for r in rows if r["status"] in stats]
    if p.get("recent") == "1":
        rows = [r for r in rows if (r["first_seen"] or "") >= month_ago]
    for k, col, op in (("first_from", "first_seen", ">="), ("first_to", "first_seen", "<="),
                       ("last_from", "last_seen", ">="), ("last_to", "last_seen", "<=")):
        d = _day(p.get(k))
        if d:
            rows = [r for r in rows if r[col] and (r[col][:10] >= d if op == ">=" else r[col][:10] <= d)]
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [r for r in rows if q in r["name"] or q in (r["hostname"] or "").lower() or q in (r["via"] or "").lower()
                or q in (r["owner"] or "").lower() or q in (r["seed"] or "").lower()]
    sort = str(p.get("sort") or "first_seen")
    desc = str(p.get("dir") or ("asc" if sort == "name" else "desc")).lower() != "asc"
    keyf = {"name": lambda r: (r["name"],), "type": lambda r: (r["type"], r["name"]),
            "severity": lambda r: (r["severity_rank"], r["name"]), "status": lambda r: (r["status"], r["name"]),
            "first_seen": lambda r: (r["first_seen"] or "", r["name"]), "last_seen": lambda r: (r["last_seen"] or "", r["name"]),
            "owner": lambda r: (r["owner"] or "", r["name"])}.get(sort, lambda r: (r["first_seen"] or "", r["name"]))
    rows.sort(key=keyf, reverse=desc)
    if p.get("format") == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Name", "Type", "Severity", "Status", "Date discovered", "Last discovered", "Owner", "Found via", "Seed"])
        for r in rows:
            w.writerow([("'" + str(x)) if str(x)[:1] in ("=", "+", "-", "@") else x for x in
                        (r["name"], r["type"], r["severity"], r["status"].replace("_", " "), r["first_seen"] or "",
                         r["last_seen"] or "", r["owner"], r["via"], r["seed"])])
        return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="external-discoveries.csv"'})
    size = _int(p.get("size"), 25, 1, 500)
    page = _int(p.get("page"), 1, 1, 1_000_000)
    total = len(rows)
    return {"kpis": kpis, "total": total, "page": page, "size": size, "rows": rows[(page - 1) * size: page * size],
            "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


@router.post("/api/easm/discovery/discoveries/review")
def review(request: Request, data: dict = Body(default={})):
    """Accept / reject (or reset) discoveries. Only the review table changes: no seed is added, nothing is scanned
    and nothing is taken out of a scan."""
    status = str(data.get("status") or "").strip().lower().replace(" ", "_").replace("-", "_")
    if status not in REVIEW_STATUSES:
        raise HTTPException(400, "status must be accepted, rejected or not_reviewed")
    keys = data.get("keys")
    if not isinstance(keys, list) or not keys:
        raise HTTPException(400, "keys must be a non-empty list like [\"ip:198.51.100.7\", \"domain:www.example.com\"]")
    if len(keys) > 5000:
        raise HTTPException(400, "Review at most 5,000 discoveries at a time")
    items = []
    for k in keys:
        m = re.fullmatch(r"(ip|domain):(.{1,260})", str(k).strip())
        if not m:
            raise HTTPException(400, f"Bad discovery key: {str(k)[:80]}")
        kind, value = m.group(1), m.group(2).strip().lower()
        if kind == "ip":
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError:
                raise HTTPException(400, f"Not an IP address: {value[:80]}")
        elif db.parse_scope(value)[0] != "host":
            raise HTTPException(400, f"Not a domain name: {value[:80]}")
        items.append((kind, value))
    ensure()
    who, now = _actor(request)[:120], db.iso()
    note = str(data.get("note") or "")[:1000]
    c = db.get_conn()
    for kind, value in items:
        c.execute("""INSERT INTO asset_review(kind, value, status, reviewed_at, reviewed_by, note) VALUES (?,?,?,?,?,?)
                     ON CONFLICT(kind, value) DO UPDATE SET status=excluded.status, reviewed_at=excluded.reviewed_at,
                     reviewed_by=excluded.reviewed_by, note=excluded.note""", (kind, value, status, now, who, note))
    try:
        from . import auth
        auth.set_audit(request, target=f"{len(items)} discoveries", detail={"status": status, "keys": [f"{k}:{v}" for k, v in items[:20]]})
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, "status": status, "updated": len(items)}
