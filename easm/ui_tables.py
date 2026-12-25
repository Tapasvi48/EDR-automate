"""Unified inventory for the Assets page's asset-type tabs ("N Assets · N Hosts · N Web Entities · N Domains ·
N Certificates"), read-only.

    GET /api/easm/explore/inventory
        ?type=all|host|web|domain|cert   which tab (default all: every asset type in one list)
        ?q=                              free text over the asset name, its sub-line and its address
        ?new7=1                          only assets first seen in the last 7 days
        ?target=1|2                      seed ids
        ?source=a|b [&source_mode=not]   seen by any of these engines, or (coverage gap) by none of them
        ?sort=name|kind|risk|first_seen|last_seen &dir=asc|desc, ?page, ?size, ?facets=source (engine counts)
    Answer: rows (kind, id, name, sub, ip, port, risk, findings, sources, first_seen, last_seen, is_new), total,
    total_all, tabs {all, host, web, domain, cert} and tabs_new (first seen within a week) over every filter except
    the type, so the tab strip always counts the same slice the table shows.

One row per asset: a live host; a web service (ip:port); a DNS name (a sub-domain, a host's name or a domain seed,
merged by name); a certificate endpoint (an open TLS port or a web service that served one, as the Certificates page
counts them). Everything is aggregated in SQL; sources and findings are looked up for the page only."""
import re
import time
from datetime import timedelta

from fastapi import APIRouter, Request

from . import db, evidence, vulnview
from .ui_explorer import (PAGE_MAX, Where, _int, _multi, host_source_sql, host_sources, source_tokens)

router = APIRouter()

KINDS = ("host", "web", "domain", "cert")
_TLS_OK = ("{a}.tls IS NOT NULL AND {a}.tls NOT IN ('', '{{}}', 'null') AND json_valid({a}.tls) "
           "AND {a}.tls NOT LIKE '%\"intercepted\"%' AND (json_extract({a}.tls,'$.subject') IS NOT NULL "
           "OR json_extract({a}.tls,'$.issuer') IS NOT NULL OR json_extract({a}.tls,'$.expires') IS NOT NULL "
           "OR json_extract({a}.tls,'$.not_valid_after') IS NOT NULL OR json_extract({a}.tls,'$.serial') IS NOT NULL "
           "OR json_extract({a}.tls,'$.days_left') IS NOT NULL)")
_NAME_OK = re.compile(r"^[a-z0-9*_][a-z0-9*_.-]*\.[a-z0-9-]+$")


def _branches(names, mode_not):
    """SELECT statements, one per asset type, each with the same columns. A source filter is applied inside each
    branch, on the engine column that type records (ports / web / findings for a host, the row itself otherwise)."""
    def src(sql_prm):
        if sql_prm is None:
            return "", []
        s, prm = sql_prm
        return (f" AND NOT {s}" if mode_not else f" AND {s}"), prm

    def clause(col):
        return evidence.source_clause(col, names) if names else None

    out = {}
    s, prm = src(host_source_sql(names) if names else None)
    out["host"] = (f"""SELECT 'host' kind, h.ip id, h.ip name, COALESCE(h.hostname,'') sub, h.ip ip, NULL port,
                        COALESCE(h.risk,0) risk, h.first_seen fs, h.last_seen ls, h.target_id tid, h.ip_num sk
                       FROM hosts h WHERE h.up=1{s}""", prm)
    s, prm = src(clause("w.source"))
    out["web"] = (f"""SELECT 'web' kind, w.ip||':'||w.port id,
                        COALESCE(NULLIF(w.url,''), COALESCE(NULLIF(w.scheme,''),'http')||'://'||w.ip||':'||w.port) name,
                        COALESCE(w.title,'') sub, w.ip ip, w.port port,
                        COALESCE((SELECT MAX(p.risk) FROM ports p WHERE p.ip=w.ip AND p.port=w.port),0) risk,
                        w.first_seen fs, w.last_seen ls, h.target_id tid, h.ip_num sk
                      FROM web w LEFT JOIN hosts h ON h.ip=w.ip WHERE 1=1{s}""", prm)
    # a DNS name: sub-domains, the names on live hosts and domain seeds, merged by name. The engine of a sub-domain is
    # the one that found it; a host's name came with the scan of that host (dns); a seed is the seed itself.
    s, prm = src(clause("d.src"))
    out["domain"] = (f"""SELECT 'domain' kind, d.name id, d.name name, '' sub, MIN(d.ip) ip, NULL port, 0 risk,
                           MIN(d.fs) fs, MAX(d.ls) ls, MIN(d.tid) tid, NULL sk FROM (
                         SELECT LOWER(TRIM(s.host)) name, NULL ip, s.first_seen fs, s.last_seen ls, s.target_id tid,
                                COALESCE(NULLIF(s.source,''),'dns') src FROM subdomains s WHERE COALESCE(s.host,'')<>''
                         UNION ALL SELECT LOWER(TRIM(h.hostname)), h.ip, h.first_seen, h.last_seen, h.target_id, 'dns'
                           FROM hosts h WHERE h.up=1 AND COALESCE(h.hostname,'') GLOB '*[A-Za-z]*.*'
                           AND h.hostname NOT GLOB '*[^A-Za-z0-9._*-]*'
                         UNION ALL SELECT LOWER(TRIM(t.value)), NULL, t.created_at, t.last_scan_at, t.id, 'seed'
                           FROM targets t WHERE t.value GLOB '*[A-Za-z]*.*' AND t.value NOT LIKE '%/%' AND t.value NOT LIKE '%:%'
                       ) d WHERE 1=1{s} GROUP BY d.name""", prm)
    s1, prm1 = src(clause("p.source"))
    s2, prm2 = src(clause("w.source"))
    out["cert"] = (f"""SELECT 'cert' kind, c.ip||':'||c.port id, c.ip||'-tcp-'||c.port name, c.cn sub, c.ip ip, c.port port,
                         c.risk risk, c.fs fs, c.ls ls, h.target_id tid, h.ip_num sk FROM (
                       SELECT p.ip, p.port, COALESCE(json_extract(p.tls,'$.subject'),'') cn, COALESCE(p.risk,0) risk,
                              p.first_seen fs, p.last_seen ls FROM ports p
                        WHERE p.state='open' AND {_TLS_OK.format(a='p')}{s1}
                       UNION ALL SELECT w.ip, w.port, COALESCE(json_extract(w.tls,'$.subject'),''), 0, w.first_seen, w.last_seen
                         FROM web w WHERE {_TLS_OK.format(a='w')}{s2}
                         AND NOT EXISTS (SELECT 1 FROM ports p WHERE p.ip=w.ip AND p.port=w.port AND p.state='open'
                                         AND {_TLS_OK.format(a='p')})
                     ) c LEFT JOIN hosts h ON h.ip=c.ip""", prm1 + prm2)
    return out


def _union(kinds, names, mode_not):
    br = _branches(names, mode_not)
    sql = " UNION ALL ".join(br[k][0] for k in kinds)
    prm = [x for k in kinds for x in br[k][1]]
    return f"({sql})", prm


def _outer(p):
    w = Where()
    q = str(p.get("q") or "").strip().lower()
    if q:
        for word in q.split()[:8]:
            like = f"%{word}%"
            w.add("q", "(LOWER(a.name) LIKE ? OR LOWER(a.sub) LIKE ? OR LOWER(COALESCE(a.ip,'')) LIKE ?)", [like, like, like])
    if p.get("new7") == "1":
        w.add("new7", "a.fs>=?", [db.iso(db.now() - timedelta(days=7))])
    tg = [int(x) for x in _multi(p, "target") if x.isdigit()]
    if tg:
        w.add("target", f"a.tid IN ({','.join('?' * len(tg))})", tg)
    from . import ui_filters
    ui_filters.apply(w, p, "inventory")
    return w


_SORTS = {"name": "LOWER(a.name)", "kind": "a.kind", "risk": "a.risk", "first_seen": "a.fs", "last_seen": "a.ls",
          "ip": "COALESCE(a.sk, 0)"}


def _row_details(rows, kind=vulnview.DEFAULT_KIND):
    """Sources and open findings for one page of assets (set queries per type, no per-row look-ups)."""
    by = {k: [r for r in rows if r["kind"] == k] for k in KINDS}
    hsrc = host_sources(sorted({r["ip"] for r in by["host"]}))
    fnd = {}
    ips = sorted({r["ip"] for r in rows if r.get("ip")})
    if ips:
        qs = ",".join("?" * len(ips))
        for r in db.rows(f"""SELECT v.ip, v.port, COUNT(*) n FROM vulns v WHERE v.ip IN ({qs}) AND {vulnview.open_sql('v')}
                             AND {vulnview.evidence_sql(kind, 'v')} GROUP BY v.ip, v.port""", ips):
            fnd[(r["ip"], r["port"])] = r["n"]
            fnd[(r["ip"], None)] = fnd.get((r["ip"], None), 0) + r["n"]
    wsrc, psrc = {}, {}
    pairs = [(r["ip"], r["port"]) for r in by["web"] + by["cert"]]
    if pairs:
        ip_list = sorted({x[0] for x in pairs})
        qs = ",".join("?" * len(ip_list))
        for r in db.rows(f"SELECT ip, port, source FROM web WHERE ip IN ({qs})", ip_list):
            wsrc[(r["ip"], r["port"])] = r["source"]
        for r in db.rows(f"SELECT ip, port, source FROM ports WHERE ip IN ({qs}) AND state='open'", ip_list):
            psrc[(r["ip"], r["port"])] = evidence.merge(psrc.get((r["ip"], r["port"])), r["source"])
    dsrc = {}
    names = [r["name"] for r in by["domain"]]
    if names:
        qs = ",".join("?" * len(names))
        for r in db.rows(f"SELECT LOWER(TRIM(host)) n, source FROM subdomains WHERE LOWER(TRIM(host)) IN ({qs})", names):
            dsrc.setdefault(r["n"], []).append(r["source"] or "dns")
    for r in rows:
        k, key = r["kind"], (r.get("ip"), r.get("port"))
        if k == "host":
            r["sources"] = hsrc.get(r["ip"], [])
            r["findings"] = fnd.get((r["ip"], None), 0)
        elif k == "web":
            r["sources"] = source_tokens(wsrc.get(key))
            r["findings"] = fnd.get(key, 0)
        elif k == "cert":
            r["sources"] = source_tokens(psrc.get(key) or wsrc.get(key))
            r["findings"] = fnd.get(key, 0)
        else:
            r["sources"] = source_tokens(*dsrc.get(r["name"], [])) or ["dns"]
            r["findings"] = 0
    return rows


def _source_facet(kinds, w):
    """Engines with the number of assets each saw, over every filter except the source one."""
    s, prm = w.sql()
    u, uprm = _union(kinds, [], False)
    got = db.rows(f"SELECT a.kind, a.id, a.ip, a.port, a.name FROM {u} a WHERE {s}", uprm + prm)
    cnt = {}

    def bump(tokens, key):
        for t in tokens:
            cnt.setdefault(t, set()).add(key)
    hosts = [r["ip"] for r in got if r["kind"] == "host"]
    for ip, toks in host_sources(hosts).items():
        bump(toks, ("host", ip))
    ep = {(r["ip"], r["port"]): r for r in got if r["kind"] in ("web", "cert")}
    if ep:
        wsrc = {(r["ip"], r["port"]): r["source"] for r in db.rows("SELECT ip, port, source FROM web")}
        psrc = {}
        for r in db.rows("SELECT ip, port, source FROM ports WHERE state='open'"):
            psrc[(r["ip"], r["port"])] = evidence.merge(psrc.get((r["ip"], r["port"])), r["source"])
        for r in got:
            key = (r["ip"], r["port"])
            if r["kind"] == "web":
                bump(source_tokens(wsrc.get(key)), ("web", r["id"]))
            elif r["kind"] == "cert":
                bump(source_tokens(psrc.get(key) or wsrc.get(key)), ("cert", r["id"]))
    doms = {r["name"] for r in got if r["kind"] == "domain"}
    if doms:
        found = {}
        for r in db.rows("SELECT LOWER(TRIM(host)) n, source FROM subdomains"):
            if r["n"] in doms:
                found.setdefault(r["n"], []).append(r["source"] or "dns")
        for n in doms:
            bump(source_tokens(*found.get(n, [])) or ["dns"], ("domain", n))
    return [{"value": k, "n": len(v)} for k, v in sorted(cnt.items(), key=lambda x: (-len(x[1]), x[0]))]


def _inventory_values(p, kinds, names, mode_not, w):
    """?values=<col> on the inventory: distinct values of one column over every other filter (ui_filters)."""
    from . import ui_filters
    col = str(p.get("values") or "").lower()
    if col == "source":
        def special(_col, s, prm):
            # count each engine with the very filter ?source=<engine> runs, so a value's count is the rows it returns
            class _W:   # _source_facet reads one WHERE: the outer filters without the source column's own
                def sql(self, exclude=()):
                    return s, prm
            toks = {e["value"] for e in _source_facet(kinds, _W())} | {"dns", "seed"}
            out = []
            for t in sorted(toks):
                u, uprm = _union(kinds, [t], False)
                n = db.one(f"SELECT COUNT(*) n FROM {u} a WHERE {s}", uprm + prm)["n"]
                if n:
                    out.append({"value": t, "n": n})
            return out
        return ui_filters.values(p, "inventory", w, frm="FROM (SELECT 1) _", special=special)
    u, uprm = _union(kinds, names, mode_not)
    return ui_filters.values(p, "inventory", w, frm=f"FROM {u} a", frm_prm=uprm)


_KIND_LABEL = {"host": "Host", "web": "Web entity", "domain": "Domain", "cert": "Certificate"}
CSV_MAX = 200_000


def _inventory_csv(u, uprm, s, prm, col, d, kind):
    from .ui_explorer import _csv
    rows = db.rows(f"""SELECT a.kind, a.id, a.name, a.sub, a.ip, a.port, a.risk, a.fs first_seen, a.ls last_seen, a.tid target_id
                       FROM {u} a WHERE {s} ORDER BY {col} {d}, a.kind, LOWER(a.name) LIMIT ?""", uprm + prm + [CSV_MAX])
    for i in range(0, len(rows), 400):          # sources / findings a chunk at a time (bounded IN lists)
        _row_details(rows[i:i + 400], kind)
    header = [("Asset", "name"), ("Type", lambda r: _KIND_LABEL.get(r["kind"], r["kind"])), ("Sources", "sources"),
              ("Details", "sub"), ("IP Address", "ip"), ("Port", "port"), ("Risk", "risk"), ("Findings", "findings"),
              ("First Seen", "first_seen"), ("Last Seen", "last_seen")]
    return _csv("assets", header, rows)


@router.get("/api/easm/explore/inventory")
def explore_inventory(request: Request):
    t0 = time.perf_counter()
    p = dict(request.query_params)
    typ = str(p.get("type") or "all").lower()
    kinds = list(KINDS) if typ not in KINDS else [typ]
    names = [x.lower() for x in _multi(p, "source") if re.match(r"^[a-z0-9][a-z0-9._-]*$", x.lower())]
    mode_not = str(p.get("source_mode") or "").lower() == "not"
    w = _outer(p)
    if p.get("values"):
        return _inventory_values(p, kinds, names, mode_not, w)
    s, prm = w.sql()
    # tab counts: every filter except the type (and new-within-a-week per tab for the highlight toggle)
    week = db.iso(db.now() - timedelta(days=7))
    ua, uaprm = _union(list(KINDS), names, mode_not)
    tabs = {k: 0 for k in KINDS}
    tabs_new = {k: 0 for k in KINDS}
    for r in db.rows(f"SELECT a.kind k, COUNT(*) n, SUM(a.fs>=?) nw FROM {ua} a WHERE {s} GROUP BY a.kind", [week] + uaprm + prm):
        tabs[r["k"]] = r["n"]
        tabs_new[r["k"]] = r["nw"] or 0
    tabs["all"] = sum(tabs[k] for k in KINDS)
    tabs_new["all"] = sum(tabs_new[k] for k in KINDS)
    total = sum(tabs[k] for k in kinds)
    u, uprm = _union(kinds, names, mode_not)
    col = _SORTS.get(str(p.get("sort") or ""), "a.risk")
    d = "ASC" if str(p.get("dir") or "").lower() == "asc" else "DESC"
    if p.get("format") == "csv":
        # Export CSV: every matching asset of the tab with the same filters and sort (it used to answer the JSON page,
        # which the browser saved as a .csv file)
        return _inventory_csv(u, uprm, s, prm, col, d, vulnview.kind(p))
    size = _int(p.get("size"), 25, 1, PAGE_MAX)
    page = _int(p.get("page"), 1, 1, 10_000_000)
    rows = db.rows(f"""SELECT a.kind, a.id, a.name, a.sub, a.ip, a.port, a.risk, a.fs first_seen, a.ls last_seen, a.tid target_id
                       FROM {u} a WHERE {s} ORDER BY {col} {d}, a.kind, LOWER(a.name) LIMIT ? OFFSET ?""",
                   uprm + prm + [size, (page - 1) * size])
    for r in rows:
        r["is_new"] = (r.get("first_seen") or "") >= week
    out = {"total": total, "page": page, "size": size, "type": typ if typ in KINDS else "all",
           "rows": _row_details(rows, vulnview.kind(p)), "tabs": tabs, "tabs_new": tabs_new}
    if names or w.parts:
        ub, ubprm = _union(list(KINDS), [], False)
        out["total_all"] = db.one(f"SELECT COUNT(*) n FROM {ub} a WHERE a.kind IN ({','.join('?' * len(kinds))})", ubprm + kinds)["n"]
    else:
        out["total_all"] = total
    want = {x.strip() for x in str(p.get("facets") or "").split(",") if x.strip()}
    if "source" in want:
        out["facets"] = {"source": _source_facet(kinds, w)}
    out["took_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out
