"""Column filters for every console table: the distinct values of any column (with counts, a search and a limit) and
the matching filter parameters, applied on the server over the whole dataset (not the page on screen).

Every list endpoint that a table draws from understands the same parameters:

    cf_<col>=a|b        keep the rows whose <col> is one of these values ("" in the list = the column is empty)
    cq_<col>=text       keep the rows whose <col> contains this text (case-insensitive)
    values=<col>        instead of rows, answer the distinct values of <col>, counted over every OTHER active filter
        &vsearch=text   only values containing this text
        &vlimit=N       at most N values (default 200, max 1000); `distinct` says how many there are in all

    {"col": "port", "param": "port", "values": [{"value": "443", "n": 812}, …], "distinct": 37, "truncated": false}

`param` is the parameter that filters on a value of that column: the list's own filter where it already has one
(`port`, `service`, `asn`, `severity`, `source`, …, so deep links and pills stay the same) and `cf_<col>` otherwise.

SQL lists (hosts, services, findings, inventory) apply the filters in SQL through the explorer's named WHERE clauses;
Python lists (certificates, web exposure) filter the row dicts they already build. Read-only."""
import re

from . import db

VALUES_DEFAULT = 200
VALUES_MAX = 1000
_COL_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
NOT_TELCO = "v.vuln_id NOT LIKE 'telco-exposure-%'"


def _vals(p, key):
    """'a|b' -> ['a', 'b']; a lone empty entry ('|' or '__empty__') selects blank cells."""
    raw = p.get(key)
    if raw is None or raw == "":
        return []
    out = []
    for x in str(raw).split("|"):
        x = x.strip()
        if x == "__empty__":
            x = ""
        if x not in out:
            out.append(x)
    return out


def _tags_json(col):
    # a comma list of tags as a JSON array json_each can walk (quotes and backslashes dropped; tags never hold them)
    inner = f"REPLACE(REPLACE(REPLACE(COALESCE({col},''),'\\',''),'\"',''),',','\",\"')"
    return f"(CASE WHEN COALESCE({col},'')='' THEN '[]' ELSE '[\"' || {inner} || '\"]' END)"


def _sev(col):
    return f"(CASE WHEN {col} IN ('critical','high','medium','low') THEN {col} ELSE 'info' END)"


def C(expr=None, multi=None, param=None, label=None, num=False, order=None, special=None, title=None):
    """One filterable column. expr: the value per row (SQL over the list's FROM); multi: (from, link, value) for a
    column with several values per row (a host's ports); param: the list's own filter for a value of this column;
    label: SQL for a display label; num: compare as numbers; order: value order (default: most rows first);
    special: values computed in Python (sources, seed names)."""
    return {"expr": expr, "multi": multi, "param": param, "label": label, "num": num, "order": order, "special": special, "title": title}


_HOST_PORTS = ("ports x", "x.ip={ip} AND x.state='open'")
_SRC_ANY = ("(EXISTS (SELECT 1 FROM ports x WHERE x.ip={ip} AND x.state<>'closed' AND LOWER(COALESCE(x.source,'')) LIKE ?)"
            " OR EXISTS (SELECT 1 FROM web x WHERE x.ip={ip} AND LOWER(COALESCE(x.source,'')) LIKE ?)"
            " OR EXISTS (SELECT 1 FROM vulns x WHERE x.ip={ip} AND LOWER(COALESCE(x.source,'')) LIKE ?))")
_VT = ("COALESCE((SELECT CASE WHEN t.malicious+t.suspicious>0 THEN 'flagged' ELSE 'clean' END FROM threat_intel t "
       "WHERE t.ip=h.ip AND t.source='virustotal' LIMIT 1),'unchecked')")


def _date(col):
    return C(f"substr({col},1,10)", order="value_desc")


SQL_LISTS = {
    "hosts": {
        "from": "FROM hosts h", "ent": "h.ip", "ip": "h.ip",
        "cols": {
            "ip": C("h.ip", order="MIN(h.ip_num)"),
            "hostname": C("h.hostname"),
            "version": C("CASE WHEN instr(h.ip,':')>0 THEN 'V6' ELSE 'V4' END"),
            "port": C(multi=_HOST_PORTS + ("x.port",), param="port", num=True),
            "service": C(multi=_HOST_PORTS + ("LOWER(COALESCE(NULLIF(x.service,''),'unknown'))",), param="service"),
            "asn": C("h.asn", param="asn", label="MAX(h.asn_holder)"),
            "org": C("COALESCE(NULLIF(h.org,''),h.asn_holder)"),
            "country": C("h.country", param="country"),
            "os": C("h.os_guess"),
            "netname": C("h.netname"),
            "findings": C(f"(SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND v.status='open' AND {NOT_TELCO})", num=True, order="value_desc"),
            "risk": C("COALESCE(h.risk,0)", num=True, order="value_desc"),
            "first_seen": _date("h.first_seen"), "last_seen": _date("h.last_seen"),
            "attribution": C("LOWER(COALESCE(NULLIF(h.attribution,''),'unverified'))", param="attribution"),
            "target": C("h.target_id", param="target", special="seed", num=True),
            "tag": C(multi=(f"json_each({_tags_json('h.tags')}) j", "1=1", "TRIM(j.value)"), param="tag"),
            "source": C(param="source", special="source"),
            "vt": C(_VT),
            "watched": C("CASE WHEN h.watched=1 THEN 'yes' ELSE 'no' END"),
        },
    },
    "services": {
        "from": "FROM ports p LEFT JOIN hosts h ON h.ip=p.ip", "ent": "p.rowid", "ip": "p.ip",
        "cols": {
            "ip": C("p.ip", order="MIN(h.ip_num)"),
            "asn": C("h.asn", param="asn", label="MAX(h.asn_holder)"),
            "port": C("p.port", param="port", num=True),
            "proto": C("LOWER(COALESCE(p.proto,'tcp'))", param="proto"),
            "hostname": C("h.hostname"),
            "service": C("LOWER(COALESCE(NULLIF(p.service,''),'unknown'))", param="service"),
            "product": C("COALESCE(NULLIF(p.product,''),'unknown')", param="product"),
            "version": C("TRIM(COALESCE(p.product,'') || ' ' || COALESCE(p.version,''))"),
            "response": C("substr(TRIM(REPLACE(REPLACE(COALESCE(p.http,''),char(13),' '),char(10),' ')),1,120)"),
            "risk": C("COALESCE(p.risk,0)", num=True, order="value_desc"),
            "state": C("p.state"),
            "country": C("h.country", param="country"),
            "target": C("h.target_id", param="target", special="seed", num=True),
            "first_seen": _date("p.first_seen"), "last_seen": _date("p.last_seen"),
            "source": C(param="source", special="source"),
        },
    },
    "findings": {
        "from": "FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip", "ent": "v.id", "ip": "v.ip",
        "cols": {
            "severity": C(_sev("v.severity"), order="sev"),
            "cve": C("v.vuln_id"),
            "name": C("v.name"),
            "ip": C("v.ip", order="MIN(h.ip_num)"),
            "hostname": C("h.hostname"),
            "asset": C("v.ip || CASE WHEN COALESCE(h.hostname,'')<>'' THEN ' · ' || h.hostname ELSE '' END"),
            "port": C("v.port", param="port", num=True),
            "category": C("v.category", param="category"),
            "status": C("CASE WHEN v.status='accepted' THEN 'in-progress' ELSE v.status END"),
            "exploit": C("CASE WHEN v.kev=1 THEN 'kev' WHEN COALESCE(v.epss,0)>=0.5 THEN 'likely' ELSE 'no' END"),
            "cvss": C("v.cvss", num=True, order="value_desc"),
            "asn": C("h.asn", param="asn", label="MAX(h.asn_holder)"),
            "country": C("h.country", param="country"),
            "target": C("h.target_id", param="target", special="seed", num=True),
            "first_seen": _date("v.first_seen"), "last_seen": _date("v.last_seen"),
            "source": C(param="source", special="source"),
        },
    },
    "inventory": {
        "from": None, "ent": "a.kind || ':' || a.id", "ip": "a.ip",
        "cols": {
            "name": C("a.name"),
            "kind": C("a.kind"),
            "sub": C("a.sub"),
            "ip": C("a.ip", order="MIN(COALESCE(a.sk,0))"),
            "risk": C("a.risk", num=True, order="value_desc"),
            "findings": C(f"(CASE WHEN a.kind='domain' THEN 0 ELSE (SELECT COUNT(*) FROM vulns v WHERE v.ip=a.ip AND "
                          f"(a.port IS NULL OR v.port=a.port) AND v.status='open' AND {NOT_TELCO}) END)", num=True, order="value_desc"),
            "first_seen": _date("a.fs"), "last_seen": _date("a.ls"),
            "target": C("a.tid", param="target", special="seed", num=True),
            "source": C(param="source", special="source"),
        },
    },
}


def _spec(lst, col):
    return (SQL_LISTS.get(lst) or {}).get("cols", {}).get(col) if lst in SQL_LISTS else (PY_LISTS.get(lst) or {}).get(col)


def own_names(lst, col):
    """The WHERE-clause names that filter on this column (excluded when its own values are counted)."""
    sp = _spec(lst, col) or {}
    names = {col, f"cf_{col}", f"cq_{col}"}
    if sp.get("param"):
        names.add(sp["param"])
    if col == "source":
        names.add("source_mode")
    return names


def _cols_in(p, prefix):
    return [k[len(prefix):] for k in p if k.startswith(prefix) and _COL_RE.match(k[len(prefix):] or "-")]


# ------------------------------------------------------------------ SQL lists
def apply(w, p, lst):
    """Adds the cf_<col> / cq_<col> filters of the request to a named WHERE (ui_explorer.Where)."""
    spec = SQL_LISTS[lst]
    cols, ipcol = spec["cols"], spec["ip"]
    for col in _cols_in(p, "cf_"):
        sp = cols.get(col)
        vals = _vals(p, f"cf_{col}")
        if not sp or not vals:
            continue
        if sp.get("special") == "source":
            # sources are engine tokens over a row's source strings: reuse the list's own clause
            continue
        if sp.get("multi"):
            frm, link, val = sp["multi"]
            link = link.format(ip=ipcol)
            ph = ",".join("?" * len(vals))
            w.add(f"cf_{col}", f"EXISTS (SELECT 1 FROM {frm} WHERE {link} AND COALESCE(CAST({val} AS TEXT),'') IN ({ph}))", vals)
        else:
            w.add(f"cf_{col}", f"COALESCE(CAST({sp['expr']} AS TEXT),'') IN ({','.join('?' * len(vals))})", vals)
    for col in _cols_in(p, "cq_"):
        sp = cols.get(col)
        text = str(p.get(f"cq_{col}") or "").strip().lower()
        if not sp or not text:
            continue
        like = f"%{text}%"
        if sp.get("special") == "source":
            if lst == "inventory":
                continue
            src_col = {"services": "p.source", "findings": "v.source"}.get(lst)
            if src_col:
                w.add(f"cq_{col}", f"LOWER(COALESCE({src_col},'')) LIKE ?", [like])
            else:
                w.add(f"cq_{col}", _SRC_ANY.format(ip=ipcol), [like] * 3)
        elif sp.get("special") == "seed":
            w.add(f"cq_{col}", f"{sp['expr']} IN (SELECT id FROM targets WHERE LOWER(COALESCE(label,'') || ' ' || COALESCE(value,'')) LIKE ?)", [like])
        elif sp.get("multi"):
            frm, link, val = sp["multi"]
            w.add(f"cq_{col}", f"EXISTS (SELECT 1 FROM {frm} WHERE {link.format(ip=ipcol)} AND LOWER(CAST({val} AS TEXT)) LIKE ?)", [like])
        else:
            w.add(f"cq_{col}", f"LOWER(COALESCE(CAST({sp['expr']} AS TEXT),'')) LIKE ?", [like])
    # a source token as a cf_ value goes through the list's own source filter (same meaning as ?source=)
    return w


def _limit(p):
    try:
        n = int(str(p.get("vlimit") or VALUES_DEFAULT))
    except ValueError:
        n = VALUES_DEFAULT
    return max(1, min(VALUES_MAX, n))


def _finish(col, param, vals, p, order="count"):
    """Search, order and cut a [{value, n, label?}] list in Python (the special columns)."""
    s = str(p.get("vsearch") or "").strip().lower()
    if s:
        vals = [e for e in vals if s in str(e["value"]).lower() or s in str(e.get("label") or "").lower()]
    if order == "count":
        vals.sort(key=lambda e: (-e["n"], str(e.get("label") or e["value"]).lower()))
    lim = _limit(p)
    return {"col": col, "param": param, "values": vals[:lim], "distinct": len(vals), "truncated": len(vals) > lim}


def _seed_labels():
    return {str(r["id"]): (r["label"] or r["value"] or f"Seed {r['id']}") for r in db.rows("SELECT id, label, value FROM targets")}


def values(p, lst, w, frm=None, frm_prm=None, special=None):
    """Distinct values of p['values'] over every filter of `w` except the column's own. `frm` overrides the list's FROM
    (the inventory's union); `special(col, w_excluding)` answers the Python-computed columns (sources)."""
    col = str(p.get("values") or "").strip().lower()
    spec = SQL_LISTS[lst]
    sp = spec["cols"].get(col)
    if not sp:
        return {"col": col, "param": None, "values": [], "distinct": 0, "truncated": False, "error": "unknown column"}
    param = sp.get("param") or f"cf_{col}"
    s, prm = w.sql(exclude=own_names(lst, col))
    frm = frm or spec["from"]
    frm_prm = list(frm_prm or [])
    if sp.get("special") == "source":
        special = special or (source_values(lst) if lst in _SRC_ROWS else None)
        vals = special(col, s, prm) if special else []
        return _finish(col, param, vals, p)
    ent = spec["ent"]
    if sp.get("multi"):
        mfrm, link, val = sp["multi"]
        base = f"{frm} JOIN {mfrm} ON {link.format(ip=spec['ip'])}"
        expr, n = val, f"COUNT(DISTINCT {ent})"
    else:
        base, expr, n = frm, sp["expr"], "COUNT(*)" if lst != "inventory" else "COUNT(*)"
    lab = f", {sp['label']} lab" if sp.get("label") else ""
    where = s
    sprm = []
    search = str(p.get("vsearch") or "").strip().lower()
    if search and sp.get("special") != "seed":
        where += f" AND LOWER(COALESCE(CAST({expr} AS TEXT),'')) LIKE ?"
        sprm.append(f"%{search}%")
    order = sp.get("order") or "count"
    ob = {"count": "n DESC, k", "value_desc": "k DESC", "sev": "CASE k WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"}.get(order)
    if not ob:
        ob = f"{order}, k"
    lim = _limit(p)
    sql = f"SELECT {expr} k{lab}, {n} n {base} WHERE {where} GROUP BY 1 ORDER BY {ob}"
    if sp.get("special") == "seed":
        rows = db.rows(sql, frm_prm + prm)
        labels = _seed_labels()
        vals = [{"value": "" if r["k"] is None else str(r["k"]), "label": labels.get(str(r["k"]), "No seed" if r["k"] is None else f"Seed {r['k']}"), "n": r["n"]} for r in rows]
        return _finish(col, param, vals, p, order="keep")
    distinct = db.one(f"SELECT COUNT(*) n FROM (SELECT {expr} k {base} WHERE {where} GROUP BY 1)", frm_prm + prm + sprm)["n"]
    rows = db.rows(f"{sql} LIMIT {lim}", frm_prm + prm + sprm)
    out = []
    for r in rows:
        k = r["k"]
        if isinstance(k, float) and k.is_integer() and sp.get("num") and col not in ("cvss",):
            k = int(k)
        e = {"value": "" if k is None else str(k), "n": r["n"]}
        if r.get("lab"):
            e["label"] = f"{k} · {r['lab']}" if k is not None else r["lab"]
        out.append(e)
    return {"col": col, "param": param, "values": out, "distinct": distinct, "truncated": distinct > len(out)}


_SRC_ROWS = {
    "hosts": """SELECT x.ip e, x.source k FROM ports x WHERE x.state<>'closed' AND COALESCE(x.source,'')<>'' AND x.ip IN (SELECT h.ip FROM hosts h WHERE {s}) GROUP BY 1, 2
                UNION SELECT x.ip, x.source FROM web x WHERE COALESCE(x.source,'')<>'' AND x.ip IN (SELECT h.ip FROM hosts h WHERE {s}) GROUP BY 1, 2
                UNION SELECT x.ip, x.source FROM vulns x WHERE COALESCE(x.source,'')<>'' AND x.ip IN (SELECT h.ip FROM hosts h WHERE {s}) GROUP BY 1, 2""",
    "services": "SELECT p.rowid e, p.source k FROM ports p LEFT JOIN hosts h ON h.ip=p.ip WHERE {s}",
    "findings": "SELECT v.id e, v.source k FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip WHERE {s}",
}


def source_values(lst):
    """The engines that saw the rows of a SQL list, each with how many rows it saw (tokens as the source filter reads them)."""
    def run(col, s, prm):
        from .ui_explorer import source_tokens
        sql = _SRC_ROWS[lst].format(s=s)
        cnt = {}
        for r in db.rows(sql, prm * (3 if lst == "hosts" else 1)):
            for t in source_tokens(r["k"]):
                cnt.setdefault(t, set()).add(r["e"])
        return [{"value": k, "n": len(v)} for k, v in cnt.items()]
    return run


# ------------------------------------------------------------------ Python lists (rows already built as dicts)
def _cert_severity(c):
    """The Severity cell of the Certificates table (certweb.js certSeverity): expired = High, < 30 days or grade F = Medium."""
    d = c.get("days")
    if d is None:
        return "Unspecified"
    if d < 0:
        return "High"
    if d < 30 or re.search(r"(?i)\bf\b|f$", str(c.get("grade") or "")):
        return "Medium"
    return "Unspecified"


PY_LISTS = {
    # Certificates page (ui_certweb.certificates): one dict per certificate endpoint
    "certs": {
        "name": {"get": lambda c: f"{c['ip']}:{c['port']}"},
        "cn": {"get": lambda c: c.get("cn") or ""},
        "issuer": {"get": lambda c: c.get("issuer") or "", "param": "issuer"},
        "asn": {"get": lambda c: c.get("asn") or ""},
        "expires": {"get": lambda c: str(c.get("expires") or "")[:10], "order": "value_desc"},
        "days": {"get": lambda c: "" if c.get("days") is None else str(c["days"]), "num": True},
        "ksize": {"get": lambda c: str(c.get("ksize") or "")},
        "sig": {"get": lambda c: c.get("sig") or ""},
        "proto": {"get": lambda c: c.get("proto") or ""},
        "grade": {"get": lambda c: c.get("grade") or "—", "param": "grade"},
        "bucket": {"get": lambda c: c.get("bucket") or "", "param": "bucket"},
        "hostname": {"get": lambda c: c.get("hostname") or ""},
        "status": {"get": lambda c: "Unknown" if c.get("days") is None else "Not Reviewed"},
        "severity": {"get": lambda c: _cert_severity(c)},
        "serial": {"get": lambda c: c.get("serial") or ""},
        "first_seen": {"get": lambda c: str(c.get("first") or "")[:10], "order": "value_desc"},
        "last_seen": {"get": lambda c: str(c.get("last") or "")[:10], "order": "value_desc"},
    },
    # Web exposure list (ui_certweb.web_exposure): one dict per web service
    "web": {
        "service": {"get": lambda r: f"{r['ip']}:{r['port']}"},
        "ip": {"get": lambda r: r.get("ip") or ""},
        "hostname": {"get": lambda r: r.get("hostname") or ""},
        "status": {"get": lambda r: "" if r.get("status") is None else str(r["status"]), "num": True},
        "title": {"get": lambda r: (r.get("title") or "").strip()},
        "server": {"get": lambda r: (r.get("server") or "").strip()},
        "tech": {"get": "tech"},
        "grade": {"get": lambda r: (r.get("tls_grade") or "").strip().upper()},
        "header": {"get": "missing_headers"},
        "scheme": {"get": lambda r: r.get("scheme") or ""},
        "asn": {"get": lambda r: r.get("asn") or ""},
        "first_seen": {"get": lambda r: str(r.get("first_seen") or "")[:10], "order": "value_desc"},
        "last_seen": {"get": lambda r: str(r.get("last_seen") or "")[:10], "order": "value_desc"},
    },
}


def _cell(sp, r, listify=None):
    g = sp["get"]
    if isinstance(g, str):
        v = r.get(g)
        if listify:
            v = listify(v)
        return [str(x).strip() for x in (v or []) if str(x).strip()]
    return [g(r)]


def strip_own(p, lst):
    """For a values=<col> request: the parameters without the column's own filters."""
    col = str(p.get("values") or "").strip().lower()
    if not col:
        return p
    drop = own_names(lst, col)
    return {k: v for k, v in p.items() if k not in drop}


def py_apply(rows, p, lst, listify=None):
    cols = PY_LISTS[lst]
    for col in _cols_in(p, "cf_"):
        sp = cols.get(col)
        want = set(_vals(p, f"cf_{col}"))
        if sp and want:
            rows = [r for r in rows if any(x in want for x in (_cell(sp, r, listify) or [""]))]
    for col in _cols_in(p, "cq_"):
        sp = cols.get(col)
        t = str(p.get(f"cq_{col}") or "").strip().lower()
        if sp and t:
            rows = [r for r in rows if any(t in x.lower() for x in _cell(sp, r, listify))]
    return rows


def py_values(rows, p, lst, listify=None):
    col = str(p.get("values") or "").strip().lower()
    sp = PY_LISTS[lst].get(col)
    if not sp:
        return {"col": col, "param": None, "values": [], "distinct": 0, "truncated": False, "error": "unknown column"}
    cnt = {}
    for r in rows:
        for x in set(_cell(sp, r, listify) or [""]):
            cnt[x] = cnt.get(x, 0) + 1
    vals = [{"value": k, "n": n} for k, n in cnt.items()]
    order = sp.get("order") or "count"
    if sp.get("num"):
        vals.sort(key=lambda e: (-e["n"], float(e["value"]) if re.fullmatch(r"-?\d+(\.\d+)?", e["value"]) else 1e18))
        order = "keep"
    elif order == "value_desc":
        vals.sort(key=lambda e: e["value"], reverse=True)
        order = "keep"
    return _finish(col, sp.get("param") or f"cf_{col}", vals, p, order=order)
