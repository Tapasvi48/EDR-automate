"""Queries area: visual query builder, saved queries with tracked daily trends, and dashboard widgets.

One small query model runs every Queries page:

    {"entity": "hosts", "match": "all",
     "conditions": [{"field": "country", "op": "eq", "value": "IN"},
                    {"match": "any", "conditions": [{"field": "risk", "op": "gte", "value": 80}, ...]}],
     "related": [{"mode": "has", "entity": "services", "match": "all",
                  "conditions": [{"field": "port", "op": "eq", "value": 3389}]}]}

It compiles to one parameterised SQLite statement (values are always bound, field names come from the catalogue
below, never from the request), so a count over 2,000 hosts / 6,000 services is a single aggregate.

The same query has a text form (the "Advanced" editor). It uses the explorer's key:value style:

    type:hosts country:IN risk>=80 (port:22 OR port:3389) has:services(port:3389 service~rdp) -tags:*

    key:value  equals          key~value  contains        key^value  starts with     key!=value  not equal
    key>n key>=n key<n key<=n  numbers and dates          last_seen<7d  within 7 days    first_seen>30d  older than 30 days
    key:[a,b]  any of           key:*  has a value         -key:*  is empty           -key~value  does not contain
    A OR B     either           ( … )  group               has:<type>( … ) / has_no:<type>( … )  a related record

Endpoints (all under /api/easm/query):
    GET  schema                      entity types, their fields, operators and relationships
    GET  counts                      record count per entity type (the type picker)
    GET  run?q=<json>|text=&size=    count + one page of rows (+ the canonical text and structured form)
    GET  values?entity=&field=&q=    the most common values of a field (value suggestions)
    GET  saved                       saved queries with their current count; records today's count of every tracked one
    POST saved / PUT saved/{id} / DELETE saved/{id}
    GET  saved/{id}/trend            the tracked daily counts
    GET  widget-data?...             a chart's data: number, grouped counts or a trend
    GET  widgets / POST widgets / PUT widgets/{id} / DELETE widgets/{id} / POST widgets/order   "My dashboard"
    GET  builtin/hygiene             data hygiene summary (per dataset and source)
    GET  builtin/sla                 SLA compliance of open findings
"""
import contextvars
import functools
import json
import re
import time
from collections import OrderedDict
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request

from . import db, vulnview

router = APIRouter()

MAX_CONDS = 40
MAX_DEPTH = 3
PAGE_MAX = 200
GROUP_MAX = 12


def _cert_days(col):
    return (f"(CASE WHEN json_valid({col}) THEN COALESCE(julianday(json_extract({col},'$.expires')) - julianday('now'),"
            f" json_extract({col},'$.days_left')) END)")


SEED = "(SELECT COALESCE(NULLIF(t.label,''), t.value) FROM targets t WHERE t.id={tid})"

# Domains: discovered sub-domains plus every scanned host name not already among them, one row per name.
DOMAINS_SQL = """(SELECT LOWER(s.host) AS name, MIN(s.first_seen) AS first_seen, MAX(s.last_seen) AS last_seen,
       GROUP_CONCAT(DISTINCT s.source) AS source, MAX(s.target_id) AS target_id, MAX(s.ips) AS ips, MAX(s.attribution) AS attribution
     FROM subdomains s GROUP BY LOWER(s.host)
   UNION ALL
   SELECT LOWER(h.hostname), MIN(h.first_seen), MAX(h.last_seen), 'scan', MAX(h.target_id), json_group_array(h.ip), MAX(h.attribution)
     FROM hosts h WHERE COALESCE(h.hostname,'')<>'' AND h.up=1
       AND LOWER(h.hostname) NOT IN (SELECT LOWER(host) FROM subdomains) GROUP BY LOWER(h.hostname))"""

# field: (label, sql template, type[, options]); templates use {a} (the entity's own alias) and {h} (its host row)
ENTITIES = OrderedDict()
ENTITIES["hosts"] = {
    "label": "Hosts", "one": "host", "icon": "desktop-tower", "level": "host",
    "from": "hosts {a}", "where": "{a}.up=1", "ip": "{a}.ip", "port": None, "host": "{a}",
    "key": "{a}.ip", "default_sort": ("risk", "desc"),
    "columns": ["ip", "hostname", "risk", "open_ports", "asn", "country", "seed", "last_seen"],
    "fields": OrderedDict([
        ("ip", ("IP address", "{a}.ip", "ip")),
        ("hostname", ("Host name", "{a}.hostname", "text")),
        ("risk", ("Risk score", "{a}.risk", "num")),
        ("open_ports", ("Open ports", "{a}.open_ports", "num")),
        ("os", ("Operating system", "{a}.os_guess", "text")),
        ("asn", ("ASN", "{a}.asn", "text")),
        ("asn_holder", ("ASN holder", "{a}.asn_holder", "text")),
        ("org", ("Organisation", "COALESCE(NULLIF({a}.org,''),{a}.asn_holder)", "text")),
        ("country", ("Country", "{a}.country", "text")),
        ("seed", ("Seed", SEED.format(tid="{a}.target_id"), "text")),
        ("attribution", ("Attribution", "COALESCE({a}.attribution,'unverified')", "enum", ["verified", "likely", "unverified", "rejected"])),
        ("tags", ("Tags", "{a}.tags", "text")),
        ("watched", ("Watched", "COALESCE({a}.watched,0)", "bool")),
        ("first_seen", ("First seen", "{a}.first_seen", "date")),
        ("last_seen", ("Last seen", "{a}.last_seen", "date")),
    ]),
}
ENTITIES["services"] = {
    "label": "Services", "one": "service", "icon": "plugs-connected", "level": "port",
    "from": "ports {a} JOIN hosts {h} ON {h}.ip={a}.ip", "where": "{a}.state='open'", "ip": "{a}.ip", "port": "{a}.port",
    "host": "{h}", "key": "{a}.ip || ':' || {a}.port || '/' || {a}.proto", "default_sort": ("risk", "desc"),
    "columns": ["ip", "port", "proto", "service", "product", "version", "risk", "last_seen"],
    "fields": OrderedDict([
        ("ip", ("IP address", "{a}.ip", "ip")),
        ("port", ("Port", "{a}.port", "num")),
        ("proto", ("Protocol", "{a}.proto", "enum", ["tcp", "udp"])),
        ("service", ("Service", "COALESCE(NULLIF({a}.service,''),'unknown')", "text")),
        ("product", ("Product", "{a}.product", "text")),
        ("version", ("Version", "{a}.version", "text")),
        ("risk", ("Risk score", "{a}.risk", "num")),
        ("tls", ("Has TLS", "({a}.tls IS NOT NULL AND {a}.tls<>'')", "bool")),
        ("hostname", ("Host name", "{h}.hostname", "text")),
        ("asn", ("ASN", "{h}.asn", "text")),
        ("country", ("Country", "{h}.country", "text")),
        ("seed", ("Seed", SEED.format(tid="{h}.target_id"), "text")),
        ("first_seen", ("First seen", "{a}.first_seen", "date")),
        ("last_seen", ("Last seen", "{a}.last_seen", "date")),
    ]),
}
ENTITIES["certificates"] = {
    "label": "Certificates", "one": "certificate", "icon": "certificate", "level": "port",
    "from": "ports {a} JOIN hosts {h} ON {h}.ip={a}.ip", "where": "{a}.state='open' AND json_valid({a}.tls)",
    "ip": "{a}.ip", "port": "{a}.port", "host": "{h}", "key": "{a}.ip || ':' || {a}.port", "default_sort": ("days_left", "asc"),
    "columns": ["subject", "issuer", "days_left", "expires", "self_signed", "ip", "port"],
    "fields": OrderedDict([
        ("subject", ("Subject", "REPLACE(json_extract({a}.tls,'$.subject'),'CN=','')", "text")),
        ("issuer", ("Issuer", "json_extract({a}.tls,'$.issuer')", "text")),
        ("expires", ("Expires", "json_extract({a}.tls,'$.expires')", "date")),
        ("days_left", ("Days until expiry", "CAST(" + _cert_days("{a}.tls") + " AS INTEGER)", "num")),
        ("self_signed", ("Self-signed", "COALESCE(json_extract({a}.tls,'$.self_signed'),0)", "bool")),
        ("key", ("Key", "json_extract({a}.tls,'$.key')", "text")),
        ("sig_algo", ("Signature algorithm", "json_extract({a}.tls,'$.sig_algo')", "text")),
        ("grade", ("TLS grade", "json_extract({a}.tls,'$.grade')", "text")),
        ("serial", ("Serial", "json_extract({a}.tls,'$.serial')", "text")),
        ("ip", ("IP address", "{a}.ip", "ip")),
        ("port", ("Port", "{a}.port", "num")),
        ("seed", ("Seed", SEED.format(tid="{h}.target_id"), "text")),
        ("first_seen", ("First seen", "{a}.first_seen", "date")),
        ("last_seen", ("Last seen", "{a}.last_seen", "date")),
    ]),
}
ENTITIES["domains"] = {
    "label": "Domains", "one": "domain", "icon": "globe-hemisphere-west", "level": "domain",
    "from": DOMAINS_SQL + " {a}", "where": "", "ip": None, "port": None, "host": None,
    "key": "{a}.name", "default_sort": ("name", "asc"),
    "columns": ["name", "addresses", "source", "seed", "first_seen", "last_seen"],
    "fields": OrderedDict([
        ("name", ("Domain name", "{a}.name", "text")),
        ("addresses", ("Addresses", "COALESCE(json_array_length({a}.ips),0)", "num")),
        ("source", ("Source", "{a}.source", "text")),
        ("seed", ("Seed", SEED.format(tid="{a}.target_id"), "text")),
        ("attribution", ("Attribution", "COALESCE({a}.attribution,'unverified')", "enum", ["verified", "likely", "unverified", "rejected"])),
        ("first_seen", ("First seen", "{a}.first_seen", "date")),
        ("last_seen", ("Last seen", "{a}.last_seen", "date")),
    ]),
}
ENTITIES["web"] = {
    "label": "Web entities", "one": "web entity", "icon": "browsers", "level": "port",
    "from": "web {a} JOIN hosts {h} ON {h}.ip={a}.ip", "where": "", "ip": "{a}.ip", "port": "{a}.port", "host": "{h}",
    "key": "{a}.ip || ':' || {a}.port", "default_sort": ("last_seen", "desc"),
    "columns": ["url", "status", "title", "server", "tech", "tls_grade", "last_seen"],
    "fields": OrderedDict([
        ("url", ("URL", "{a}.url", "text")),
        ("ip", ("IP address", "{a}.ip", "ip")),
        ("port", ("Port", "{a}.port", "num")),
        ("scheme", ("Scheme", "{a}.scheme", "enum", ["http", "https"])),
        ("status", ("HTTP status", "{a}.status", "num")),
        ("title", ("Page title", "{a}.title", "text")),
        ("server", ("Server", "{a}.server", "text")),
        ("tech", ("Technology", "{a}.tech", "text")),
        ("missing_headers", ("Missing headers", "{a}.missing_headers", "text")),
        ("tls_grade", ("TLS grade", "{a}.tls_grade", "text")),
        ("cdn", ("CDN", "{a}.cdn", "text")),
        ("waf", ("WAF", "{a}.waf", "text")),
        ("source", ("Source", "{a}.source", "text")),
        ("first_seen", ("First seen", "{a}.first_seen", "date")),
        ("last_seen", ("Last seen", "{a}.last_seen", "date")),
    ]),
}
_FKIND = contextvars.ContextVar("easm_query_findings_kind", default=vulnview.DEFAULT_KIND)


class _FindingsWhere(str):
    """The findings entity's base WHERE: not a telecom roll-up row, and of the ?evidence= kind of the request being
    served (easm/vulnview.py; active by default), so every query, count, value list and widget over findings follows
    the page's Active / Passive / All switch. The kind is set per request by `_kinded`."""

    def format(self, *args, **kw):
        return f"{str.format(self, *args, **kw)} AND {vulnview.evidence_sql(_FKIND.get(), kw.get('a', ''))}"


def _kinded(fn):
    """Endpoint decorator: the request's ?evidence= kind (vulnview.kind) holds for the findings entity while it runs."""
    @functools.wraps(fn)
    def wrapper(*args, **kw):
        req = kw.get("request")
        tok = _FKIND.set(vulnview.kind(dict(req.query_params)) if req is not None else vulnview.DEFAULT_KIND)
        try:
            return fn(*args, **kw)
        finally:
            _FKIND.reset(tok)
    return wrapper


ENTITIES["findings"] = {
    "label": "Findings", "one": "finding", "icon": "warning", "level": "port",
    "from": "vulns {a} JOIN hosts {h} ON {h}.ip={a}.ip", "where": _FindingsWhere("{a}.vuln_id NOT LIKE 'telco-exposure-%'"),
    "ip": "{a}.ip", "port": "{a}.port", "host": "{h}", "key": "{a}.id", "default_sort": ("cvss", "desc"),
    "columns": ["vuln_id", "name", "severity", "cvss", "status", "ip", "port", "first_seen"],
    "fields": OrderedDict([
        ("vuln_id", ("Finding id / CVE", "{a}.vuln_id", "text")),
        ("name", ("Title", "{a}.name", "text")),
        ("severity", ("Severity", "COALESCE(NULLIF({a}.severity,'unknown'),'info')", "enum", ["critical", "high", "medium", "low", "info"])),
        ("cvss", ("CVSS", "{a}.cvss", "num")),
        ("status", ("Status", "{a}.status", "enum", ["open", "fixed", "accepted"])),
        ("kev", ("Known exploited (KEV)", "COALESCE({a}.kev,0)", "bool")),
        ("epss", ("EPSS", "{a}.epss", "num")),
        ("priority", ("Priority", "{a}.priority", "num")),
        ("confidence", ("Confidence", "{a}.confidence", "enum", ["confirmed", "likely", "possible"])),
        ("source", ("Source", "{a}.source", "text")),
        ("category", ("Category", "{a}.category", "text")),
        ("ip", ("IP address", "{a}.ip", "ip")),
        ("port", ("Port", "{a}.port", "num")),
        ("first_seen", ("First seen", "{a}.first_seen", "date")),
        ("last_seen", ("Last seen", "{a}.last_seen", "date")),
    ]),
}
ALIAS_KEYS = {"type": None, "hosts": "hosts", "host": "hosts", "services": "services", "service": "services",
              "certificates": "certificates", "certificate": "certificates", "certs": "certificates",
              "domains": "domains", "domain": "domains", "web": "web", "webs": "web", "findings": "findings",
              "finding": "findings", "vulns": "findings"}

OPS = OrderedDict([
    ("eq", "is"), ("neq", "is not"), ("contains", "contains"), ("not_contains", "does not contain"),
    ("starts", "starts with"), ("gt", "greater than"), ("gte", "at least"), ("lt", "less than"), ("lte", "at most"),
    ("in", "is any of"), ("not_empty", "has a value"), ("empty", "is empty"),
    ("within_days", "within the last (days)"), ("older_days", "older than (days)"),
])
OPS_BY_TYPE = {
    "text": ["eq", "neq", "contains", "not_contains", "starts", "in", "not_empty", "empty"],
    "ip": ["eq", "neq", "starts", "contains", "in", "not_empty"],
    "num": ["eq", "neq", "gt", "gte", "lt", "lte", "in", "not_empty", "empty"],
    "enum": ["eq", "neq", "in"],
    "bool": ["eq"],
    "date": ["within_days", "older_days", "gt", "lt", "not_empty", "empty"],
}
NO_VALUE = {"not_empty", "empty"}


class QueryError(ValueError):
    pass


# ------------------------------------------------------------------ validation
def _num(v, what):
    try:
        f = float(str(v).strip())
    except (TypeError, ValueError):
        raise QueryError(f"{what} needs a number, not “{v}”")
    return int(f) if f.is_integer() else f


def _bool(v):
    s = str(v).strip().lower()
    if s in ("1", "true", "yes", "y", "on"):
        return 1
    if s in ("0", "false", "no", "n", "off"):
        return 0
    raise QueryError(f"“{v}” is not true or false")


def _norm_cond(entity, c, depth):
    if not isinstance(c, dict):
        raise QueryError("a condition must be an object")
    if "conditions" in c:
        if depth >= MAX_DEPTH:
            raise QueryError("groups nest at most three deep")
        return _norm_group(entity, c, depth + 1)
    f = str(c.get("field") or "")
    spec = ENTITIES[entity]["fields"].get(f)
    if not spec:
        raise QueryError(_no_field(entity, f))
    typ = spec[2]
    op = str(c.get("op") or "eq")
    if op not in OPS_BY_TYPE[typ]:
        raise QueryError(f"“{OPS.get(op, op)}” does not apply to {spec[0]}")
    out = {"field": f, "op": op}
    if op in NO_VALUE:
        return out
    v = c.get("value")
    if op == "in":
        vals = v if isinstance(v, list) else [x for x in re.split(r"\s*,\s*", str(v or "")) if x]
        vals = [str(x).strip() for x in vals if str(x).strip()][:200]
        if not vals:
            raise QueryError(f"{spec[0]}: give at least one value")
        if typ == "num":
            vals = [_num(x, spec[0]) for x in vals]
        out["value"] = vals
        return out
    if v is None or str(v).strip() == "":
        raise QueryError(f"{spec[0]} {OPS[op]} … needs a value")
    if typ == "bool":
        out["value"] = _bool(v)
    elif typ == "num" or op in ("within_days", "older_days"):
        out["value"] = _num(v, spec[0])
    elif typ == "enum" and op in ("eq", "neq"):
        out["value"] = str(v).strip().lower()
    else:
        out["value"] = str(v).strip()[:300]
    return out


def _norm_group(entity, g, depth=0):
    conds = g.get("conditions") or []
    if not isinstance(conds, list):
        raise QueryError("conditions must be a list")
    match = "any" if str(g.get("match") or "all").lower() in ("any", "or") else "all"
    return {"match": match, "conditions": [_norm_cond(entity, c, depth) for c in conds[:MAX_CONDS]]}


def normalize(q):
    """A request's query object -> a validated copy (raises QueryError with a readable message)."""
    if isinstance(q, str):
        try:
            q = json.loads(q)
        except ValueError:
            raise QueryError("the query is not valid JSON")
    if not isinstance(q, dict):
        raise QueryError("the query must be an object")
    ent = str(q.get("entity") or "hosts")
    if ent not in ENTITIES:
        raise QueryError(f"unknown record type “{ent}”")
    out = {"entity": ent}
    out.update(_norm_group(ent, q))
    rel = []
    for r in (q.get("related") or [])[:6]:
        if not isinstance(r, dict):
            continue
        re_ent = str(r.get("entity") or "")
        if re_ent not in ENTITIES:
            raise QueryError(f"unknown related type “{re_ent}”")
        if re_ent == ent:
            raise QueryError("a related step must be another record type")
        item = {"mode": "has_no" if r.get("mode") == "has_no" else "has", "entity": re_ent}
        item.update(_norm_group(re_ent, r))
        rel.append(item)
    out["related"] = rel
    n = _count_conds(out)
    if n > MAX_CONDS:
        raise QueryError(f"a query holds at most {MAX_CONDS} conditions")
    return out


def _count_conds(g):
    n = 0
    for c in g.get("conditions") or []:
        n += _count_conds(c) if "conditions" in c else 1
    for r in g.get("related") or []:
        n += _count_conds(r)
    return n


# ------------------------------------------------------------------ SQL
class _Alias:
    def __init__(self):
        self.n = 0

    def next(self):
        self.n += 1
        return f"e{self.n}", f"e{self.n}h"


def _fx(entity, field, a, h):
    return ENTITIES[entity]["fields"][field][1].format(a=a, h=h)


def _cond_sql(entity, c, a, h):
    spec = ENTITIES[entity]["fields"][c["field"]]
    x, typ, op, v = _fx(entity, c["field"], a, h), spec[2], c["op"], c.get("value")
    text = typ in ("text", "ip", "enum")
    if op == "not_empty":
        return f"({x} IS NOT NULL AND CAST({x} AS TEXT) NOT IN ('', '[]'))" if typ == "text" else f"({x} IS NOT NULL AND CAST({x} AS TEXT)<>'')", []
    if op == "empty":
        return f"({x} IS NULL OR CAST({x} AS TEXT) IN ('', '[]'))", []
    if op == "in":
        if text:
            return f"LOWER(COALESCE({x},'')) IN ({','.join('?' * len(v))})", [str(s).lower() for s in v]
        return f"{x} IN ({','.join('?' * len(v))})", list(v)
    if op == "within_days":
        return f"{x} >= ?", [db.iso(db.now() - timedelta(days=float(v)))]
    if op == "older_days":
        return f"{x} < ?", [db.iso(db.now() - timedelta(days=float(v)))]
    if op in ("contains", "not_contains"):
        s = f"LOWER(COALESCE({x},'')) LIKE ? ESCAPE '\\'"
        like = "%" + _esc_like(str(v).lower()) + "%"
        return (s if op == "contains" else f"NOT ({s})"), [like]
    if op == "starts":
        return f"LOWER(COALESCE({x},'')) LIKE ? ESCAPE '\\'", [_esc_like(str(v).lower()) + "%"]
    cmp = {"eq": "=", "neq": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
    if typ == "date":
        return f"{x} {cmp} ?", [str(v)]
    if text:
        if op == "neq":
            return f"LOWER(COALESCE({x},'')) <> ?", [str(v).lower()]
        return f"LOWER({x}) {cmp} ?", [str(v).lower()]
    if op == "neq":
        return f"COALESCE({x},-1e18) <> ?", [v]
    return f"{x} {cmp} ?", [v]


def _esc_like(s):
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _group_sql(entity, g, a, h):
    parts, prm = [], []
    for c in g["conditions"]:
        s, p = _group_sql(entity, c, a, h) if "conditions" in c else _cond_sql(entity, c, a, h)
        parts.append(f"({s})")
        prm += p
    if not parts:
        return "1=1", []
    return (" OR " if g["match"] == "any" else " AND ").join(parts), prm


def _related_sql(entity, a, r, al):
    """has / has_no: the related rows are one non-correlated sub-select (SQLite runs it once and probes it), keyed by
    address, or by address + port when both sides live on a port (a service HAS a finding on that same port)."""
    b, bh = al.next()
    A, B = ENTITIES[entity], ENTITIES[r["entity"]]
    s, p = _group_sql(r["entity"], r, b, bh)
    where = ([B["where"].format(a=b, h=bh)] if B["where"] else []) + [f"({s})"]
    frm = B["from"].format(a=b, h=bh)
    if B["ip"]:
        bip = B["ip"].format(a=b, h=bh)
    else:                                   # a domain: each of its addresses
        frm, bip = f"{frm} CROSS JOIN json_each({b}.ips) jj", "jj.value"
    if A["port"] and B["port"]:
        # one text key per (address, port): SQLite builds a single-column index over the sub-select once
        sel = f"{bip} || '|' || COALESCE({B['port'].format(a=b, h=bh)},-1)"
        lhs = f"({A['ip'].format(a=a)} || '|' || COALESCE({A['port'].format(a=a, h=a + 'h')},-1))"
    else:
        sel, lhs = bip, (A["ip"].format(a=a) if A["ip"] else "ja.value")
    sub = f"SELECT {sel} FROM {frm} WHERE {' AND '.join(where)}"
    cond = f"{lhs} IN ({sub})" if A["ip"] else f"EXISTS (SELECT 1 FROM json_each({a}.ips) ja WHERE ja.value IN ({sub}))"
    return (cond if r["mode"] == "has" else f"NOT ({cond})"), p


def compile_where(q, a="e0", h="e0h"):
    """(FROM clause, WHERE clause, params) for a normalized query."""
    e = ENTITIES[q["entity"]]
    al = _Alias()
    where, prm = [], []
    if e["where"]:
        where.append(e["where"].format(a=a, h=h))
    s, p = _group_sql(q["entity"], q, a, h)
    where.append(f"({s})")
    prm += p
    for r in q.get("related") or []:
        s, p = _related_sql(q["entity"], a, r, al)
        where.append(s)
        prm += p
    return e["from"].format(a=a, h=h), " AND ".join(where), prm


def count(q):
    frm, where, prm = compile_where(q)
    return db.one(f"SELECT COUNT(*) n FROM {frm} WHERE {where}", prm)["n"]


def run(q, size=50, page=1, sort=None, direction=None, columns=None):
    e = ENTITIES[q["entity"]]
    frm, where, prm = compile_where(q)
    total = db.one(f"SELECT COUNT(*) n FROM {frm} WHERE {where}", prm)["n"]
    cols = [c for c in (columns or e["columns"]) if c in e["fields"]][:12] or list(e["columns"])
    srt = sort if sort in e["fields"] else e["default_sort"][0]
    dr = (direction or (e["default_sort"][1] if srt == e["default_sort"][0] else "asc")).lower()
    dr = "DESC" if dr == "desc" else "ASC"
    rows = []
    if size > 0:
        sel = ", ".join(f"{_fx(q['entity'], c, 'e0', 'e0h')} AS \"{c}\"" for c in cols)
        extra = ""
        if e["ip"] and "ip" not in cols:
            extra = f", {e['ip'].format(a='e0')} AS _ip"
        sx = _fx(q["entity"], srt, "e0", "e0h")
        rows = db.rows(f"SELECT {sel}{extra} FROM {frm} WHERE {where} ORDER BY ({sx}) IS NULL, {sx} {dr} LIMIT ? OFFSET ?",
                       prm + [size, (page - 1) * size])
    return {"total": total, "rows": rows, "columns": [{"key": c, "label": e["fields"][c][0], "type": e["fields"][c][2]} for c in cols],
            "sort": srt, "dir": dr.lower(), "page": page, "size": size}


# ------------------------------------------------------------------ text form
_OPS_TXT = [(">=", "gte"), ("<=", "lte"), ("!=", "neq"), ("!~", "not_contains"), (">", "gt"), ("<", "lt"),
            ("~", "contains"), ("^", "starts"), (":", "eq")]


def _quote(v):
    s = str(v)
    if s == "" or re.search(r'[\s()":,\[\]]', s) or s.upper() in ("OR", "AND"):
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return s


def _cond_text(entity, c):
    f, op, v = c["field"], c["op"], c.get("value")
    typ = ENTITIES[entity]["fields"][f][2]
    if op == "not_empty":
        return f"{f}:*"
    if op == "empty":
        return f"-{f}:*"
    if op == "in":
        return f"{f}:[{','.join(_quote(x) for x in v)}]"
    if op == "within_days":
        return f"{f}<{_fmtn(v)}d"
    if op == "older_days":
        return f"{f}>{_fmtn(v)}d"
    if typ == "bool":
        v = "true" if v else "false"
    sym = {"eq": ":", "neq": "!=", "contains": "~", "not_contains": "!~", "starts": "^", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
    return f"{f}{sym}{_quote(_fmtn(v) if isinstance(v, (int, float)) else v)}"


def _fmtn(v):
    return str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)


def _group_text(entity, g, top=False):
    out = []
    for c in g["conditions"]:
        if "conditions" in c:
            inner = _group_text(entity, c)
            out.append(f"({inner})" if inner else "")
        else:
            out.append(_cond_text(entity, c))
    out = [x for x in out if x]
    return (" OR " if g["match"] == "any" else " ").join(out)


def to_text(q):
    parts = [f"type:{q['entity']}"]
    body = _group_text(q["entity"], q)
    if body:
        parts.append(f"({body})" if q["match"] == "any" and q.get("related") else body)
    for r in q.get("related") or []:
        parts.append(f"{r['mode']}:{r['entity']}({_group_text(r['entity'], r)})")
    return " ".join(parts)


def _tokens(text):
    toks, i, s = [], 0, str(text or "")
    while i < len(s):
        ch = s[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "()":
            toks.append(ch)
            i += 1
            continue
        j, buf = i, ""
        while j < len(s) and not s[j].isspace() and s[j] not in "()":
            if s[j] == '"':
                k = j + 1
                while k < len(s) and s[k] != '"':
                    k += 2 if s[k] == "\\" else 1
                buf += s[j:k + 1]
                j = k + 1
            elif s[j] == "[":
                k = s.find("]", j)
                k = len(s) - 1 if k < 0 else k
                buf += s[j:k + 1]
                j = k + 1
            else:
                buf += s[j]
                j += 1
        # has:services( — keep the opening bracket with the word so the parser sees a related step
        if j < len(s) and s[j] == "(" and re.match(r"(?i)^(has|has_no):\w+$", buf):
            buf += "("
            j += 1
        toks.append(buf)
        i = j
    return toks


def _unq(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return re.sub(r'\\(.)', r'\1', v[1:-1])
    return v


def _parse_cond(entity, tok):
    neg = tok.startswith("-")
    t = tok[1:] if neg else tok
    m = re.match(r"^([A-Za-z_][\w]*)", t)
    if not m:
        raise QueryError(f"cannot read “{tok}”")
    f = m.group(1).lower()
    rest = t[m.end():]
    spec = ENTITIES[entity]["fields"].get(f)
    if not spec:
        raise QueryError(_no_field(entity, f))
    for sym, op in _OPS_TXT:
        if rest.startswith(sym):
            raw = rest[len(sym):]
            break
    else:
        raise QueryError(f"“{tok}” needs an operator such as : ~ > <")
    typ = spec[2]
    if op == "eq" and raw == "*":
        return {"field": f, "op": "empty" if neg else "not_empty"}
    if op == "eq" and raw.startswith("[") and raw.endswith("]"):
        vals = [_unq(x) for x in re.findall(r'"(?:[^"\\]|\\.)*"|[^,\[\]]+', raw[1:-1]) if x.strip()]
        return {"field": f, "op": "in", "value": vals}
    val = _unq(raw)
    if typ == "date" and op in ("lt", "gt") and re.fullmatch(r"\d+(\.\d+)?d", val):
        return {"field": f, "op": "within_days" if op == "lt" else "older_days", "value": val[:-1]}
    if neg:
        op = {"eq": "neq", "contains": "not_contains", "neq": "eq", "not_contains": "contains"}.get(op, op)
    return {"field": f, "op": op, "value": val}


def _no_field(entity, f):
    other = [k for k, e in ENTITIES.items() if k != entity and f in e["fields"]]
    hint = f" — try has:{other[0]}({f}:…)" if other else f" (fields: {', '.join(ENTITIES[entity]['fields'])})"
    return f"{ENTITIES[entity]['label']} have no field “{f}”{hint}"


def _parse_group(entity, toks, i, closing):
    items, joins = [], []
    while i < len(toks):
        t = toks[i]
        if t == ")":
            if not closing:
                raise QueryError("a “)” has no matching “(”")
            break
        if t.upper() in ("OR", "AND"):
            if not items or len(joins) != len(items) - 1:
                raise QueryError(f"“{t}” needs a condition on both sides")
            joins.append(t.upper())
            i += 1
            continue
        if items and len(joins) < len(items):
            joins.append("AND")        # two conditions side by side: AND
        if t == "(":
            sub, sj, i = _parse_group(entity, toks, i + 1, True)
            items.append(_mk_group(sub, sj))
            continue
        items.append(("cond", t))
        i += 1
    else:
        if closing:
            raise QueryError("a “(” is never closed")
    if joins and len(joins) >= len(items):
        raise QueryError(f"“{joins[-1]}” needs a condition on both sides")
    return items, joins, i + 1


def _mk_group(items, joins):
    kinds = set(joins)
    if len(kinds) > 1:
        raise QueryError("mixing AND and OR at one level is ambiguous — wrap one side in ( )")
    return {"_items": items, "match": "any" if kinds == {"OR"} else "all"}


def parse_text(text):
    """The Advanced editor's text -> a normalized query (raises QueryError)."""
    toks = _tokens(text)
    entity = "hosts"
    rest = []
    for t in toks:
        m = re.match(r"(?i)^type:(\w+)$", t)
        if m:
            ent = ALIAS_KEYS.get(m.group(1).lower())
            if not ent:
                raise QueryError(f"unknown record type “{m.group(1)}” (types: {', '.join(ENTITIES)})")
            entity = ent
        else:
            rest.append(t)
    # pull out the related steps: has:<type>( … )
    main, related, i = [], [], 0
    while i < len(rest):
        m = re.match(r"(?i)^(has|has_no):(\w+)\($", rest[i])
        if m:
            ent = ALIAS_KEYS.get(m.group(2).lower())
            if not ent:
                raise QueryError(f"unknown related type “{m.group(2)}”")
            depth, j = 1, i + 1
            while j < len(rest) and depth:
                depth += 1 if rest[j] == "(" or rest[j].endswith("(") else (-1 if rest[j] == ")" else 0)
                j += 1
            if depth:
                raise QueryError(f"“{rest[i]}” is never closed")
            items, joins, _ = _parse_group(ent, rest[i + 1:j - 1], 0, False)
            g = _mk_group(items, joins)
            related.append({"mode": m.group(1).lower(), "entity": ent, **_materialize(ent, g)})
            if main and main[-1].upper() == "OR":
                raise QueryError("a has: step always narrows the query — it cannot be joined with OR")
            if main and main[-1].upper() == "AND":
                main.pop()
            i = j
            continue
        main.append(rest[i])
        i += 1
    items, joins, _ = _parse_group(entity, main, 0, False)
    g = _materialize(entity, _mk_group(items, joins))
    if len(g["conditions"]) == 1 and "conditions" in g["conditions"][0]:
        g = g["conditions"][0]
    return normalize({"entity": entity, **g, "related": related})


def _materialize(entity, g):
    conds = []
    for kind in g["_items"]:
        if isinstance(kind, dict):
            conds.append(_materialize(entity, kind))
        else:
            conds.append(_parse_cond(entity, kind[1]))
    return {"match": g["match"], "conditions": conds}


# ------------------------------------------------------------------ request helpers
def _query_from(p):
    if p.get("text") not in (None, ""):
        return parse_text(p["text"])
    if p.get("saved"):
        sq = db.one("SELECT query FROM saved_queries WHERE id=?", (_int(p["saved"], 0, 0, 10 ** 9),))
        if not sq:
            raise QueryError("that saved query no longer exists")
        return normalize(sq["query"])
    return normalize(p.get("q") or {"entity": p.get("entity") or "hosts"})


def _int(v, d, lo, hi):
    try:
        return max(lo, min(hi, int(str(v).strip())))
    except (TypeError, ValueError):
        return d


def _bad(e):
    raise HTTPException(400, str(e))


def _actor(request):
    try:
        from . import auth
        return auth.actor_name(request)
    except Exception:  # noqa: BLE001 — auth off in some deployments
        return "aether.admin"


# ------------------------------------------------------------------ endpoints: builder
@router.get("/api/easm/query/schema")
def query_schema():
    from . import priority
    prio = priority.enabled()   # the finding Priority field only while prioritisation is on (owner, Dec 24)
    ents = []
    for k, e in ENTITIES.items():
        ents.append({"key": k, "label": e["label"], "one": e["one"], "icon": e["icon"], "columns": e["columns"],
                     "fields": [{"key": f, "label": s[0], "type": s[2], "options": s[3] if len(s) > 3 else None,
                                 "ops": OPS_BY_TYPE[s[2]]} for f, s in e["fields"].items()
                                if prio or not (k == "findings" and f == "priority")]})
    return {"entities": ents, "ops": [{"key": k, "label": v, "no_value": k in NO_VALUE} for k, v in OPS.items()]}


@router.get("/api/easm/query/counts")
@_kinded
def query_counts(request: Request):
    out = []
    for k, e in ENTITIES.items():
        frm = e["from"].format(a="e0", h="e0h")
        where = e["where"].format(a="e0", h="e0h") or "1=1"
        out.append({"key": k, "label": e["label"], "icon": e["icon"], "n": db.one(f"SELECT COUNT(*) n FROM {frm} WHERE {where}")["n"]})
    return {"entities": out}


@router.get("/api/easm/query/run")
@_kinded
def query_run(request: Request):
    p = dict(request.query_params)
    t0 = time.perf_counter()
    try:
        q = _query_from(p)
    except QueryError as e:
        _bad(e)
    cols = [c for c in str(p.get("columns") or "").split(",") if c] or None
    res = run(q, size=_int(p.get("size"), 50, 0, PAGE_MAX), page=_int(p.get("page"), 1, 1, 10 ** 6),
              sort=p.get("sort"), direction=p.get("dir"), columns=cols)
    res.update({"query": q, "text": to_text(q), "entity": q["entity"], "ms": round((time.perf_counter() - t0) * 1000, 1)})
    return res


@router.get("/api/easm/query/values")
@_kinded
def query_values(request: Request, entity: str = "hosts", field: str = "", q: str = ""):
    e = ENTITIES.get(entity)
    if not e or field not in e["fields"]:
        raise HTTPException(400, "unknown field")
    spec = e["fields"][field]
    if spec[2] in ("bool",):
        return {"values": [{"value": "true"}, {"value": "false"}]}
    if spec[2] == "date":
        return {"values": []}
    x = _fx(entity, field, "e0", "e0h")
    frm = e["from"].format(a="e0", h="e0h")
    where = [e["where"].format(a="e0", h="e0h")] if e["where"] else []
    prm = []
    if q:
        where.append(f"LOWER(CAST({x} AS TEXT)) LIKE ? ESCAPE '\\'")
        prm.append("%" + _esc_like(q.lower()) + "%")
    if field == "tech":   # JSON list of names: one suggestion per technology
        rows = db.rows(f"""SELECT j.value AS value, COUNT(*) n FROM {frm}, json_each(CASE WHEN json_valid({x}) THEN {x} ELSE '[]' END) j
                           {('WHERE ' + ' AND '.join(where)) if where else ''} GROUP BY j.value ORDER BY n DESC LIMIT 25""", prm)
    else:
        where.append(f"{x} IS NOT NULL AND CAST({x} AS TEXT)<>''")
        rows = db.rows(f"SELECT {x} AS value, COUNT(*) n FROM {frm} WHERE {' AND '.join(where)} GROUP BY 1 ORDER BY n DESC LIMIT 25", prm)
    return {"values": [{"value": str(r["value"]), "n": r["n"]} for r in rows]}


# ------------------------------------------------------------------ saved queries + trends
def _today():
    return db.iso()[:10]


def record_trends(ids=None):
    """Store today's count of every tracked saved query that has none yet. Lazy: called when a page that shows the
    trends loads, so there is no background job; at most one row per query per day (the primary key)."""
    day = _today()
    sql = """SELECT s.id, s.query FROM saved_queries s WHERE s.tracked=1
             AND NOT EXISTS (SELECT 1 FROM query_trend t WHERE t.query_id=s.id AND t.day=?)"""
    prm = [day]
    if ids:
        sql += f" AND s.id IN ({','.join('?' * len(ids))})"
        prm += list(ids)
    c = db.get_conn()
    n = 0
    for r in db.rows(sql, prm):
        try:
            cnt = count(normalize(r["query"]))
        except (QueryError, ValueError):
            continue
        c.execute("INSERT OR IGNORE INTO query_trend(query_id, day, count) VALUES(?,?,?)", (r["id"], day, cnt))
        n += 1
    return n


def _trend(qid, days=90):
    since = db.iso(db.now() - timedelta(days=days))[:10]
    return [{"day": r["day"], "n": r["count"]} for r in
            db.rows("SELECT day, count FROM query_trend WHERE query_id=? AND day>=? ORDER BY day", (qid, since))]


def _saved_row(r, with_count=True):
    try:
        q = normalize(r["query"])
        txt, n, err = to_text(q), (count(q) if with_count else None), None
    except QueryError as e:
        q, txt, n, err = None, "", None, str(e)
    return {"id": r["id"], "name": r["name"], "description": r["description"] or "", "entity": r["entity"],
            "query": q, "text": txt, "count": n, "error": err, "tracked": bool(r["tracked"]),
            "created_by": r["created_by"] or "", "created_at": r["created_at"], "updated_at": r["updated_at"]}


@router.get("/api/easm/query/saved")
def saved_list(q: str = "", trends: int = 1):
    record_trends()
    sql, prm = "SELECT * FROM saved_queries", []
    if q:
        sql += " WHERE LOWER(name) LIKE ? OR LOWER(description) LIKE ?"
        prm = [f"%{q.lower()}%"] * 2
    out = [_saved_row(r) for r in db.rows(sql + " ORDER BY tracked DESC, LOWER(name)", prm)]
    if trends:
        for x in out:
            x["trend"] = _trend(x["id"]) if x["tracked"] else []
    return {"rows": out, "total": len(out)}


def _saved_body(body, partial=False):
    out = {}
    if not partial or "name" in body:
        name = str(body.get("name") or "").strip()[:120]
        if not name:
            raise HTTPException(400, "give the query a name")
        out["name"] = name
    if "description" in body:
        out["description"] = str(body.get("description") or "").strip()[:500]
    if not partial or "query" in body or "text" in body:
        try:
            q = parse_text(body["text"]) if body.get("text") else normalize(body.get("query") or {})
        except QueryError as e:
            raise HTTPException(400, str(e))
        out["query"] = json.dumps(q, separators=(",", ":"))
        out["entity"] = q["entity"]
    if "tracked" in body:
        out["tracked"] = 1 if body.get("tracked") else 0
    return out


@router.post("/api/easm/query/saved")
async def saved_create(request: Request):
    body = await request.json()
    v = _saved_body(body if isinstance(body, dict) else {})
    if db.one("SELECT 1 FROM saved_queries WHERE LOWER(name)=?", (v["name"].lower(),)):
        raise HTTPException(409, f"a saved query called “{v['name']}” already exists")
    now = db.iso()
    cur = db.get_conn().execute(
        "INSERT INTO saved_queries(name, description, entity, query, tracked, created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
        (v["name"], v.get("description", ""), v["entity"], v["query"], v.get("tracked", 0), _actor(request), now, now))
    qid = cur.lastrowid
    if v.get("tracked"):
        record_trends([qid])
    return _saved_row(db.one("SELECT * FROM saved_queries WHERE id=?", (qid,)))


@router.put("/api/easm/query/saved/{qid}")
async def saved_update(qid: int, request: Request):
    if not db.one("SELECT 1 FROM saved_queries WHERE id=?", (qid,)):
        raise HTTPException(404, "no such saved query")
    body = await request.json()
    v = _saved_body(body if isinstance(body, dict) else {}, partial=True)
    if "name" in v and db.one("SELECT 1 FROM saved_queries WHERE LOWER(name)=? AND id<>?", (v["name"].lower(), qid)):
        raise HTTPException(409, f"a saved query called “{v['name']}” already exists")
    if v:
        v["updated_at"] = db.iso()
        db.get_conn().execute(f"UPDATE saved_queries SET {', '.join(k + '=?' for k in v)} WHERE id=?", list(v.values()) + [qid])
    if "query" in v:   # yesterday's counts measured another query
        db.get_conn().execute("DELETE FROM query_trend WHERE query_id=?", (qid,))
    record_trends([qid])     # no-op unless tracked and today's count is missing (e.g. the query just changed)
    out = _saved_row(db.one("SELECT * FROM saved_queries WHERE id=?", (qid,)))
    out["trend"] = _trend(qid) if out["tracked"] else []
    return out


@router.delete("/api/easm/query/saved/{qid}")
def saved_delete(qid: int):
    c = db.get_conn()
    if not db.one("SELECT 1 FROM saved_queries WHERE id=?", (qid,)):
        raise HTTPException(404, "no such saved query")
    c.execute("DELETE FROM query_trend WHERE query_id=?", (qid,))
    c.execute("DELETE FROM dash_widgets WHERE saved_id=?", (qid,))
    c.execute("DELETE FROM saved_queries WHERE id=?", (qid,))
    return {"ok": True}


@router.get("/api/easm/query/saved/{qid}/trend")
def saved_trend(qid: int, days: int = 90):
    if not db.one("SELECT 1 FROM saved_queries WHERE id=?", (qid,)):
        raise HTTPException(404, "no such saved query")
    record_trends([qid])
    return {"id": qid, "points": _trend(qid, max(1, min(days, 730)))}


# ------------------------------------------------------------------ widgets
CHARTS = ("number", "bar", "hbar", "pie", "donut", "trend", "table")


def _grouped(q, field, limit=GROUP_MAX):
    e = ENTITIES[q["entity"]]
    if field not in e["fields"]:
        raise QueryError(f"{e['label']} cannot be grouped by “{field}”")
    frm, where, prm = compile_where(q)
    x = _fx(q["entity"], field, "e0", "e0h")
    typ = e["fields"][field][2]
    if field == "tech":
        rows = db.rows(f"""SELECT j.value AS k, COUNT(*) n FROM {frm}, json_each(CASE WHEN json_valid({x}) THEN {x} ELSE '[]' END) j
                           WHERE {where} GROUP BY 1 ORDER BY n DESC""", prm)
    elif typ == "date":
        rows = db.rows(f"SELECT substr({x},1,7) AS k, COUNT(*) n FROM {frm} WHERE {where} GROUP BY 1 ORDER BY k", prm)
    else:
        rows = db.rows(f"SELECT {x} AS k, COUNT(*) n FROM {frm} WHERE {where} GROUP BY 1 ORDER BY n DESC", prm)
    def lab(k):
        if typ == "bool":
            return "Yes" if k == 1 else "No"
        if k in (None, ""):
            return "(none)"
        return str(k).capitalize() if typ == "enum" else str(k)
    items = [{"label": lab(r["k"]), "n": r["n"], "value": r["k"]} for r in rows]
    if typ == "enum" and e["fields"][field][3]:
        order = {o: i for i, o in enumerate(e["fields"][field][3])}
        items.sort(key=lambda it: order.get(str(it["value"]).lower(), 99))
    if len(items) > limit and typ != "date":
        rest = sum(it["n"] for it in items[limit - 1:])
        items = items[:limit - 1] + [{"label": "Other", "n": rest, "value": None, "other": True}]
    return items


def _first_seen_trend(q, days=30):
    """Matching records by the day they were first seen, as a running total over the last `days` days (an
    approximation for an untracked query: records that went away are not in the database any more)."""
    e = ENTITIES[q["entity"]]
    if "first_seen" not in e["fields"]:
        return []
    frm, where, prm = compile_where(q)
    x = _fx(q["entity"], "first_seen", "e0", "e0h")
    start = (db.now() - timedelta(days=days - 1)).date()
    base = db.one(f"SELECT COUNT(*) n FROM {frm} WHERE {where} AND ({x} < ? OR {x} IS NULL)", prm + [start.isoformat()])["n"]
    per = {r["d"]: r["n"] for r in db.rows(f"SELECT substr({x},1,10) d, COUNT(*) n FROM {frm} WHERE {where} AND {x} >= ? GROUP BY 1",
                                         prm + [start.isoformat()])}
    out, run_n = [], base
    for i in range(days):
        d = (start + timedelta(days=i)).isoformat()
        run_n += per.get(d, 0)
        out.append({"day": d, "n": run_n})
    return out


def widget_data(source, chart, group=None, size=8):
    """source: {"saved": id} | {"query": {...}} | {"text": "..."}; returns what the chart draws."""
    chart = chart if chart in CHARTS else "number"
    saved_id = None
    if source.get("saved"):
        saved_id = _int(source["saved"], 0, 0, 10 ** 9)
        r = db.one("SELECT query, tracked FROM saved_queries WHERE id=?", (saved_id,))
        if not r:
            raise QueryError("the saved query behind this widget was deleted")
        q = normalize(r["query"])
        tracked = bool(r["tracked"])
    elif source.get("text"):
        q, tracked = parse_text(source["text"]), False
    else:
        q, tracked = normalize(source.get("query") or {}), False
    e = ENTITIES[q["entity"]]
    out = {"chart": chart, "entity": q["entity"], "entity_label": e["label"], "text": to_text(q), "total": count(q)}
    if chart in ("bar", "hbar", "pie", "donut"):
        g = group if group in e["fields"] else e["columns"][0]
        out["group"] = g
        out["group_label"] = e["fields"][g][0]
        out["items"] = _grouped(q, g)
    elif chart == "trend":
        if saved_id and tracked:
            record_trends([saved_id])
            out["points"], out["trend_source"] = _trend(saved_id), "tracked"
        else:
            out["points"], out["trend_source"] = _first_seen_trend(q), "first_seen"
    elif chart == "table":
        res = run(q, size=max(1, min(size, 25)))
        out["columns"], out["rows"] = res["columns"], res["rows"]
    return out


@router.get("/api/easm/query/widget-data")
@_kinded
def widget_data_ep(request: Request):
    p = dict(request.query_params)
    src = {}
    if p.get("saved"):
        src["saved"] = p["saved"]
    elif p.get("text"):
        src["text"] = p["text"]
    else:
        try:
            src["query"] = json.loads(p.get("q") or "{}")
        except ValueError:
            raise HTTPException(400, "the query is not valid JSON")
    try:
        return widget_data(src, p.get("chart") or "number", p.get("group"), _int(p.get("size"), 8, 1, 25))
    except QueryError as e:
        _bad(e)


BUILTINS = {"hygiene": "Data hygiene summary", "sla": "SLA compliance"}


def _widget_row(r):
    cfg = {}
    try:
        cfg = json.loads(r["config"] or "{}")
    except ValueError:
        pass
    return {"id": r["id"], "title": r["title"], "chart": r["chart"], "saved_id": r["saved_id"], "builtin": r["builtin"] or None,
            "group_by": r["group_by"] or None, "config": cfg, "width": r["width"] or 1, "position": r["position"],
            "created_at": r["created_at"]}


@router.get("/api/easm/query/widgets")
def widgets_list():
    return {"rows": [_widget_row(r) for r in db.rows("SELECT * FROM dash_widgets ORDER BY position, id")]}


def _widget_body(body, partial=False):
    out = {}
    if not partial or "title" in body:
        t = str(body.get("title") or "").strip()[:120]
        if not t:
            raise HTTPException(400, "give the widget a title")
        out["title"] = t
    if not partial or "chart" in body:
        ch = str(body.get("chart") or "number")
        if ch not in CHARTS:
            raise HTTPException(400, f"chart must be one of {', '.join(CHARTS)}")
        out["chart"] = ch
    if "builtin" in body and body.get("builtin"):
        if body["builtin"] not in BUILTINS:
            raise HTTPException(400, "unknown built-in widget")
        out["builtin"], out["saved_id"], out["config"] = body["builtin"], None, "{}"
    elif not partial or any(k in body for k in ("saved_id", "query", "text")):
        if body.get("saved_id"):
            sid = _int(body["saved_id"], 0, 0, 10 ** 9)
            if not db.one("SELECT 1 FROM saved_queries WHERE id=?", (sid,)):
                raise HTTPException(400, "that saved query does not exist")
            out["saved_id"], out["config"] = sid, "{}"
        else:
            try:
                q = parse_text(body["text"]) if body.get("text") else normalize(body.get("query") or {})
            except QueryError as e:
                raise HTTPException(400, str(e))
            out["saved_id"], out["config"] = None, json.dumps({"query": q}, separators=(",", ":"))
        out["builtin"] = None
    if "group_by" in body:
        out["group_by"] = str(body.get("group_by") or "")[:40] or None
    if "width" in body:
        out["width"] = _int(body.get("width"), 1, 1, 3)
    return out


@router.post("/api/easm/query/widgets")
async def widgets_create(request: Request):
    body = await request.json()
    v = _widget_body(body if isinstance(body, dict) else {})
    if db.one("SELECT COUNT(*) n FROM dash_widgets")["n"] >= 60:
        raise HTTPException(400, "My dashboard holds at most 60 widgets")
    pos = (db.one("SELECT MAX(position) m FROM dash_widgets")["m"] or 0) + 1
    v.setdefault("width", 1)
    v.update({"position": pos, "created_at": db.iso()})
    cur = db.get_conn().execute(f"INSERT INTO dash_widgets({', '.join(v)}) VALUES({','.join('?' * len(v))})", list(v.values()))
    return _widget_row(db.one("SELECT * FROM dash_widgets WHERE id=?", (cur.lastrowid,)))


@router.put("/api/easm/query/widgets/{wid}")
async def widgets_update(wid: int, request: Request):
    if not db.one("SELECT 1 FROM dash_widgets WHERE id=?", (wid,)):
        raise HTTPException(404, "no such widget")
    body = await request.json()
    v = _widget_body(body if isinstance(body, dict) else {}, partial=True)
    if v:
        db.get_conn().execute(f"UPDATE dash_widgets SET {', '.join(k + '=?' for k in v)} WHERE id=?", list(v.values()) + [wid])
    return _widget_row(db.one("SELECT * FROM dash_widgets WHERE id=?", (wid,)))


@router.delete("/api/easm/query/widgets/{wid}")
def widgets_delete(wid: int):
    if not db.one("SELECT 1 FROM dash_widgets WHERE id=?", (wid,)):
        raise HTTPException(404, "no such widget")
    db.get_conn().execute("DELETE FROM dash_widgets WHERE id=?", (wid,))
    return {"ok": True}


@router.post("/api/easm/query/widgets/order")
async def widgets_order(request: Request):
    body = await request.json()
    ids = [_int(x, 0, 0, 10 ** 9) for x in (body.get("ids") if isinstance(body, dict) else None) or []]
    c = db.get_conn()
    for i, wid in enumerate(ids):
        c.execute("UPDATE dash_widgets SET position=? WHERE id=?", (i + 1, wid))
    return widgets_list()


@router.get("/api/easm/query/widgets/{wid}/data")
@_kinded
def widgets_data(request: Request, wid: int):
    r = db.one("SELECT * FROM dash_widgets WHERE id=?", (wid,))
    if not r:
        raise HTTPException(404, "no such widget")
    w = _widget_row(r)
    if w["builtin"] == "hygiene":
        return {"chart": "builtin", "builtin": "hygiene", "data": hygiene()}
    if w["builtin"] == "sla":
        return {"chart": "builtin", "builtin": "sla", "data": sla()}
    src = {"saved": w["saved_id"]} if w["saved_id"] else {"query": w["config"].get("query") or {}}
    try:
        return widget_data(src, w["chart"], w["group_by"])
    except QueryError as e:
        return {"chart": w["chart"], "error": str(e)}


# ------------------------------------------------------------------ built-in widgets
def hygiene():
    """Per dataset (and source, where the data records one): total records, unique records, duplicates, active in the
    last 30 days and older than 30 days. "Unique" is the record's identity (an address, address:port, a URL, a
    certificate serial, a lower-cased domain name, a finding id on a port)."""
    cut = db.iso(db.now() - timedelta(days=30))
    rows = []

    def add(dataset, source, sql, prm=()):
        for r in db.rows(sql, list(prm) + [cut, cut]):
            total = r["total"] or 0
            rows.append({"dataset": dataset, "source": (r["src"] if source else None) or ("—" if source else ""),
                         "total": total, "unique": r["uniq"] or 0, "duplicates": max(0, total - (r["uniq"] or 0)),
                         "active": r["active"] or 0, "older": r["older"] or 0,
                         "active_pct": round(100 * (r["active"] or 0) / total, 1) if total else 0.0,
                         "duplicate_pct": round(100 * max(0, total - (r["uniq"] or 0)) / total, 1) if total else 0.0})

    tail = "SUM(CASE WHEN {x} >= ? THEN 1 ELSE 0 END) active, SUM(CASE WHEN {x} < ? OR {x} IS NULL THEN 1 ELSE 0 END) older"
    add("Hosts", True, f"""SELECT COALESCE((SELECT COALESCE(NULLIF(t.label,''),t.value) FROM targets t WHERE t.id=h.target_id),'No seed') src,
                          COUNT(*) total, COUNT(DISTINCT h.ip) uniq, {tail.format(x='h.last_seen')}
                          FROM hosts h WHERE h.up=1 GROUP BY 1 ORDER BY total DESC""")
    add("Services", True, f"""SELECT UPPER(p.proto) src, COUNT(*) total, COUNT(DISTINCT p.ip || ':' || p.port) uniq, {tail.format(x='p.last_seen')}
                             FROM ports p WHERE p.state='open' GROUP BY 1 ORDER BY total DESC""")
    add("Certificates", False, f"""SELECT COUNT(*) total,
                             COUNT(DISTINCT COALESCE(json_extract(p.tls,'$.serial'), p.ip || ':' || p.port)) uniq, {tail.format(x='p.last_seen')}
                             FROM ports p WHERE p.state='open' AND json_valid(p.tls)""")
    add("Web entities", True, f"""SELECT COALESCE(NULLIF(w.source,''),'web scan') src, COUNT(*) total,
                             COUNT(DISTINCT LOWER(RTRIM(w.url,'/'))) uniq, {tail.format(x='w.last_seen')} FROM web w GROUP BY 1 ORDER BY total DESC""")
    add("Domains", True, f"""SELECT COALESCE(NULLIF(s.source,''),'—') src, COUNT(*) total, COUNT(DISTINCT LOWER(s.host)) uniq,
                             {tail.format(x='s.last_seen')} FROM subdomains s GROUP BY 1 ORDER BY total DESC""")
    add("Findings", True, f"""SELECT COALESCE(NULLIF(v.source,''),'—') src, COUNT(*) total, COUNT(DISTINCT v.ip || ':' || v.port || ':' || v.vuln_id) uniq,
                             {tail.format(x='v.last_seen')} FROM vulns v WHERE v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%'
                             GROUP BY 1 ORDER BY total DESC""")
    return {"rows": rows, "generated_at": db.iso()}


def sla(kind="active"):
    """SLA compliance of open findings per severity (open = open + in progress; compliant = not past its due date),
    plus the finding ids with the most overdue occurrences."""
    from . import workflow
    s = workflow.sla_summary(kind=kind)
    sev = [{"severity": b["severity"], "sla_days": b["sla_days"], "open": b["open"], "overdue": b["overdue"],
            "compliant": b["open"] - b["overdue"], "due_7d": b["due_7d"],
            "compliant_pct": round(100 * (b["open"] - b["overdue"]) / b["open"], 1) if b["open"] else 100.0}
           for b in s["by_severity"]]
    rows, _ = workflow.query({"status": "open|in-progress", "overdue": "1", "evidence": kind})
    top = {}
    for r in rows:
        if r.get("overdue"):
            k = r.get("vuln_id") or "?"
            t = top.setdefault(k, {"vuln_id": k, "name": r.get("name") or k, "severity": r.get("severity") or "info", "n": 0})
            t["n"] += 1
    return {"by_severity": sev, "open": s["open"], "overdue": s["overdue"], "within_sla_pct": s["within_sla_pct"],
            "top_overdue": sorted(top.values(), key=lambda x: -x["n"])[:12], "generated_at": db.iso()}


@router.get("/api/easm/query/builtin/hygiene")
def builtin_hygiene():
    return hygiene()


@router.get("/api/easm/query/builtin/sla")
def builtin_sla(evidence: str = "active"):
    from . import vulnview
    return sla(vulnview.kind({"evidence": evidence}))
