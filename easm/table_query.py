"""Reusable server side of the console tables (static/etable.js): column filters, sort, paging and value lists.

Describe a table's columns once as {name: Col(sql_expr, ...)} and every list endpoint gets the same parameters:

    f_<col>=a|b          exact values (OR); `__empty__` matches NULL / empty
    q_<col>=text         contains (case-insensitive for ASCII)
    min_<col> / max_<col>    number range (inclusive)
    from_<col> / to_<col>    date range, YYYY-MM-DD, both days inclusive
    sort=<col>&dir=asc|desc  whitelisted sort
    page / size              paging (size capped at PAGE_MAX)
    q                        global search over the columns marked search=True (endpoints with their own search skip it)
    values=<col>&vsearch=&vlimit=   distinct values of one column with counts, counted over every OTHER active filter

Everything is whitelisted: a parameter naming an unknown column is ignored, values= with an unknown column raises
BadColumn (endpoints answer 400), and every user value travels as a bound parameter — column names never come from the
request. Filters are added to a `Where` as named clauses ("c:<col>"), so a value list can drop its own column's clause
(and the endpoint's older parameter for the same column, Col(legacy=...)) and count over the rest.

    COLS = {"ip": Col("h.ip", sort="h.ip_num", search=True), "risk": Col("h.risk"), "seen": Col("h.last_seen")}
    w = Where("h.up=1"); apply(w, COLS, p)
    if p.get("values"): return values(COLS, p, "FROM hosts h", w)
    s, prm = w.sql(); order = order_by(COLS, p) or "h.risk DESC"
    return run(COLS, p, "FROM hosts h", w, "h.*", default_order="h.risk DESC")   # {rows,total,page,size}
"""
from __future__ import annotations

import re
from datetime import date, timedelta

from . import db

PAGE_MAX = 500
VALUES_MAX = 1000
EMPTY = "__empty__"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")


class BadColumn(ValueError):
    """values= / sort= named a column this table does not have."""


class Where:
    """Named WHERE clauses, so a value list / facet can be counted over every filter except its own."""

    def __init__(self, *base):
        self.parts = []          # (name, sql, params)
        for sql in base:
            self.add("_base", sql)

    def add(self, name, sql, params=()):
        if sql:
            self.parts.append((name, sql, list(params)))

    def sql(self, exclude=()):
        ex = {exclude} if isinstance(exclude, str) else set(exclude)
        keep = [x for x in self.parts if x[0] not in ex]
        return (" AND ".join(f"({s})" for _, s, _ in keep) or "1=1"), [v for _, _, ps in keep for v in ps]

    def has(self, name):
        return any(n == name for n, _, _ in self.parts)


class Col:
    """One filterable / sortable column.

    expr      SQL expression of the row's value (filters, value lists, default sort)
    sort      SQL used for sort=<col> (default expr); sortable=False refuses sorting
    text      SQL searched by q_<col> (default expr) — e.g. ip plus hostname
    label     SQL whose MAX() labels each value in a value list (e.g. the AS holder beside an ASN)
    legacy    names of the endpoint's older Where clauses for the same column; a value list ignores them too
    search    include this column in the global `q` search (only for endpoints without their own search)
    many      one row has many values from a child table: dict(exists="EXISTS (SELECT 1 FROM ports x WHERE
              x.ip=h.ip AND {cond})", expr="x.port", join="JOIN ports x ON x.ip=h.ip")  — filters test {cond} on
              the child's expr, value lists count DISTINCT rows per child value
    filter_fn / values_fn   full override: filter_fn(vals) -> (sql, params); values_fn(where_sql, params, vsearch,
              limit) -> [{"value", "n"}] (Python-side value lists, e.g. comma-separated tags)
    """

    def __init__(self, expr, *, sort=None, sortable=True, text=None, label=None, legacy=(), search=False, many=None,
                 filter_fn=None, values_fn=None):
        self.expr, self.sort_expr, self.sortable, self.text = expr, sort or expr, sortable, text or expr
        self.label, self.search, self.many = label, search, many
        self.legacy = (legacy,) if isinstance(legacy, str) else tuple(legacy)
        self.filter_fn, self.values_fn = filter_fn, values_fn


def like(s):
    """A LIKE pattern for `contains s` (ESCAPE '\\')."""
    return "%" + re.sub(r"([\\%_])", r"\\\1", str(s)) + "%"


def _int(v, default, lo, hi):
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _num(v):
    try:
        x = float(str(v).strip())
    except (TypeError, ValueError):
        return None
    return x if x == x and abs(x) != float("inf") else None


def _day(v):
    s = str(v or "").strip()
    if not _DATE.match(s):
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def multi(v):
    return [x.strip() for x in str(v or "").split("|") if x.strip()]


def _empty_sql(e):
    return f"({e} IS NULL OR TRIM(CAST({e} AS TEXT))='')"


def _cond(col, test_fn):
    """Wrap a test on the column's value: test_fn(expr) -> (sql, params). Child-table columns test inside EXISTS."""
    if col.many:
        s, prm = test_fn(col.many["expr"])
        return col.many["exists"].format(cond=s), prm
    return test_fn(col.expr)


def _values_clause(col, vals):
    if col.filter_fn:
        return col.filter_fn(vals)
    want_empty = EMPTY in vals
    real = [v for v in vals if v != EMPTY]
    parts, prm = [], []
    if real:
        s, p = _cond(col, lambda e: (f"CAST({e} AS TEXT) IN ({','.join('?' * len(real))})", list(real)))
        parts.append(s)
        prm += p
    if want_empty:
        if col.many:
            parts.append("NOT " + col.many["exists"].format(cond="1=1"))
        else:
            parts.append(_empty_sql(col.expr))
    return " OR ".join(f"({x})" for x in parts), prm


def apply(w, cols, p):
    """Add every f_/q_/min_/max_/from_/to_ filter of `p` that names a known column to `w` (as "c:<col>")."""
    for name, col in cols.items():
        name_ = f"c:{name}"
        vals = multi(p.get(f"f_{name}"))
        if vals:
            s, prm = _values_clause(col, vals[:500])
            w.add(name_, s, prm)
        txt = str(p.get(f"q_{name}") or "").strip()
        if txt:
            if col.many:
                s, prm = _cond(col, lambda e: (f"CAST({e} AS TEXT) LIKE ? ESCAPE '\\'", [like(txt)]))
            else:
                s, prm = f"CAST({col.text} AS TEXT) LIKE ? ESCAPE '\\'", [like(txt)]
            w.add(name_, s, prm)
        lo, hi = _num(p.get(f"min_{name}")), _num(p.get(f"max_{name}"))
        if lo is not None:
            w.add(name_, *_cond(col, lambda e: (f"CAST({e} AS REAL) >= ?", [lo])))
        if hi is not None:
            w.add(name_, *_cond(col, lambda e: (f"CAST({e} AS REAL) <= ?", [hi])))
        d0, d1 = _day(p.get(f"from_{name}")), _day(p.get(f"to_{name}"))
        if d0:
            w.add(name_, *_cond(col, lambda e: (f"{e} >= ?", [d0.isoformat()])))
        if d1:
            w.add(name_, *_cond(col, lambda e: (f"{e} < ?", [(d1 + timedelta(days=1)).isoformat()])))
    return w


def apply_search(w, cols, q):
    """Global `q` over the columns marked search=True (each word must match some column)."""
    sc = [c for c in cols.values() if c.search]
    for word in str(q or "").split()[:8]:
        if sc:
            w.add("q", " OR ".join(f"CAST({c.text} AS TEXT) LIKE ? ESCAPE '\\'" for c in sc), [like(word)] * len(sc))
    return w


def order_by(cols, p, strict=False):
    """`<expr> ASC|DESC` for sort=<col>, or None when no (known) sort is asked. strict=True raises on an unknown one."""
    name = str(p.get("sort") or "").strip()
    if not name:
        return None
    col = cols.get(name)
    if not col or not col.sortable:
        if strict:
            raise BadColumn(f"cannot sort by {name!r}")
        return None
    d = "ASC" if str(p.get("dir") or "").lower() == "asc" else "DESC"
    return f"{col.sort_expr} {d}"


def page(p, default=50, cap=PAGE_MAX):
    return _int(p.get("page"), 1, 1, 10_000_000), _int(p.get("size"), default, 1, cap)


def values(cols, p, frm, w, key=None):
    """{"values": [{"value", "n", "label"?}], "total_values", "truncated", "column"} for values=<col>, counted over
    every active filter except that column's own (and its legacy params). `frm` is the endpoint's FROM clause; `key`
    a row identity to count DISTINCT (child-table columns need it)."""
    name = str(p.get("values") or "").strip()
    col = cols.get(name)
    if not col:
        raise BadColumn(f"unknown column {name!r}")
    limit = _int(p.get("vlimit"), 200, 1, VALUES_MAX)
    vs = str(p.get("vsearch") or "").strip()
    s, prm = w.sql(exclude=(f"c:{name}",) + col.legacy)
    if col.values_fn:
        got = col.values_fn(s, prm, vs, limit + 1)
        out = got[:limit]
        return {"column": name, "values": out, "total_values": len(got) if len(got) <= limit else None,
                "truncated": len(got) > limit}
    if col.many:
        e, join, cnt = col.many["expr"], col.many["join"], f"COUNT(DISTINCT {key})" if key else "COUNT(*)"
        where = s + (f" AND CAST({e} AS TEXT) LIKE ? ESCAPE '\\'" if vs else "")
        wp = prm + ([like(vs)] if vs else [])
        rows = db.rows(f"SELECT {e} v, {cnt} n {frm} {join} WHERE {where} AND {e} IS NOT NULL GROUP BY 1 "
                       f"ORDER BY n DESC, v LIMIT ?", wp + [limit + 1])
        tot = db.one(f"SELECT COUNT(DISTINCT {e}) n {frm} {join} WHERE {where}", wp)["n"]
        if not vs:
            none = db.one(f"SELECT COUNT(*) n {frm} WHERE {s} AND NOT {col.many['exists'].format(cond='1=1')}", prm)["n"]
            if none:
                rows.append({"v": EMPTY, "n": none})
                tot += 1
    else:
        e = col.expr
        vexpr = f"CASE WHEN {_empty_sql(e)} THEN '{EMPTY}' ELSE {e} END"
        lab = f", MAX({col.label}) lab" if col.label else ""
        where = s + (f" AND CAST({e} AS TEXT) LIKE ? ESCAPE '\\'" if vs else "")
        wp = prm + ([like(vs)] if vs else [])
        cnt = f"COUNT(DISTINCT {key})" if key else "COUNT(*)"
        rows = db.rows(f"SELECT {vexpr} v{lab}, {cnt} n {frm} WHERE {where} GROUP BY 1 ORDER BY n DESC, v LIMIT ?",
                       wp + [limit + 1])
        tot = db.one(f"SELECT COUNT(*) n FROM (SELECT 1 {frm} WHERE {where} GROUP BY {vexpr})", wp)["n"]
    out = []
    for r in rows[:limit]:
        e_ = {"value": "" if r["v"] is None else str(r["v"]), "n": r["n"]}
        if r.get("lab"):
            e_["label"] = f"{r['v']} · {r['lab']}"
        out.append(e_)
    return {"column": name, "values": out, "total_values": tot, "truncated": len(rows) > limit or tot > len(out)}


def run(cols, p, frm, w, select, default_order, key=None):
    """A complete remote list: {"rows", "total", "page", "size"} (or the values answer when values= is asked)."""
    if p.get("values"):
        return values(cols, p, frm, w, key)
    s, prm = w.sql()
    order = order_by(cols, p) or default_order
    pg, size = page(p)
    total = db.one(f"SELECT COUNT(*) n {frm} WHERE {s}", prm)["n"]
    rows = db.rows(f"SELECT {select} {frm} WHERE {s} ORDER BY {order} LIMIT ? OFFSET ?", prm + [size, (pg - 1) * size])
    return {"rows": rows, "total": total, "page": pg, "size": size}


# ------------------------------------------------------------------ Python-side lists
# Some endpoints build their rows in Python (a union of tables, values decoded from JSON, a computed status). The same
# parameters work on such a list: describe each column with PyCol(getter) and call py_run(rows, cols, p).
class PyCol:
    """One column of a Python-side list. `get(row)` returns the cell's value (a list for a multi-valued cell when
    many=True); `sort(row)` the sort key (default get); search=True puts it in the global `q`."""

    def __init__(self, get=None, *, field=None, many=False, sort=None, sortable=True, search=False, text=None):
        self.get = get or (lambda r, _f=field: r.get(_f))
        self.many, self.sortable, self.search = many, sortable, search
        self.sort_key = sort
        self.text = text


def _pvals(col, r):
    v = col.get(r)
    vs = list(v) if col.many and isinstance(v, (list, tuple, set)) else [v]
    out = [EMPTY if x is None or str(x).strip() == "" else str(x) for x in vs]
    return out or [EMPTY]


def _pnum(x):
    try:
        f = float(x)
    except (TypeError, ValueError):
        return None
    return f if f == f else None


def _pmatch(r, cols, p, skip=None):
    for name, col in cols.items():
        if name == skip:
            continue
        vals = multi(p.get(f"f_{name}"))
        if vals and not set(_pvals(col, r)) & set(vals):
            return False
        txt = str(p.get(f"q_{name}") or "").strip().lower()
        if txt:
            hay = str(col.text(r) if col.text else " ".join(x for x in _pvals(col, r) if x != EMPTY)).lower()
            if txt not in hay:
                return False
        lo, hi = _num(p.get(f"min_{name}")), _num(p.get(f"max_{name}"))
        if lo is not None or hi is not None:
            n = _pnum(col.get(r))
            if n is None or (lo is not None and n < lo) or (hi is not None and n > hi):
                return False
        d0, d1 = _day(p.get(f"from_{name}")), _day(p.get(f"to_{name}"))
        if d0 or d1:
            s = str(col.get(r) or "")[:10]
            if not _DATE.match(s) or (d0 and s < d0.isoformat()) or (d1 and s > d1.isoformat()):
                return False
    return True


def py_filter(rows, cols, p, skip=None, search=True):
    """Rows matching every f_/q_/min_/max_/from_/to_ filter (and the global `q` over search=True columns)."""
    words = [w.lower() for w in str(p.get("q") or "").split()[:8]] if search else []
    sc = [c for c in cols.values() if c.search]
    out = []
    for r in rows:
        if not _pmatch(r, cols, p, skip):
            continue
        if words and sc:
            hay = " ".join(" ".join(x for x in _pvals(c, r) if x != EMPTY) for c in sc).lower()
            if not all(w in hay for w in words):
                continue
        out.append(r)
    return out


def py_values(rows, cols, p, search=True):
    """values=<col> over a Python list, counted over every OTHER filter (same answer as values())."""
    name = str(p.get("values") or "").strip()
    col = cols.get(name)
    if not col:
        raise BadColumn(f"unknown column {name!r}")
    limit = _int(p.get("vlimit"), 200, 1, VALUES_MAX)
    vs = str(p.get("vsearch") or "").strip().lower()
    cnt = {}
    for r in py_filter(rows, cols, p, skip=name, search=search):
        for v in set(_pvals(col, r)):
            cnt[v] = cnt.get(v, 0) + 1
    items = sorted(((v, n) for v, n in cnt.items() if not vs or (v != EMPTY and vs in v.lower())),
                   key=lambda x: (-x[1], x[0].lower()))
    return {"column": name, "values": [{"value": v, "n": n} for v, n in items[:limit]], "total_values": len(items),
            "truncated": len(items) > limit}


def py_sort(rows, cols, p):
    """rows sorted by sort=<col>&dir= (empty values last), or None when no known sort is asked."""
    name = str(p.get("sort") or "").strip()
    col = cols.get(name)
    if not col or not col.sortable:
        return None
    desc = str(p.get("dir") or "").lower() != "asc"
    key = col.sort_key or col.get

    def k(r):
        v = key(r)
        if isinstance(v, (list, tuple)):
            v = v[0] if v else None
        n = _pnum(v) if not isinstance(v, str) or re.fullmatch(r"-?\d+(\.\d+)?", v or "") else None
        return (0, n, "") if n is not None else (1, 0, str(v).lower()) if v not in (None, "") else None

    full = [r for r in rows if k(r) is not None]
    empty = [r for r in rows if k(r) is None]
    return sorted(full, key=k, reverse=desc) + empty


def py_run(rows, cols, p, search=True):
    """A complete Python-side list: the values answer for values=, else {"rows", "total", "page", "size"} after the
    filters, the sort and the page. `rows` keep their incoming order when no sort is asked."""
    if p.get("values"):
        return py_values(rows, cols, p, search=search)
    got = py_filter(rows, cols, p, search=search)
    got = py_sort(got, cols, p) or got
    pg, size = page(p)
    return {"rows": got[(pg - 1) * size: pg * size], "total": len(got), "page": pg, "size": size}
