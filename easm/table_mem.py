"""table_query (easm/table_query.py) over a list built in Python.

Some console lists are assembled in Python rather than read with one SQL query (certificates parsed from stored TLS
blobs, risk types derived from findings + inventory, a risk's affected assets). To give them the same column filters,
sorts and value lists as the SQL-backed tables, `load()` copies the rows into a TEMP table on this thread's connection
(db.get_conn() is per thread and keeps TEMP tables in memory), and the endpoint then runs tq.apply / tq.values /
tq.run against it exactly as it would against a real table:

    frm = table_mem.load("certs", rows, {"i": "INTEGER", "cn": "TEXT", "days": "INTEGER", "sans": "JSON"})
    w = tq.Where(); tq.apply(w, COLS, p)
    ... tq.values(COLS, p, frm, w) / db.rows(f"SELECT c.i {frm} WHERE ...")

Column types: TEXT, INTEGER, REAL, or JSON (a Python list stored as a JSON array, for Col(many=json_many(...))).
The table is dropped and rebuilt on every call, so a request only ever sees its own rows. Nothing here touches the
main database."""
from __future__ import annotations

import json
import re

from . import db

_NAME = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
_TYPES = {"TEXT", "INTEGER", "REAL", "JSON"}


def _conv(v, typ):
    if typ == "JSON":
        return json.dumps(list(v) if isinstance(v, (list, tuple, set)) else ([] if v is None else [v]))
    if v is None:
        return None
    if isinstance(v, bool):
        return int(v)
    if typ == "INTEGER":
        try:
            return int(v)
        except (TypeError, ValueError):
            return None
    if typ == "REAL":
        try:
            return float(v)
        except (TypeError, ValueError):
            return None
    return v if isinstance(v, str) else str(v)


def load(name, rows, types, alias="c"):
    """Copy `rows` (dicts) into temp table `mem_<name>` with the columns of `types` ({col: TEXT|INTEGER|REAL|JSON}).
    Returns the FROM clause ("FROM temp.mem_<name> c") for the tq helpers."""
    if not _NAME.match(name) or not _NAME.match(alias):
        raise ValueError("bad table name")
    cols = list(types)
    for c in cols:
        if not _NAME.match(c) or types[c] not in _TYPES:
            raise ValueError(f"bad column {c!r}")
    t = f"temp.mem_{name}"
    conn = db.get_conn()
    conn.execute(f"DROP TABLE IF EXISTS {t}")
    sqlt = {c: ("TEXT" if types[c] == "JSON" else types[c]) for c in cols}
    conn.execute(f"CREATE TEMP TABLE mem_{name} ({', '.join(f'{c} {sqlt[c]}' for c in cols)})")
    data = [tuple(_conv(r.get(c), types[c]) for c in cols) for r in rows]
    if data:
        conn.execute("SAVEPOINT mem_load")
        try:
            conn.executemany(f"INSERT INTO {t} VALUES ({','.join('?' * len(cols))})", data)
        finally:
            conn.execute("RELEASE mem_load")
    return f"FROM {t} {alias}"


def json_many(col, alias="c", expr="x.value"):
    """Col(many=...) for a JSON-array column of a mem table: filters test any element, value lists count each one."""
    return {"exists": f"EXISTS (SELECT 1 FROM json_each({alias}.{col}) x WHERE {{cond}})", "expr": expr,
            "join": f"JOIN json_each({alias}.{col}) x"}
