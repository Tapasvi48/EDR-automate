"""LOB inventory: file parsing, template column mapping, versioning/diffing and EDR verification."""
import csv
import hashlib
import threading
import io
import json
import re
import uuid
from collections import OrderedDict
from datetime import date as date_type, datetime, timedelta, timezone

from . import config, db

FIELDS = config.INVENTORY_FIELD_KEYS
ALIASES = {
    "ip": ["ip", "ipaddress", "ipaddr", "hostip", "serverip", "primaryip", "managementip", "mgmtip", "mgmtipaddress", "deviceip", "oamip",
           "loopbackip", "nodeip", "privateip", "ipv4", "ipv6", "assetip", "systemip"],
    "node_name": ["nodename", "hostname", "host", "servername", "computername", "devicename", "assetname", "machinename", "name", "node", "server"],
    "msp": ["msp", "mspname", "managedby", "managedserviceprovider", "serviceprovider", "vendor", "supportvendor", "partner", "supportpartner"],
    "node_type": ["nodetype", "type", "assettype", "devicetype", "servertype", "role", "category", "hosttype"],
    "domain": ["domain", "addomain", "domainname", "workgroup"],
    "live": ["livenonlive", "live", "livestatus", "livenonlivestatus", "status", "environment", "prodstatus"],
    "os": ["os", "operatingsystem", "osname", "osversion", "platform", "osdetails"],
    "edr_feasible": ["edrfeasible", "feasible", "edrfeasibility", "feasibility", "edrapplicable", "applicable"],
    "edr_installed": ["edrinstalled", "edr", "edrstatus", "crowdstrikeinstalled", "agentinstalled", "csinstalled", "falconinstalled", "installed"],
    "remarks": ["remarks", "remark", "comments", "comment", "notes", "note", "justification"],
    "niam_integrated": ["niamintegrated", "niamintegration", "inniam", "niam", "niamstatus", "niamonboarded", "integratedinniam"],
    "ne_id": ["neid", "niamneid", "networkelementid", "neidniam", "neids"],
}
YES = {"yes", "y", "true", "1", "installed", "done", "present", "feasible", "ok", "available", "deployed"}
NO = {"no", "n", "false", "0", "notinstalled", "not installed", "pending", "notfeasible", "not feasible", "missing", "absent", "not deployed"}
LIVE = {"live", "yes", "y", "prod", "production", "active", "running", "inuse", "in use"}
NONLIVE = {"nonlive", "non live", "non-live", "notlive", "not live", "no", "n", "decom", "decommissioned",
           "inactive", "retired", "shutdown", "poweredoff", "powered off", "offline"}
KEY_FIELDS = {"ip": "IP", "node_name": "Node Name", "ip_node_name": "IP + Node Name"}

_parsed_cache = OrderedDict()


def _hnorm(h):
    return re.sub(r"[^a-z0-9]", "", str(h or "").lower())


def _cell(v):
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M")
    if isinstance(v, date_type):
        return v.strftime("%Y-%m-%d")
    return str(v).strip()


def read_xlsx(src, sheet=None, all_sheets=False):
    """(sheet names, sheet title, rows as lists) - or {title: rows} for every sheet with all_sheets.
    python-calamine (Rust) reads large Nessus / inventory exports ~10x faster than openpyxl; openpyxl is the fallback."""
    try:
        from python_calamine import CalamineWorkbook
        wb = CalamineWorkbook.from_filelike(io.BytesIO(src)) if isinstance(src, (bytes, bytearray)) else CalamineWorkbook.from_path(str(src))
        names = wb.sheet_names
        if all_sheets:
            return {n: wb.get_sheet_by_name(n).to_python(skip_empty_area=False) for n in names}
        title = sheet if sheet in names else names[0]
        return names, title, wb.get_sheet_by_name(title).to_python(skip_empty_area=False)
    except ImportError:
        pass
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(src) if isinstance(src, (bytes, bytearray)) else src, read_only=True, data_only=True)
    try:
        if all_sheets:
            return {ws.title: [list(r) for r in ws.iter_rows(values_only=True)] for ws in wb.worksheets}
        names = wb.sheetnames
        ws = wb[sheet] if sheet in names else wb[names[0]]
        return names, ws.title, [list(r) for r in ws.iter_rows(values_only=True)]
    finally:
        wb.close()


def norm_yes_no(v):
    s = str(v or "").strip()
    low = s.lower()
    if not low:
        return ""
    if low in YES:
        return "Yes"
    if low in NO:
        return "No"
    return s


def norm_live(v):
    s = str(v or "").strip()
    low = s.lower()
    if not low:
        return ""
    if low in LIVE:
        return "Live"
    if low in NONLIVE or low.replace(" ", "") in NONLIVE:
        return "Non Live"
    return s


def norm_ip(v):
    # IPv4 / IPv6 in one canonical form; "10.1.1.1, 10.1.1.2" or "10.1.1.1 / eth0" -> first IP
    return db.canon_ip(v)


# ------------------------------------------------------------------ parsing
def save_upload(filename, data: bytes):
    token = uuid.uuid4().hex
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", filename or "upload")
    path = config.UPLOAD_DIR / f"{token}__{safe}"
    path.write_bytes(data)
    return token


def _upload_path(token):
    if not re.fullmatch(r"[0-9a-f]{32}", token or ""):
        raise ValueError("Invalid upload token")
    for p in config.UPLOAD_DIR.glob(f"{token}__*"):
        return p
    raise ValueError("Upload expired - please upload the file again")


def parse_upload(token, sheet=None, header_row=None):
    """Returns dict(filename, sheets, sheet, header_row, headers, rows)."""
    ck = (token, sheet, header_row)
    if ck in _parsed_cache:
        return _parsed_cache[ck]
    path = _upload_path(token)
    filename = path.name.split("__", 1)[1]
    ext = path.suffix.lower()
    if ext in (".xlsx", ".xlsm"):
        sheets, sheet, rows = read_xlsx(path, sheet)
        raw = [[_cell(v) for v in r] for r in rows]
    elif ext in (".csv", ".txt"):
        text = path.read_bytes().decode("utf-8-sig", errors="replace")
        try:
            dialect = csv.Sniffer().sniff(text[:5000], delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        raw = [[_cell(v) for v in r] for r in csv.reader(io.StringIO(text), dialect)]
        sheets, sheet = ["CSV"], "CSV"
    else:
        raise ValueError("Unsupported file type. Upload .xlsx, .xlsm or .csv (save .xls as .xlsx first).")

    if header_row is None:
        header_row = 1
        for i, r in enumerate(raw[:30]):
            if sum(1 for v in r if v) >= 2:
                header_row = i + 1
                break
    header_row = max(1, int(header_row))
    headers = raw[header_row - 1] if len(raw) >= header_row else []
    # de-duplicate / fill blank headers
    seen, hdrs = {}, []
    for i, h in enumerate(headers):
        h = h or f"Column {i + 1}"
        if h in seen:
            seen[h] += 1
            h = f"{h} ({seen[h]})"
        else:
            seen[h] = 1
        hdrs.append(h)
    body = [r for r in raw[header_row:] if any(v for v in r)]
    body = [(r + [""] * len(hdrs))[:len(hdrs)] for r in body]
    out = {"filename": filename, "sheets": sheets, "sheet": sheet, "header_row": header_row, "headers": hdrs, "rows": body}
    _parsed_cache[ck] = out
    cells = lambda o: len(o["rows"]) * max(1, len(o["headers"]))  # noqa: E731
    while len(_parsed_cache) > 8 or (len(_parsed_cache) > 1 and sum(cells(o) for o in _parsed_cache.values()) > 6_000_000):
        _parsed_cache.popitem(last=False)
    return out


def _header_index(rows_iter_first, header_row):
    """Header row (auto: the first row with 2+ filled cells within the first 30) and de-duplicated header names."""
    first = rows_iter_first
    if header_row is None:
        header_row = 1
        for i, r in enumerate(first[:30]):
            if sum(1 for v in r if v) >= 2:
                header_row = i + 1
                break
    header_row = max(1, int(header_row))
    headers = first[header_row - 1] if len(first) >= header_row else []
    seen, hdrs = {}, []
    for i, h in enumerate(headers):
        h = h or f"Column {i + 1}"
        if h in seen:
            seen[h] += 1
            h = f"{h} ({seen[h]})"
        else:
            seen[h] = 1
        hdrs.append(h)
    return header_row, hdrs


def _raw_iter(token, sheet=None):
    """(filename, sheets, sheet, iterator of raw rows as lists of cleaned strings) — streams the file, never loads it whole.
    CSV: read line by line. Excel: calamine's row iterator (openpyxl read-only as fallback)."""
    path = _upload_path(token)
    filename = path.name.split("__", 1)[1]
    ext = path.suffix.lower()
    if ext in (".csv", ".txt"):
        fh = open(path, encoding="utf-8-sig", errors="replace", newline="")
        head = fh.read(5000)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(head, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel

        def gen():
            with fh:
                for r in csv.reader(fh, dialect):
                    yield [_cell(v) for v in r]
        return filename, ["CSV"], "CSV", gen()
    if ext in (".xlsx", ".xlsm"):
        try:
            from python_calamine import CalamineWorkbook
            wb = CalamineWorkbook.from_path(str(path))
            names = wb.sheet_names
            title = sheet if sheet in names else names[0]
            sh = wb.get_sheet_by_name(title)
            return filename, names, title, ([_cell(v) for v in r] for r in sh.iter_rows())
        except ImportError:
            from openpyxl import load_workbook
            wb = load_workbook(path, read_only=True, data_only=True)
            names = wb.sheetnames
            ws = wb[sheet] if sheet in names else wb[names[0]]
            return filename, names, ws.title, ([_cell(v) for v in r] for r in ws.iter_rows(values_only=True))
    raise ValueError("Unsupported file type. Upload .xlsx, .xlsm or .csv (save .xls as .xlsx first).")


def stream_upload(token, sheet=None, header_row=None):
    """Like parse_upload, for files of any size: dict(filename, sheets, sheet, header_row, headers, rows=<iterator>)."""
    filename, sheets, title, it = _raw_iter(token, sheet)
    first = []
    for r in it:
        first.append(r)
        if len(first) >= 30:
            break
    hr, hdrs = _header_index(first, header_row)
    n = len(hdrs)

    def body():
        import itertools
        for r in itertools.chain(first[hr:], it):
            if any(v for v in r):
                yield (r + [""] * n)[:n]
    return {"filename": filename, "sheets": sheets, "sheet": title, "header_row": hr, "headers": hdrs, "rows": body()}


def peek_upload(token, sheet=None, header_row=None, sample=6):
    """Headers, a few sample rows and the row count of an upload without keeping it in memory (counts by streaming)."""
    st = stream_upload(token, sheet, header_row)
    rows, count = [], 0
    for r in st["rows"]:
        if len(rows) < sample:
            rows.append(r)
        count += 1
    return {**{k: v for k, v in st.items() if k != "rows"}, "sample": rows, "row_count": count}


def suggest_mapping(headers, template=None):
    mapping, used = {}, set()
    norm = {h: _hnorm(h) for h in headers}
    if template:
        tmap = db.jloads(template["mapping"], {})
        for f, src in tmap.items():
            for h in headers:
                if src and norm[h] == _hnorm(src) and h not in used:
                    mapping[f] = h
                    used.add(h)
                    break
    from .filetemplates import custom_aliases
    custom = custom_aliases("inventory")
    for f in FIELDS:
        if f in mapping:
            continue
        for alias in [*(_hnorm(n) for n in custom.get(f, [])), *ALIASES[f]]:
            hit = next((h for h in headers if h not in used and norm[h] == alias), None)
            if hit:
                mapping[f] = hit
                used.add(hit)
                break
    for f in FIELDS:  # looser "contains" pass
        if f in mapping:
            continue
        for alias in ALIASES[f][:3]:
            hit = next((h for h in headers if h not in used and len(alias) > 3 and alias in norm[h]), None)
            if hit:
                mapping[f] = hit
                used.add(hit)
                break
    return mapping


def make_key(item, key_field):
    ip = (item.get("ip") or "").lower()
    nn = db.norm_hostname(item.get("node_name"))
    if key_field == "node_name":
        base = nn or ip
    elif key_field == "ip_node_name":
        base = f"{ip}|{nn}" if (ip or nn) else ""
    else:
        base = ip or nn
    # the same IP may legitimately be listed by two MSPs of one LOB -> MSP is part of the identity
    msp = (item.get("msp") or "").strip().lower()
    return f"{msp}|{base}" if (msp and base) else base


def build_items(parsed, mapping, key_field, forced_msp=None, forced_type=None, key_prefix=""):
    headers = parsed["headers"]
    idx = {h: i for i, h in enumerate(headers)}
    mapped_headers = set(v for v in mapping.values() if v)
    extra_headers = [h for h in headers if h not in mapped_headers]
    items, warnings = OrderedDict(), []
    no_key = 0
    for n, r in enumerate(parsed["rows"], start=parsed["header_row"] + 1):
        it = {}
        for f in FIELDS:
            h = mapping.get(f)
            it[f] = r[idx[h]] if h in idx else ""
        it["ip"] = norm_ip(it["ip"])
        it["msp"] = (forced_msp or it["msp"] or "").strip()
        if forced_type:
            it["node_type"] = forced_type
        it["live"] = norm_live(it["live"])
        it["edr_feasible"] = norm_yes_no(it["edr_feasible"])
        it["edr_installed"] = norm_yes_no(it["edr_installed"])
        it["niam_integrated"] = norm_yes_no(it["niam_integrated"])
        it["ne_id"] = (it["ne_id"] or "").strip()
        it["extra"] = {h: r[idx[h]] for h in extra_headers if r[idx[h]]}
        key = make_key(it, key_field)
        key = key_prefix + key if key else key
        if not key:
            no_key += 1
            continue
        it["_base"] = key
        items[unique_key(items, key, it)] = it
    dups = mark_file_dups(items)
    if dups:
        warnings.append(f"{dups} rows share their key (IP / node name) with another row in the file - every row is kept "
                        "and tagged DUP (see the Duplicate rows tab)")
    if no_key:
        warnings.append(f"{no_key} rows skipped: no IP / Node Name value")
    return items, warnings


def unique_key(items, key, it):
    """Rows are never merged. A key already used by an earlier row gets a suffix: first the row's node name (two node names
    on one IP), then #2, #3 ... in file order, so the keys stay the same when the same file is uploaded again."""
    if key not in items:
        return key
    nn = db.norm_hostname(it.get("node_name"))
    if nn and f"{key}#{nn}" not in items:
        return f"{key}#{nn}"
    i = 2
    while f"{key}#{i}" in items:
        i += 1
    return f"{key}#{i}"


def mark_file_dups(items):
    """file_dups = how many OTHER rows of the upload share this row's key (0 = unique). Returns the number of rows that
    have a duplicate."""
    groups = {}
    for it in items.values():
        b = it.get("_base")
        if b:
            groups[b] = groups.get(b, 0) + 1
    n = 0
    for it in items.values():
        if it.get("_base"):
            it["file_dups"] = groups[it["_base"]] - 1
            n += 1 if it["file_dups"] else 0
    return n


def merge_scope(prev_items, new_items, scope_msp):
    """MSP-scoped upload: keep every other MSP's rows from the previous version, replace this MSP's rows."""
    scope = (scope_msp or "").strip().lower()
    merged = OrderedDict((k, v) for k, v in prev_items.items() if (v.get("msp") or "").strip().lower() != scope)
    merged.update(new_items)
    return merged


def _hash(it):
    """Content hash of a row (fields + extra columns). Memoised on the item: a 1-lakh-row upload hashes each row several times."""
    h = it.get("_h")
    if h is None:
        payload = json.dumps([it.get(f) or "" for f in FIELDS] + [it.get("extra") or {}], sort_keys=True)
        h = it["_h"] = hashlib.sha1(payload.encode()).hexdigest()
    return h


def diff_items(old, new):
    """old/new: {key: item}. Returns (added_keys, removed_keys, modified {key: [(field, old, new)]}, unchanged_count)."""
    added = [k for k in new if k not in old]
    removed = [k for k in old if k not in new]
    modified, unchanged = {}, 0
    for k in new:
        if k not in old:
            continue
        a, b = old[k], new[k]
        if _hash(a) == _hash(b):
            unchanged += 1
            continue
        ch = [(f, a.get(f) or "", b.get(f) or "") for f in FIELDS if (a.get(f) or "") != (b.get(f) or "")]
        ea, eb = a.get("extra") or {}, b.get("extra") or {}
        for col in sorted(set(ea) | set(eb)):
            if (ea.get(col) or "") != (eb.get(col) or ""):
                ch.append((col, ea.get(col) or "", eb.get(col) or ""))
        if ch:
            modified[k] = ch
        else:
            unchanged += 1
    return added, removed, modified, unchanged


def load_version_items(c, version_id):
    out = OrderedDict()
    if not version_id:
        return out
    for r in c.execute("SELECT * FROM inventory_rows WHERE version_id=? ORDER BY rowid", (version_id,)):
        d = dict(r)
        d["extra"] = db.jloads(d["extra"], {})
        out[d["item_key"]] = d
    return out


def _diff_summary(items_old, items_new, sample=200):
    added, removed, modified, unchanged = diff_items(items_old, items_new)
    fld_label = dict(config.INVENTORY_FIELDS)
    return {
        "added": len(added), "removed": len(removed), "modified": len(modified), "unchanged": unchanged,
        "total": len(items_new),
        "samples": {
            "added": [{"key": k, **_brief(items_new[k])} for k in added[:sample]],
            "removed": [{"key": k, **_brief(items_old[k])} for k in removed[:sample]],
            "modified": [{"key": k, "node_name": items_new[k].get("node_name"), "ip": items_new[k].get("ip"),
                          "changes": [{"field": fld_label.get(f, f), "old": o, "new": n} for f, o, n in ch]}
                         for k, ch in list(modified.items())[:sample]],
        },
    }, (added, removed, modified, unchanged)


def _brief(it):
    return {f: it.get(f, "") for f in FIELDS}


# ------------------------------------------------------------------ commit / versions
ROW_COLS = ", ".join(FIELDS)


# ------------------------------------------------------------------ inventory streams (main + one per type)
def get_type(c, lob_id, type_id):
    if not type_id:
        return None
    t = db.one(c, "SELECT * FROM lob_types WHERE id=? AND lob_id=?", (type_id, lob_id))
    if not t:
        raise ValueError("Inventory type not found in this LOB")
    return t


def stream_version_id(c, lob, type_id):
    """Current version of the main inventory (type_id None) or of one inventory type."""
    if not type_id:
        return lob["current_version_id"]
    t = get_type(c, lob["id"], type_id)
    return t["current_version_id"]


def type_key_prefix(type_id):
    # keeps item keys of different inventory types apart in inventory_current
    return f"t{type_id}|" if type_id else ""


def commit_version(c, lob_id, items, *, filename, note, uploaded_by, template_id, key_field, mapping,
                   warnings=None, restored_from=None, scope_msp=None, type_id=None, defer_refresh=False):
    lob = db.one(c, "SELECT * FROM lobs WHERE id=?", (lob_id,))
    if not lob:
        raise ValueError("LOB not found")
    type_id = type_id or None
    prev_items = load_version_items(c, stream_version_id(c, lob, type_id))
    summary, (added, removed, modified, unchanged) = _diff_summary(prev_items, items, sample=0)
    vno = (c.execute("SELECT MAX(version_no) FROM inventory_versions WHERE lob_id=? AND type_id IS ?",
                     (lob_id, type_id)).fetchone()[0] or 0) + 1
    vid = c.execute(
        """INSERT INTO inventory_versions(lob_id, version_no, filename, note, uploaded_by, uploaded_at, template_id,
           key_field, mapping, row_count, added, removed, modified, unchanged, restored_from, scope_msp, warnings, type_id)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (lob_id, vno, filename, note, uploaded_by, db.now_iso(), template_id, key_field, json.dumps(mapping),
         len(items), len(added), len(removed), len(modified), unchanged, restored_from, scope_msp, json.dumps(warnings or []),
         type_id)).lastrowid
    ph = ",".join("?" * len(FIELDS))
    c.executemany(
        f"""INSERT INTO inventory_rows(version_id, item_key, {ROW_COLS}, extra, row_hash, file_dups) VALUES (?,?,{ph},?,?,?)""",
        [(vid, k, *[it.get(f, "") for f in FIELDS], json.dumps(it.get("extra") or {}), _hash(it), it.get("file_dups") or 0)
         for k, it in items.items()])
    chg = [(lob_id, vid, k, "added", None, None, None) for k in added]
    chg += [(lob_id, vid, k, "removed", None, None, None) for k in removed]
    for k, fields in modified.items():
        chg += [(lob_id, vid, k, "modified", f, o, n) for f, o, n in fields]
    c.executemany("""INSERT INTO inventory_changes(lob_id, version_id, item_key, change_type, field, old_value, new_value)
                     VALUES (?,?,?,?,?,?,?)""", chg)

    # rebuild current
    prev_cur = {r["item_key"]: dict(r) for r in c.execute(
        "SELECT item_key, first_version_no, last_changed_version_no FROM inventory_current WHERE lob_id=? AND type_id IS ?",
        (lob_id, type_id))}
    c.execute("DELETE FROM inventory_current WHERE lob_id=? AND type_id IS ?", (lob_id, type_id))
    added_s, mod_s = set(added), set(modified)
    cur_rows = []
    for k, it in items.items():
        p = prev_cur.get(k, {})
        tag = "new" if k in added_s else ("modified" if k in mod_s else "unchanged")
        cur_rows.append((lob_id, k, *[it.get(f, "") for f in FIELDS], json.dumps(it.get("extra") or {}),
                         p.get("first_version_no") or vno,
                         vno if tag != "unchanged" else (p.get("last_changed_version_no") or vno), tag, it.get("file_dups") or 0,
                         type_id))
    c.executemany(
        f"""INSERT INTO inventory_current(lob_id, item_key, {ROW_COLS}, extra, first_version_no, last_changed_version_no, change_tag,
           file_dups, type_id) VALUES (?,?,{ph},?,?,?,?,?,?)""", cur_rows)
    if type_id:
        c.execute("UPDATE lob_types SET current_version_id=? WHERE id=?", (vid, type_id))
    else:
        c.execute("UPDATE lobs SET current_version_id=? WHERE id=?", (vid, lob_id))
    if not defer_refresh:  # large uploads: the caller starts refresh_async() once this transaction is committed
        refresh_matches(c, lob_id)
    return {"version_id": vid, "version_no": vno, "type_id": type_id, **{k: v for k, v in summary.items() if k != "samples"}}


def scoped_items(c, lob, parsed, mapping, key_field, scope_msp=None, type_id=None):
    t = get_type(c, lob["id"], type_id)
    items, warnings = build_items(parsed, mapping, key_field, forced_msp=scope_msp, forced_type=t and t["name"],
                                  key_prefix=type_key_prefix(type_id))
    prev = load_version_items(c, stream_version_id(c, lob, type_id))
    if scope_msp:
        items = merge_scope(prev, items, scope_msp)
    return prev, items, warnings


def multi_items(c, lob, token, sheets, key_field, scope_msp=None, type_id=None):
    """Several sheets of one workbook, each with its own header row and mapping, merged into one set of items.
    With more than one sheet every row keeps its sheet name (extra column "Sheet"). The same key on two sheets: an exact copy
    is kept too (under key#sheet) and both are tagged as duplicates - rows are never merged."""
    t = get_type(c, lob["id"], type_id)
    items, warnings = OrderedDict(), []
    use = [s for s in sheets if s.get("include", True)]
    for sh in use:
        mapping = {k: v for k, v in (sh.get("mapping") or {}).items() if v}
        if "ip" not in mapping and "node_name" not in mapping:
            raise ValueError(f"Sheet '{sh['sheet']}': map at least the IP or Node Name column")
        parsed = parse_upload(token, sh["sheet"], sh.get("header_row"))
        got, w = build_items(parsed, mapping, key_field, forced_msp=scope_msp, forced_type=t and t["name"], key_prefix=type_key_prefix(type_id))
        warnings += [f"{sh['sheet']}: {x}" for x in w] if len(use) > 1 else w
        for k, it in got.items():
            if len(use) > 1:
                it["extra"] = {**(it.get("extra") or {}), "Sheet": sh["sheet"]}
            if k in items:
                base, i = f"{k}#{sh['sheet'].lower()}", 2
                k = base
                while k in items:
                    k, i = f"{base}#{i}", i + 1
            items[k] = it
    if len(use) > 1:
        mark_file_dups(items)  # duplicates across sheets too
    prev = load_version_items(c, stream_version_id(c, lob, type_id))
    if scope_msp:
        items = merge_scope(prev, items, scope_msp)
    return prev, items, warnings


def sheets_info(token, template=None):
    """Every sheet of an uploaded workbook: header row, columns, sample, suggested mapping and whether it looks like inventory."""
    first = parse_upload(token)
    out = []
    for name in first["sheets"]:
        try:
            p = parse_upload(token, name)
        except Exception as e:  # noqa: BLE001
            out.append({"sheet": name, "error": str(e), "include": False, "row_count": 0})
            continue
        m = suggest_mapping(p["headers"], template)
        out.append({"sheet": name, "header_row": p["header_row"], "headers": p["headers"], "row_count": len(p["rows"]), "sample": p["rows"][:8],
                    "mapping": m, "include": bool(p["rows"]) and ("ip" in m or "node_name" in m)})
    return out


def preview_upload(c, lob_id, token, mapping, key_field, sheet=None, header_row=None, scope_msp=None, type_id=None, sheets=None):
    lob = db.one(c, "SELECT * FROM lobs WHERE id=?", (lob_id,))
    if not lob:
        raise ValueError("LOB not found")
    if sheets:
        prev, items, warnings = multi_items(c, lob, token, sheets, key_field, scope_msp, type_id)
    else:
        parsed = parse_upload(token, sheet, header_row)
        prev, items, warnings = scoped_items(c, lob, parsed, mapping, key_field, scope_msp, type_id)
    cur_vid = stream_version_id(c, lob, type_id)
    prev_key = db.one(c, "SELECT key_field FROM inventory_versions WHERE id=?", (cur_vid,)) if cur_vid else None
    if prev_key and prev_key["key_field"] != key_field:
        warnings.insert(0, f"Key field changed from {KEY_FIELDS.get(prev_key['key_field'])} to {KEY_FIELDS.get(key_field)} "
                           "- most rows will show as removed+added.")
    summary, _ = _diff_summary(prev, items)
    summary["warnings"] = warnings
    summary["is_first_version"] = not cur_vid
    summary["type"] = (get_type(c, lob_id, type_id) or {}).get("name")
    summary["scope_msp"] = scope_msp
    summary["file_duplicates"] = sum(1 for it in items.values() if it.get("file_dups"))
    existing = {m["name"].lower() for m in db.rows(c, "SELECT name FROM msps WHERE lob_id=?", (lob_id,))}
    summary["new_msps"] = sorted({(it.get("msp") or "").strip() for it in items.values()
                                  if (it.get("msp") or "").strip() and (it.get("msp") or "").strip().lower() not in existing})
    return summary


def restore_version(c, lob_id, version_id, uploaded_by="", note=""):
    v = db.one(c, "SELECT * FROM inventory_versions WHERE id=? AND lob_id=?", (version_id, lob_id))
    if not v:
        raise ValueError("Version not found")
    items = load_version_items(c, version_id)
    return commit_version(c, lob_id, items, filename=v["filename"], note=note or f"Restored from v{v['version_no']}",
                          uploaded_by=uploaded_by, template_id=v["template_id"], key_field=v["key_field"],
                          mapping=db.jloads(v["mapping"], {}), restored_from=version_id, type_id=v["type_id"])


def compare_versions(c, lob_id, v_old, v_new):
    a = db.one(c, "SELECT id, version_no FROM inventory_versions WHERE id=? AND lob_id=?", (v_old, lob_id))
    b = db.one(c, "SELECT id, version_no FROM inventory_versions WHERE id=? AND lob_id=?", (v_new, lob_id))
    if not a or not b:
        raise ValueError("Version not found")
    summary, _ = _diff_summary(load_version_items(c, a["id"]), load_version_items(c, b["id"]), sample=5000)
    summary["from_version"], summary["to_version"] = a["version_no"], b["version_no"]
    return summary


# ------------------------------------------------------------------ EDR verification
PRESENT = ("Online", "Offline", "Inactive")
INSTALLED_STATES = ("Online", "Offline")
# edr_actual (detailed) -> edr_state (what the dashboards count)
# bumped when matching / state rules change so stored results are recomputed on startup
MATCH_REV = "21"
# EDR has two states: Online, or Offline - offline in the console, or an agent that has left the console (removed by the
# inactivity policy, deleted, hidden, or known only from an old EDR inventory upload). Only a node with no agent at all is
# "Not Installed". edr_actual keeps the detail.
EDR_STATE = {"Online": "Online", "Offline": "Offline", "Inactive": "Offline", "Hidden": "Offline", "Removed": "Offline",
             "Not Found": "Not Installed", "IP Used by Other Host": "Not Installed"}


def _verify(feasible, claim, actual):
    """Inventory claim vs Falcon reality (data-quality view)."""
    present = actual in PRESENT
    if feasible == "No":
        return "Installed - Marked Not Feasible" if present else "Not Feasible"
    if claim == "Yes":
        if present:
            return "Installed - Inactive" if actual == "Inactive" else "Verified"
        if actual in ("Removed", "Hidden"):
            return "Claimed - Removed from Console"
        return "Claimed - Not Found"
    if claim == "No":
        return "Installed - Marked No" if present else "Pending Install"
    return "Found - No Claim" if present else "Not Found - No Claim"


def coverage_status(feasible, edr_state):
    """EDR status of an inventory node: Online / Offline / Not Installed, or Not Feasible / Legacy OS / To Be Decided
    when no agent can (or may) go on it. Live / Non Live does not matter: feasibility depends only on the OS and node type."""
    if edr_state in INSTALLED_STATES:
        return edr_state
    if (feasible or "") == "No":
        return "Not Feasible"
    if (feasible or "") == "Legacy":
        return "Legacy OS"
    if (feasible or "") == "To be decided":
        return "To Be Decided"
    return edr_state


def sync_msps(c, lob_id=None):
    """Create MSP records for MSP names found in inventory and link rows to them. Nodes the upload left without an MSP take
    the one tagged by hand (inventory_msp_tags)."""
    where, params = ("AND lob_id=?", (lob_id,)) if lob_id else ("", ())
    c.execute(f"""UPDATE inventory_current SET msp=(SELECT m.name FROM inventory_msp_tags t JOIN msps m ON m.id=t.msp_id
                  WHERE t.lob_id=inventory_current.lob_id AND t.item_key=inventory_current.item_key)
                  WHERE COALESCE(TRIM(msp),'')='' AND EXISTS (SELECT 1 FROM inventory_msp_tags t JOIN msps m ON m.id=t.msp_id
                  WHERE t.lob_id=inventory_current.lob_id AND t.item_key=inventory_current.item_key) {where}""", params)
    for r in db.rows(c, f"SELECT DISTINCT lob_id, TRIM(msp) msp FROM inventory_current WHERE COALESCE(TRIM(msp),'')<>'' {where}", params):
        c.execute("INSERT OR IGNORE INTO msps(lob_id, name, created_at) VALUES (?,?,?)", (r["lob_id"], r["msp"], db.now_iso()))
    c.execute(f"""UPDATE inventory_current SET msp_id=(SELECT m.id FROM msps m WHERE m.lob_id=inventory_current.lob_id
                  AND m.name=TRIM(inventory_current.msp) COLLATE NOCASE) WHERE 1=1 {where}""", params)


def rebuild_host_map(c):
    c.execute("DELETE FROM host_map")
    c.execute("""INSERT OR IGNORE INTO host_map(aid, lob_id, msp_id, source)
                 SELECT matched_aid, lob_id, MIN(msp_id), 'inventory' FROM inventory_current
                 WHERE matched_aid IS NOT NULL AND edr_state <> 'Not Installed' GROUP BY matched_aid, lob_id""")
    c.execute("""INSERT OR IGNORE INTO host_map(aid, lob_id, msp_id, source)
                 SELECT aid, lob_id, msp_id, 'tag' FROM agent_tags""")


_NUM_SUFFIX = re.compile(r"^[-_]?\d{1,4}$")


def near_hostname(inv_name, cs_name, cs_names, inv_names):
    """Reason text when two hostnames are close enough to review, else None. Close = one is the other plus a short
    number (abc / abc1, abc / abc-01), and that numbered name is the only one of its family in CrowdStrike and in the
    inventories (abc1 with abc2 / abc3 around is ambiguous, e.g. MNRA vs MNRA1 / MNRA2 / MNRA3)."""
    if not inv_name or not cs_name or inv_name == cs_name:
        return None
    short, long_ = sorted((inv_name, cs_name), key=len)
    if not long_.startswith(short) or not _NUM_SUFFIX.match(long_[len(short):]):
        return None
    family = {n for n in (cs_names | inv_names) if n.startswith(short) and n != short and _NUM_SUFFIX.match(n[len(short):])}
    if len(family) != 1:
        return None
    return f"hostname {inv_name} ~ {cs_name} (only {long_} with that stem) and the IP is on a NIC of that agent"


def refresh_matches(c, lob_id=None, checkpoint=None):
    """checkpoint: called between steps. The background worker passes its connection's commit, so the write lock is
    released between steps and a user's edit (e.g. deleting a matrix sheet) waits for one step, not the whole re-match."""
    step = checkpoint or (lambda: None)
    settings = db.get_settings(c)
    stale_cut = (datetime.now(timezone.utc) - timedelta(days=float(settings.get("inventory_stale_days") or 7))).strftime("%Y-%m-%dT%H:%M:%SZ")
    sync_msps(c, lob_id)
    step()
    hosts = {}
    by_conn, by_nic, by_hn = {}, {}, {}
    for r in c.execute("""SELECT aid, hostname, hostname_norm, local_ip, connection_ip, console_state, online_state, last_seen,
                          agent_version, os_version FROM hosts WHERE console_state<>'hidden'"""):
        hosts[r["aid"]] = r
        if r["connection_ip"]:
            by_conn.setdefault(r["connection_ip"], set()).add(r["aid"])
        # CrowdStrike assets are identified by their CONNECTION IP only (local / NIC IPs are not used for matching)
        if r["hostname_norm"]:
            by_hn.setdefault(r["hostname_norm"], set()).add(r["aid"])
    for r in c.execute("""SELECT DISTINCT ih.ip, ih.aid FROM ip_history ih JOIN hosts h ON h.aid=ih.aid
                          WHERE ih.kind='connection' AND h.console_state<>'hidden'"""):
        by_nic.setdefault(r["ip"], set()).add(r["aid"])  # earlier connection IPs of the agent
    # NAT: a public IP maps to the private IPs behind it (matrix NAT / source NAT rows, inventory NAT columns), and each agent
    # reports the public IP it leaves through (external IP)
    from .commatrix import nat_map
    nat = nat_map(c)
    back = {}
    for pub, privs in nat.items():
        for p in privs:
            back.setdefault(p, set()).add(pub)
    by_ext = {}
    for r in c.execute("SELECT aid, external_ip FROM hosts WHERE console_state<>'hidden' AND COALESCE(external_ip,'')<>''"):
        by_ext.setdefault(r["external_ip"], set()).add(r["aid"])
    # for the near-miss hostname check: every CrowdStrike and inventory name, to reject abc -> abc1 when abc2 also exists
    cs_names = {h["hostname_norm"] for h in hosts.values() if h["hostname_norm"]}
    inv_names = {db.norm_hostname(r["node_name"]) for r in c.execute("SELECT node_name FROM inventory_current") if r["node_name"]}
    candidates = []

    def rank(aid):
        h = hosts[aid]
        return ({"active": 0, "hidden": 1}.get(h["console_state"], 2), -(_ts_num(h["last_seen"])))

    where, params = ("WHERE lob_id=?", (lob_id,)) if lob_id else ("", ())
    items = db.rows(c, f"""SELECT lob_id, item_key, ip, node_name, live, edr_feasible, edr_installed, os, node_type, domain, msp
                            FROM inventory_current {where}""", params)
    from . import feasibility
    from .vulns import scan_os
    va_os = scan_os(c)
    updates = []
    # feasibility needs the whole picture (a node type is feasible when an agent sits on any node of that type), so matching
    # runs first and every node is decided afterwards
    pending = []

    def decided(it, state, edr_os):
        os_, os_src = feasibility.resolve_os(edr_os, it["os"], va_os.get((it["ip"] or "").strip()))
        pending.append((it, state, os_, os_src))
        return len(pending) - 1

    # Matching an inventory node to a CrowdStrike agent:
    #   1. the node IP is the agent's connection IP -> match (an IP alone is enough here)
    #   2. the node IP is an earlier connection IP of the agent (IP history) -> match only if the hostname is the same
    #      (case-insensitive, domain dropped: HOST.corp.local = host)
    #   3. same hostname, no IP in common -> match
    #   4. the IP is a NAT IP (matrix NAT / source NAT, inventory NAT column, or the agent's external IP) or the private IP
    #      behind one -> match when exactly one active agent sits behind it (hostname matches were taken in step 3)
    #   5. another NIC IP and a hostname that is only close (abc1 <-> abc, the only abc<n> in CrowdStrike and in the
    #      inventories) -> not a match: listed under Possible matches for review, counted nowhere
    for it in items:
        ip, hn = (it["ip"] or "").strip(), db.norm_hostname(it["node_name"])
        conn = by_conn.get(ip, set()) if ip else set()
        nic = (by_nic.get(ip, set()) - conn) if ip else set()
        same_name = by_hn.get(hn, set()) if hn else set()
        method, pool = None, set()
        if conn:
            named = conn & same_name
            method, pool = ("connection ip + hostname", named) if named else ("connection ip", conn)
        elif nic & same_name:
            method, pool = "nic ip + hostname", nic & same_name
        elif same_name:
            method, pool = "hostname", same_name
        elif ip and (nat.get(ip) or back.get(ip) or by_ext.get(ip)):
            # the inventory lists a NAT IP (or the private IP of a public one): match through the NAT mapping. One agent
            # behind it -> match; several (a shared NAT / egress IP) -> only the one whose hostname is the same
            via = set()
            for x in nat.get(ip, set()) | back.get(ip, set()):
                via |= by_conn.get(x, set()) | by_nic.get(x, set())
            via |= by_ext.get(ip, set())
            active_via = {a for a in via if hosts[a]["console_state"] == "active"}
            if len(active_via) == 1:
                method, pool = "nat ip", active_via
        if not pool and nic and hn:
            for aid in sorted(nic, key=lambda a: rank(a)):
                why = near_hostname(hn, hosts[aid]["hostname_norm"], cs_names, inv_names)
                if why:
                    candidates.append((it["lob_id"], it["item_key"], ip, it["node_name"], aid, hosts[aid]["hostname"], why, db.now_iso()))
                    break
        if pool:
            best = sorted(pool, key=rank)[0]
            h = hosts[best]
            active_cnt = sum(1 for a in pool if hosts[a]["console_state"] == "active")
            if h["console_state"] == "removed":
                actual = "Removed"
            elif h["console_state"] == "hidden":
                actual = "Hidden"
            elif h["online_state"] == "online":
                actual = "Online"
            elif (h["last_seen"] or "") < stale_cut:
                actual = "Inactive"
            else:
                actual = "Offline"
            state = EDR_STATE[actual]
            updates.append((best, method, active_cnt, h["hostname"], h["console_state"], h["online_state"], h["last_seen"],
                            h["agent_version"], h["os_version"], actual,
                            _verify(it["edr_feasible"], it["edr_installed"], actual),
                            state, decided(it, state, h["os_version"]),
                            it["lob_id"], it["item_key"]))
        else:
            # the IP sits on a differently named agent's NIC: shown for information, never counted as installed
            actual = "IP Used by Other Host" if nic else "Not Found"
            updates.append((None, None, 0, None, None, None, None, None, None, actual,
                            _verify(it["edr_feasible"], it["edr_installed"], "Not Found"),
                            "Not Installed", decided(it, "Not Installed", None),
                            it["lob_id"], it["item_key"]))
    if lob_id:
        c.execute("DELETE FROM match_candidates WHERE lob_id=?", (lob_id,))
    else:
        c.execute("DELETE FROM match_candidates")
    c.executemany("""INSERT INTO match_candidates(lob_id, item_key, ip, node_name, aid, cs_hostname, reason, found_at)
                     VALUES (?,?,?,?,?,?,?,?)""", candidates)
    # feasibility is decided per LOB + MSP + domain + node type + OS combination, so a LOB is decided on its own nodes
    node_rows = [{"lob_id": it["lob_id"], "item_key": it["item_key"], "node_type": it["node_type"], "domain": it["domain"],
                  "msp": it["msp"], "os_resolved": os_, "edr_state": state, "edr_feasible": it["edr_feasible"]} for it, state, os_, _ in pending]
    results, states = [], []
    for (it, state, os_, os_src), (_, dd) in zip(pending, feasibility.decide_all(c, node_rows)):
        installed = state in INSTALLED_STATES
        results.append((1 if feasibility.is_applicable(dd.feasible, installed) else 0, coverage_status(dd.feasible, state),
                        dd.feasible, dd.reason, os_, os_src, dd.os_status))
        states.append((dd.state, dd.source, dd.by, dd.at, dd.os_key, it["lob_id"], it["item_key"]))
    updates = [(*u[:12], *results[u[12]], *u[13:]) for u in updates]
    # write only the rows whose match / feasibility changed: after a sync or scan almost none do, and rewriting lakhs of
    # unchanged rows (and their indexes) was the slowest part of a re-match
    cur = {(r[19], r[20]): tuple(r[:19]) for r in c.execute(
        f"""SELECT matched_aid, match_method, match_count, cs_hostname, cs_console_state, cs_online_state, cs_last_seen, cs_agent_version,
            cs_os, edr_actual, verification, edr_state, applicable, coverage_status, feasible, feasible_reason, os_resolved, os_source,
            os_support, lob_id, item_key FROM inventory_current {where}""", params)}
    updates = [u for u in updates if cur.get((u[19], u[20])) != tuple(u[:19])]
    c.executemany(
        """UPDATE inventory_current SET matched_aid=?, match_method=?, match_count=?, cs_hostname=?, cs_console_state=?,
           cs_online_state=?, cs_last_seen=?, cs_agent_version=?, cs_os=?, edr_actual=?, verification=?,
           edr_state=?, applicable=?, coverage_status=?, feasible=?, feasible_reason=?, os_resolved=?, os_source=?, os_support=?
           WHERE lob_id=? AND item_key=?""", updates)
    # decided / pending, who decided and the OS group: also only where they changed
    cur_st = {(r[5], r[6]): tuple(r[:5]) for r in c.execute(
        f"""SELECT feasible_state, feasible_source, feasible_by, feasible_at, os_group_key, lob_id, item_key
            FROM inventory_current {where}""", params)}
    c.executemany("""UPDATE inventory_current SET feasible_state=?, feasible_source=?, feasible_by=?, feasible_at=?, os_group_key=?
                     WHERE lob_id=? AND item_key=?""", [u for u in states if cur_st.get((u[5], u[6])) != tuple(u[:5])])
    step()
    tag_duplicates(c, lob_id)
    rebuild_host_map(c)
    step()
    from .queries import compute_gone  # EDR history: one row per device that left the console
    compute_gone(c)
    from .sod import apply as apply_exceptions  # SOD: accept / reopen findings before anything counts them
    apply_exceptions(c)
    step()
    from .vulns import refresh_assets  # scanned IPs take their MSP / EDR status from inventory + Falcon
    refresh_assets(c, lob_id)
    from . import niam  # NIAM nodes take LOB / EDR / vulnerability status from the same data
    niam.refresh(c)
    step()
    from . import posture  # risk scores, scan ages and today's MSP scorecard snapshot
    posture.refresh(c)
    step()
    from . import registry  # every IP from every source, joined (All inventory, Internet exposed, coverage gaps)
    registry.refresh(c)


def refresh_feasibility(c):
    """Re-decide EDR feasibility only (marks, the feasibility sheet, per-node decisions and OS catalog edits change nothing
    else): matching, scans, NIAM and risk stay as they are, so this takes a fraction of refresh_matches()."""
    from . import feasibility, registry
    upd = []
    for r, dd in feasibility.decide_all(c):
        installed = r["edr_state"] in INSTALLED_STATES
        upd.append((1 if feasibility.is_applicable(dd.feasible, installed) else 0, coverage_status(dd.feasible, r["edr_state"]),
                    dd.feasible, dd.reason, dd.os_status, dd.state, dd.source, dd.by, dd.at, dd.os_key, r["lob_id"], r["item_key"]))
    c.executemany("""UPDATE inventory_current SET applicable=?, coverage_status=?, feasible=?, feasible_reason=?, os_support=?,
                     feasible_state=?, feasible_source=?, feasible_by=?, feasible_at=?, os_group_key=?
                     WHERE lob_id=? AND item_key=?""", upd)
    registry.refresh(c)  # All inventory / Overview read feasibility and applicability from here


def tag_duplicates(c, lob_id=None):
    """Count rows per LOB sharing an IP / node name. dup_ip or dup_name > 1 marks a duplicate."""
    where, params = ("WHERE lob_id=?", (lob_id,)) if lob_id else ("", ())
    rows = db.rows(c, f"SELECT lob_id, item_key, ip, node_name FROM inventory_current {where}", params)
    by_ip, by_name = {}, {}
    for r in rows:
        ip, nn = (r["ip"] or "").strip().lower(), db.norm_hostname(r["node_name"])
        r["_ip"], r["_nn"] = ip, nn
        if ip:
            by_ip[(r["lob_id"], ip)] = by_ip.get((r["lob_id"], ip), 0) + 1
        if nn:
            by_name[(r["lob_id"], nn)] = by_name.get((r["lob_id"], nn), 0) + 1
    c.executemany("UPDATE inventory_current SET dup_ip=?, dup_name=? WHERE lob_id=? AND item_key=?",
                  [(by_ip.get((r["lob_id"], r["_ip"]), 0), by_name.get((r["lob_id"], r["_nn"]), 0), r["lob_id"], r["item_key"])
                   for r in rows])


def _ts_num(ts):
    return int(re.sub(r"\D", "", ts or "") or 0)


# ------------------------------------------------------------------ agent tagging (AID + MSP sheet)
def resolve_agents(c, values):
    """Map AID / hostname / IP values to active agent IDs. Returns {value: aid or None}."""
    vals = [v.strip() for v in values if v and v.strip()]
    out = {v: None for v in vals}
    for i in range(0, len(vals), 500):
        ch = vals[i:i + 500]
        ph = ",".join("?" * len(ch))
        low = [v.lower() for v in ch]
        for r in c.execute(f"SELECT aid FROM hosts WHERE aid IN ({ph})", low):
            for v in ch:
                if v.lower() == r["aid"]:
                    out[v] = r["aid"]
        norm = {db.norm_hostname(v): v for v in ch if out[v] is None}
        if norm:
            ph2 = ",".join("?" * len(norm))
            for r in c.execute(f"""SELECT aid, hostname_norm FROM hosts WHERE hostname_norm IN ({ph2})
                                   ORDER BY console_state='active' DESC, last_seen DESC""", list(norm)):
                v = norm[r["hostname_norm"]]
                if out[v] is None:
                    out[v] = r["aid"]
        ipv = {db.canon_ip(v): v for v in ch if out[v] is None and db.is_ip(v)}
        if ipv:
            ph3 = ",".join("?" * len(ipv))
            for r in c.execute(f"""SELECT aid, connection_ip FROM hosts WHERE connection_ip IN ({ph3})
                                   ORDER BY console_state='active' DESC, last_seen DESC""", list(ipv)):
                v = ipv[r["connection_ip"]]
                if out.get(v) is None:
                    out[v] = r["aid"]
    return out


def tag_rows(c, lob_id, parsed, id_col, msp_col=None, msp_id=None):
    """Returns (rows, summary) for an agent-tag sheet without writing anything."""
    idx = {h: i for i, h in enumerate(parsed["headers"])}
    if id_col not in idx:
        raise ValueError("Pick the column that holds the Agent ID (or hostname / IP)")
    msps = {m["name"].lower(): m for m in db.rows(c, "SELECT id, name FROM msps WHERE lob_id=?", (lob_id,))}
    fixed = db.one(c, "SELECT id, name FROM msps WHERE id=? AND lob_id=?", (msp_id, lob_id)) if msp_id else None
    raw = []
    for r in parsed["rows"]:
        val = r[idx[id_col]].strip()
        if not val:
            continue
        msp = fixed["name"] if fixed else (r[idx[msp_col]].strip() if msp_col in idx else "")
        raw.append((val, msp))
    resolved = resolve_agents(c, [v for v, _ in raw])
    inv = {r["matched_aid"] for r in c.execute(
        "SELECT matched_aid FROM inventory_current WHERE lob_id=? AND matched_aid IS NOT NULL AND edr_state<>'Not Installed'", (lob_id,))}
    rows, new_msps = [], set()
    for val, msp in raw:
        aid = resolved.get(val)
        if msp and msp.lower() not in msps:
            new_msps.add(msp)
        rows.append({"value": val, "aid": aid, "msp": msp, "status": "Not found in Falcon" if not aid else ("Already in inventory" if aid in inv else "EDR only")})
    summary = {"total": len(rows), "resolved": sum(1 for r in rows if r["aid"]), "unresolved": sum(1 for r in rows if not r["aid"]),
               "in_inventory": sum(1 for r in rows if r["status"] == "Already in inventory"),
               "unlisted": sum(1 for r in rows if r["status"] == "EDR only"), "new_msps": sorted(new_msps)}
    return rows, summary


def commit_tags(c, lob_id, rows, source, replace_scope=None):
    """replace_scope: None = add/update, 'lob' = replace all tags of the LOB, int msp_id = replace that MSP's tags."""
    if replace_scope == "lob":
        c.execute("DELETE FROM agent_tags WHERE lob_id=?", (lob_id,))
    elif replace_scope:
        c.execute("DELETE FROM agent_tags WHERE lob_id=? AND msp_id=?", (lob_id, replace_scope))
    for r in rows:
        if r["msp"]:
            c.execute("INSERT OR IGNORE INTO msps(lob_id, name, created_at) VALUES (?,?,?)", (lob_id, r["msp"], db.now_iso()))
    msps = {m["name"].lower(): m["id"] for m in db.rows(c, "SELECT id, name FROM msps WHERE lob_id=?", (lob_id,))}
    now = db.now_iso()
    data = [(r["aid"], lob_id, msps.get((r["msp"] or "").lower()), source, now) for r in rows if r["aid"]]
    c.executemany("INSERT OR REPLACE INTO agent_tags(aid, lob_id, msp_id, source, tagged_at) VALUES (?,?,?,?,?)", data)
    rebuild_host_map(c)
    return len(data)



# ------------------------------------------------------------------ background re-matching (large uploads)
REFRESH = {"running": False, "again": False, "full": False, "label": "", "started_at": None, "finished_at": None, "seconds": None, "error": None}
_refresh_lock = threading.Lock()
DEFER_ROWS = 5000  # uploads bigger than this return as soon as the version is saved; matching runs in the background


SYNC_LIMIT = 20000  # below this many hosts + inventory rows a change is re-matched before the request returns


def _big(c):
    n = c.execute("SELECT (SELECT COUNT(*) FROM hosts) + (SELECT COUNT(*) FROM inventory_current)").fetchone()[0]
    return n > SYNC_LIMIT


def refresh_soon(c, lob_id=None, label="Re-matching inventory with CrowdStrike", registry_only=False):
    """After a change: small data -> re-match now (the response already shows the result); large data -> re-match in the
    background once this request's transaction is committed, so the click returns at once. Returns True when done now."""
    from . import registry
    if not _big(c):
        if registry_only:
            registry.refresh(c)
        else:
            refresh_matches(c, lob_id)
        return True
    db.after_commit(lambda: refresh_async(label, registry_only=registry_only))
    return False


def refresh_async(label="Re-matching inventory with CrowdStrike", registry_only=False):
    """Run refresh_matches in a background thread (one at a time; a request made while one runs triggers one more pass).
    registry_only: only internet exposure changed (whitelists, matrix overrides) - rebuild the asset registry, not the matches."""
    with _refresh_lock:
        REFRESH["full"] = REFRESH.get("full") or not registry_only
        if REFRESH["running"]:
            REFRESH["again"] = True
            return
        REFRESH.update(running=True, again=False, label=label, started_at=db.now_iso(), error=None)
    threading.Thread(target=_refresh_worker, daemon=True).start()


def _refresh_worker():
    import time
    from . import registry
    while True:
        t = time.time()
        with _refresh_lock:
            full, REFRESH["full"] = REFRESH.get("full"), False
        try:
            _set_pending("full" if full else "registry")
            with db.get_conn() as c:
                db.bulk(c)
                if full:
                    refresh_matches(c, checkpoint=c.commit)
                else:
                    registry.refresh(c)
            REFRESH["error"] = None
        except Exception as e:  # noqa: BLE001
            REFRESH["error"] = str(e)
        with _refresh_lock:
            REFRESH.update(finished_at=db.now_iso(), seconds=round(time.time() - t, 1))
            if REFRESH["again"]:
                REFRESH.update(again=False, started_at=db.now_iso())
                continue
            REFRESH["running"] = False
        if not REFRESH["error"]:
            _set_pending(None)
        return


def _set_pending(kind):
    """Remember a background re-match in the database until it finishes: a restart in the middle (or a failure) would
    otherwise leave pages built from data that has since changed, e.g. exposure from a deleted matrix. Resumed at startup."""
    try:
        with db.get_conn() as c:
            if kind is None:
                c.execute("DELETE FROM settings WHERE key='refresh_pending'")
            elif kind == "full" or db.one(c, "SELECT value FROM settings WHERE key='refresh_pending'") is None:
                c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('refresh_pending', ?)", (kind,))
    except Exception:  # noqa: BLE001 - the re-match itself matters more than the marker
        pass
