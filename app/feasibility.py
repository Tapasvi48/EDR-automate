"""EDR feasibility: decided per combination of LOB + MSP + Domain + Node Type + OS (OS grouped by its sensor-catalog entry),
not taken from the inventory sheet. Live / Non Live does not matter.

Verdict per inventory node (inventory_current.feasible): Yes | No | To be decided, plus
  feasible_state  decided | pending
  feasible_source node (override) | combo (combination decision) | edr (agent on the node) | suggestion

Node precedence (first match wins):
  1. node override (feasibility_overrides)                        decided, source node
  2. the decision of the node's combination (feasibility_combos)   decided, source combo
  3. CrowdStrike installed on the node (online or offline) -> Yes  decided, source edr
  4. the combination's suggestion                                  pending, source suggestion; `feasible` holds the
                                                                   suggested value (Yes counts as applicable, as before)
A combination with no decision is Pending.

Suggested feasibility of a combination (first match wins):
  a. every node has EDR -> Yes "EDR installed"; some nodes have it -> Yes "EDR installed on X of N"
  b. OS not supported by any CrowdStrike sensor -> No "OS not supported by CrowdStrike sensor"
  c. same LOB + Domain + Node Type, at least one node with EDR (any OS) -> Yes "EDR running on N <type> node(s) in <domain> / <LOB>"
  d. legacy OS (only older sensors) -> Yes "Legacy OS — last supported sensor <version>"
  e. supported OS -> Yes "OS supported by CrowdStrike sensor"
  f. OS unknown -> To be decided "OS unknown" (an OS that is known but not in the catalog: To be decided as well)

Retired: the scope marks of earlier versions (LOB / MSP / domain / node type / OS marks in feasibility_marks or the
settings JSON, and Node Type + OS pair / sheet decisions in feasibility_pairs). migrate_marks_to_combos() converts them
once into combination decisions (remark "Migrated from ... mark"), using their old precedence (domain > MSP > LOB >
pair > node type > OS, a LOB's own mark before the every-LOB one); the old rows are kept, unread, as an audit trail.
The old endpoints (PUT /api/feasibility/mark, PUT /api/feasibility/pair, the feasibility sheet) still work: they write
decisions on the matching combinations.

The OS is resolved per node: CrowdStrike (the agent reports it), else the inventory OS column, else the VA scan."""
import base64
import json
from collections import namedtuple

from fastapi import APIRouter, Body, File, HTTPException, Request, UploadFile

from . import db
from .exporter import xlsx_response

router = APIRouter()
REV = "combos-1"                   # bump when the decision rules change: every node is re-decided on startup

KEY = "feasibility_rules"          # legacy rule lists (first version)
MARKS = "feasibility_marks"        # legacy settings JSON {"lob": {id: "No"}, "domain": {..}, "node_type": {..}, "os": {..}}
DIMS = ("lob", "msp", "domain", "node_type", "os")
TO_DECIDE = "To be decided"
VALID = ("Yes", "No", TO_DECIDE)
DECIDED, PENDING = "decided", "pending"
INSTALLED = ("Online", "Offline")
BLANK = "(blank)"                  # filter value for an empty MSP / domain / node type / OS

Decision = namedtuple("Decision", "feasible reason os_status state source by at os_key")


def _k(v):
    return " ".join(str(v or "").split()).lower()


def _clean(v):
    return " ".join(str(v or "").split())


def _fw(v):
    return "feasible" if v == "Yes" else "not feasible"


def actor(request):
    """The console user making a change (HTTP Basic auth, when APP_USERNAME is set), else None."""
    h = (request.headers.get("authorization", "") if request is not None else "") or ""
    if h.lower().startswith("basic "):
        try:
            return base64.b64decode(h[6:]).decode("utf-8", "replace").split(":", 1)[0] or None
        except Exception:  # noqa: BLE001
            return None
    return None


def os_group(classify, os_):
    """(key, label, catalog entry): OS values grouped by their catalog entry, else by the OS text itself."""
    if not (os_ or "").strip():
        return "", "", None
    e = classify(os_)
    label = e["pattern"] if e else " ".join(os_.split())
    return _k(label), label, e


def resolve_os(edr_os, inv_os, scan):
    """(os, source) - CrowdStrike, else the inventory column, else the VA scan."""
    if edr_os:
        return edr_os, "edr"
    if (inv_os or "").strip():
        return inv_os.strip(), "inventory"
    if scan:
        return scan[0], "scan"
    return None, None


def is_applicable(feasible, installed=False):
    return feasible == "Yes"


def _fns(c):
    c.create_function("fkey", 1, _k, deterministic=True)  # the same normalisation as the combination keys
    return c


# ------------------------------------------------------------------ retired marks (read only for the one-off migration)
def _legacy_marks(c):
    r = c.execute("SELECT value FROM settings WHERE key=?", (MARKS,)).fetchone()
    if r:
        m = db.jloads(r["value"], {})
    else:  # first version: rule lists
        old = db.jloads((c.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone() or {"value": "{}"})["value"], {})
        m = {d: {} for d in DIMS}
        for d in ("node_type", "domain", "os"):
            for v in old.get(d) or []:
                m[d][_k(v)] = "No"
            for v in old.get(d + "_yes") or []:
                m[d][_k(v)] = "Yes"
    return {d: dict(m.get(d) or {}) for d in DIMS}


def migrate_marks(c):
    """Once: the every-LOB marks kept in settings become rows of feasibility_marks (lob_id 0). Idempotent."""
    now = db.now_iso()
    for dim, vals in _legacy_marks(c).items():
        for key, val in vals.items():
            if val in ("Yes", "No") and key:
                c.execute("INSERT OR IGNORE INTO feasibility_marks(lob_id, dim, key, label, feasible, set_at) VALUES (0,?,?,?,?,?)",
                          (dim, key, key, val, now))


def get_marks(c):
    """Retired every-LOB marks in the first API's shape: {dim: {key: Yes | No}} (no longer decide anything)."""
    m = {d: {} for d in DIMS}
    for r in c.execute("SELECT dim, key, feasible FROM feasibility_marks WHERE lob_id=0"):
        m.setdefault(r["dim"], {})[r["key"]] = r["feasible"]
    return m


def get_rules(c):  # kept for callers of the old API
    return get_marks(c)


def migrate_marks_to_combos(c):
    """Once: every combination a retired mark / pair decision covered gets that decision (old precedence), unless it has
    one already. Idempotent (INSERT OR IGNORE)."""
    from .sensor_support import classifier
    cls = classifier(c)
    marks = {(r["lob_id"], r["dim"], r["key"]): r for r in db.rows(c, "SELECT * FROM feasibility_marks")}
    pairs = {(r["lob_id"], r["node_type"], r["os_key"]): r for r in db.rows(c, "SELECT * FROM feasibility_pairs")}
    if not marks and not pairs:
        return 0
    seen, n = set(), 0
    for r in db.rows(c, "SELECT DISTINCT lob_id, msp, domain, node_type, os_resolved FROM inventory_current"):
        key = (r["lob_id"], _k(r["msp"]), _k(r["domain"]), _k(r["node_type"]), os_group(cls, r["os_resolved"])[0])
        if key in seen:
            continue
        seen.add(key)
        lob, msp, dom, nt, ok = key

        def mark(dim, k):
            if not k:
                return None
            return marks.get((lob, dim, k)) or marks.get((0, dim, k))
        hit = None
        for dim, k in (("domain", dom), ("msp", msp), ("lob", str(lob))):
            m = mark(dim, k)
            if m:
                hit = (m["feasible"], f"Migrated from {dim} mark: {m.get('label') or k}" + (f" ({m['note']})" if m.get("note") else ""), m)
                break
        if not hit:
            p = pairs.get((lob, nt, ok)) or pairs.get((0, nt, ok))
            if p:
                hit = (p["feasible"], "Migrated from Node Type + OS decision" + (f": {p['remarks']}" if p.get("remarks") else ""), p)
        if not hit:
            for dim, k in (("node_type", nt), ("os", ok)):
                m = mark(dim, k)
                if m:
                    hit = (m["feasible"], f"Migrated from {dim.replace('_', ' ')} mark: {m.get('label') or k}", m)
                    break
        if hit:
            n += c.execute("""INSERT OR IGNORE INTO feasibility_combos(lob_id, msp, domain, node_type, os_key, feasible, remark, set_by, set_at)
                              VALUES (?,?,?,?,?,?,?,?,?)""", (*key, hit[0], hit[1], hit[2].get("set_by"), hit[2].get("set_at") or db.now_iso())).rowcount
    return n


# ------------------------------------------------------------------ combinations
NODE_SQL = "SELECT lob_id, item_key, node_type, domain, msp, os_resolved, edr_state, edr_feasible FROM inventory_current"


def suggest(g, ldn):
    """Suggested feasibility of one combination: (Yes | No | To be decided, remark). ldn = {(lob, domain, node type): EDR nodes}."""
    n, inst = g["nodes"], g["installed"]
    if inst and inst == n:
        return "Yes", "EDR installed"
    if inst:
        return "Yes", f"EDR installed on {inst} of {n}"
    st = g["os_status"]
    if st == "Not supported":
        return "No", "OS not supported by CrowdStrike sensor"
    if g["nt_key"]:
        m = ldn.get((g["lob_id"], g["domain_key"], g["nt_key"]), 0)
        if m:
            return "Yes", f"EDR running on {m} {g['node_type']} node{'s' if m != 1 else ''} in {g['domain'] or '(no domain)'} / {g['lob']}"
    if st == "Legacy":
        return "Yes", f"Legacy OS — last supported sensor {g['last_sensor']}" if g.get("last_sensor") else "Legacy OS — older sensors only"
    if st == "Supported":
        return "Yes", "OS supported by CrowdStrike sensor"
    if not g["os_key"]:
        return TO_DECIDE, "OS unknown"
    return TO_DECIDE, f"OS not in the sensor support catalog: {g['os']}"


# Nodes grouped by their raw columns: a few thousand groups instead of every node, so the page and every decision read the
# combinations in milliseconds at lakhs of nodes (the normalisation to combination keys happens in Python on the groups).
AGG_SQL = """SELECT ic.lob_id, ic.msp, ic.domain, ic.node_type, ic.os_resolved, COUNT(*) n,
    SUM(ic.edr_state IN ('Online','Offline')) inst, SUM(o.item_key IS NOT NULL) ovr,
    SUM(COALESCE(ic.edr_installed,'')='Yes') inv_inst, SUM(COALESCE(ic.edr_feasible,'')='Yes') inv_yes,
    SUM(COALESCE(ic.edr_feasible,'')='No') inv_no
    FROM inventory_current ic LEFT JOIN feasibility_overrides o ON o.lob_id=ic.lob_id AND o.item_key=ic.item_key
    GROUP BY ic.lob_id, ic.msp, ic.domain, ic.node_type, ic.os_resolved"""


class _Keyer:
    """Combination key of a node: (lob_id, msp, domain, node_type, os group), normalised; OS groups cached per OS text."""

    def __init__(self, c):
        from .sensor_support import classifier
        self.cls, self.osg = classifier(c), {}

    def __call__(self, r):
        os_ = r["os_resolved"]
        if os_ not in self.osg:
            self.osg[os_] = os_group(self.cls, os_)
        ok, label, e = self.osg[os_]
        return (r["lob_id"], _k(r["msp"]), _k(r["domain"]), _k(r["node_type"]), ok), label, e


def build(c, rows=None):
    """(rows annotated with their combination key, {key: combination}). Each combination carries its node counts,
    suggestion and decision. Keys: (lob_id, msp, domain, node_type, os group), normalised.
    rows=None: every node, read as groups (no per-node rows are returned then: use combos() / nodes_of())."""
    keyer = _Keyer(c)
    if rows is None:
        groups = [(None, r, r["n"], r["inst"], r["ovr"], r["inv_inst"], r["inv_yes"], r["inv_no"]) for r in db.rows(c, AGG_SQL)]
    else:
        ovr = {(r["lob_id"], r["item_key"]) for r in c.execute("SELECT lob_id, item_key FROM feasibility_overrides")}
        groups = [(r, r, 1, r["edr_state"] in INSTALLED, (r["lob_id"], r["item_key"]) in ovr,
                   r.get("edr_installed") == "Yes", r.get("edr_feasible") == "Yes", r.get("edr_feasible") == "No") for r in rows]
    lobs = {r["id"]: r["name"] for r in c.execute("SELECT id, name FROM lobs")}
    dec = {(r["lob_id"], r["msp"], r["domain"], r["node_type"], r["os_key"]): r for r in db.rows(c, "SELECT * FROM feasibility_combos")}
    combos, ldn = {}, {}
    for row, r, n, inst, nov, inv_inst, inv_yes, inv_no in groups:
        key, label, e = keyer(r)
        if row is not None:
            row["_key"], row["_e"] = key, e
        g = combos.get(key)
        if g is None:
            g = combos[key] = {"key": key, "lob_id": r["lob_id"], "lob": lobs.get(r["lob_id"], str(r["lob_id"])), "msp": _clean(r["msp"]),
                               "domain": _clean(r["domain"]), "domain_key": key[2], "node_type": _clean(r["node_type"]), "nt_key": key[3],
                               "os": label, "os_key": key[4], "os_status": (e or {}).get("status"), "last_sensor": (e or {}).get("last_sensor"),
                               "nodes": 0, "installed": 0, "overrides": 0, "inv_installed": 0, "inv_feasible": 0, "inv_not_feasible": 0}
        g["nodes"] += n
        g["installed"] += inst or 0
        g["overrides"] += nov or 0
        g["inv_installed"] += inv_inst or 0
        g["inv_feasible"] += inv_yes or 0
        g["inv_not_feasible"] += inv_no or 0
        if inst and key[3]:
            k3 = (r["lob_id"], key[2], key[3])
            ldn[k3] = ldn.get(k3, 0) + (inst or 0)
    for key, g in combos.items():
        g["suggested"], g["suggested_remark"] = suggest(g, ldn)
        d = dec.get(key)
        g["decision"] = d["feasible"] if d else None
        g["remark"], g["set_by"], g["set_at"] = (d or {}).get("remark"), (d or {}).get("set_by"), (d or {}).get("set_at")
        g["status"] = DECIDED if d else PENDING
        g["ldn"] = ldn.get((g["lob_id"], key[2], key[3]), 0) if key[3] else 0
    return rows, combos


def _decide(r, g, o):
    """Decision of one node (annotated by build / nodes_of) in its combination g, with its override o (or None)."""
    e, ok = r["_e"], r["_key"][4]
    status = (e or {}).get("status")
    if o:
        return Decision(o["feasible"], "Set manually" + (f": {o['note']}" if o.get("note") else ""), status, DECIDED, "node",
                        o.get("set_by"), o.get("set_at"), ok)
    if g["decision"]:
        return Decision(g["decision"], f"Decided {_fw(g['decision'])}" + (f": {g['remark']}" if g["remark"] else ""), status, DECIDED,
                        "combo", g["set_by"], g["set_at"], ok)
    if r["edr_state"] in INSTALLED:
        return Decision("Yes", "EDR installed", status, DECIDED, "edr", None, None, ok)
    return Decision(g["suggested"], f"Suggested: {g['suggested_remark']}", status, PENDING, "suggestion", None, None, ok)


def decide_all(c, rows=None):
    """[(row, Decision)] for the given inventory rows (default: every node)."""
    rows, combos = build(c, rows if rows is not None else db.rows(c, NODE_SQL))
    ovr = {(r["lob_id"], r["item_key"]): r for r in db.rows(c, "SELECT * FROM feasibility_overrides")}
    return [(r, _decide(r, combos[r["_key"]], ovr.get((r["lob_id"], r["item_key"])))) for r in rows]


NODE_COLS = "lob_id, item_key, node_type, domain, msp, os_resolved, edr_state, edr_feasible, ip, node_name, feasible, feasible_state"


def nodes_of(c, keys=None, items=None):
    """Inventory rows annotated with _key / _e: the nodes of the given combination keys, or the given {lob_id, item_key}."""
    keyer = _Keyer(c)
    if items is not None:
        want = {(int(i["lob_id"]), i["item_key"]) for i in items}
        lobs = sorted({w[0] for w in want})
    else:
        want = None
        keys = set(keys or ())
        lobs = sorted({k[0] for k in keys})
    if not lobs:
        return []
    rows = db.rows(c, f"SELECT {NODE_COLS} FROM inventory_current WHERE lob_id IN ({','.join('?' * len(lobs))})", lobs)
    out = []
    for r in rows:
        if want is not None and (r["lob_id"], r["item_key"]) not in want:
            continue
        key, _, e = keyer(r)
        if want is None and key not in keys:
            continue
        r["_key"], r["_e"] = key, e
        out.append(r)
    return out


def _overrides_of(c, rows):
    if not rows:
        return {}
    ovr = {}
    for lob in {r["lob_id"] for r in rows}:
        for o in db.rows(c, "SELECT * FROM feasibility_overrides WHERE lob_id=?", (lob,)):
            ovr[(o["lob_id"], o["item_key"])] = o
    return ovr


def refresh_nodes(c, rows, combos=None):
    """Re-decide only these nodes (from nodes_of) and carry the change to All inventory: a decision on one combination
    changes nothing outside its own nodes (suggestions depend on where EDR runs, not on decisions), so marking costs
    milliseconds instead of a re-decide of every node and a rebuild of the asset registry. -> nodes whose verdict changed."""
    if not rows:
        return 0
    from .inventory import INSTALLED_STATES, coverage_status
    combos = combos if combos is not None else build(c)[1]
    ovr = _overrides_of(c, rows)
    upd, changed = [], []
    for r in rows:
        g = combos.get(r["_key"])
        if g is None:
            continue
        dd = _decide(r, g, ovr.get((r["lob_id"], r["item_key"])))
        if (dd.feasible, dd.state) != (r["feasible"], r["feasible_state"] or PENDING):
            changed.append(r)
        installed = r["edr_state"] in INSTALLED_STATES
        upd.append((1 if is_applicable(dd.feasible, installed) else 0, coverage_status(dd.feasible, r["edr_state"]),
                    dd.feasible, dd.reason, dd.os_status, dd.state, dd.source, dd.by, dd.at, dd.os_key, r["lob_id"], r["item_key"]))
    c.executemany("""UPDATE inventory_current SET applicable=?, coverage_status=?, feasible=?, feasible_reason=?, os_support=?,
                     feasible_state=?, feasible_source=?, feasible_by=?, feasible_at=?, os_group_key=?
                     WHERE lob_id=? AND item_key=?""", upd)
    _sync_registry(c, rows)
    return len(changed)


def _sync_registry(c, rows):
    """All inventory (asset_registry) for the assets of these nodes: applicability and feasibility, as registry.refresh()
    computes them for an inventory asset (applicable on any of its inventory rows; a feasible row's verdict first)."""
    ips = sorted({r["ip"] for r in rows if r.get("ip")})
    named = any(not r.get("ip") for r in rows)
    agg = {}
    for i in range(0, len(ips), 500):
        ch = ips[i:i + 500]
        for r in db.rows(c, f"""SELECT ip, node_name, item_key, applicable, feasible, feasible_reason FROM inventory_current
                                WHERE ip IN ({','.join('?' * len(ch))})""", ch):
            agg.setdefault(r["ip"], []).append(r)
    if named:  # assets without an IP are keyed by node name
        want = {"name:" + (db.norm_hostname(r["node_name"]) or r["item_key"]) for r in rows if not r.get("ip")}
        for r in db.rows(c, """SELECT ip, node_name, item_key, applicable, feasible, feasible_reason FROM inventory_current
                               WHERE COALESCE(ip,'')=''"""):
            k = "name:" + (db.norm_hostname(r["node_name"]) or r["item_key"])
            if k in want:
                agg.setdefault(k, []).append(r)
    upd = []
    for key, rs in agg.items():
        rs.sort(key=lambda r: r["feasible"] != "Yes")
        upd.append((max(r["applicable"] or 0 for r in rs), rs[0]["feasible"], rs[0]["feasible_reason"], key))
    c.executemany("UPDATE asset_registry SET edr_applicable=?, feasibility=?, feasibility_reason=? WHERE asset_key=? AND in_inventory=1", upd)
    from . import registry
    registry.VERSION[0] += 1


def preview_nodes(rows, combos, new_decision, ovr):
    """How many of these nodes would change verdict if their combinations took new_decision {key: Yes | No | None}."""
    n = 0
    for r in rows:
        g = combos.get(r["_key"])
        if g is None:
            continue
        g2 = {**g, "decision": new_decision.get(r["_key"], g["decision"]), "remark": None, "set_by": None, "set_at": None}
        dd = _decide(r, g2, ovr.get((r["lob_id"], r["item_key"])))
        n += (dd.feasible, dd.state) != (r["feasible"], r["feasible_state"] or PENDING)
    return n


def _refresh(c):
    from .inventory import refresh_feasibility
    refresh_feasibility(c)


def _summary(c, lob=None):
    where, params = ("WHERE lob_id=?", (int(lob),)) if lob else ("", ())
    s = db.one(c, f"""SELECT COUNT(*) nodes, SUM(feasible='Yes') feasible, SUM(feasible='No') not_feasible,
        SUM(feasible='To be decided') to_be_decided, SUM(applicable=1) applicable,
        SUM(feasible_state='decided') decided, SUM(feasible_state='decided' AND feasible='Yes') decided_yes,
        SUM(feasible_state='decided' AND feasible='No') decided_no,
        SUM(COALESCE(feasible_state,'pending')<>'decided') pending,
        SUM(COALESCE(feasible_state,'pending')<>'decided' AND feasible='Yes') pending_yes,
        SUM(COALESCE(feasible_state,'pending')<>'decided' AND feasible='No') pending_no,
        SUM(COALESCE(feasible_state,'pending')<>'decided' AND feasible NOT IN ('Yes','No')) pending_none,
        SUM(edr_state IN ('Online','Offline')) installed,
        SUM(os_support='Supported') os_supported, SUM(os_support='Legacy') os_legacy, SUM(os_support='Not supported') os_unsupported,
        SUM(feasible='Yes' AND os_support='Legacy') feasible_legacy_os,
        SUM(feasible='No' AND feasible_reason LIKE '%OS%') by_os,
        SUM(feasible_reason LIKE 'Set manually%') manual, SUM(feasible_source='combo') by_combo,
        SUM(feasible_reason='EDR installed') by_edr,
        SUM(COALESCE(os_resolved,'')='') os_unknown, SUM(os_source='edr') os_edr, SUM(os_source='inventory') os_inventory,
        SUM(os_source='scan') os_scan,
        SUM(edr_feasible IN ('Yes','No') AND edr_feasible<>feasible) sheet_differs FROM inventory_current {where}""", params)
    return {k: v or 0 for k, v in s.items()}


# ------------------------------------------------------------------ the feasibility page: LOB + MSP + Domain + Node Type rows
FILTER_DIMS = {"lob": 0, "msp": 1, "domain": 2, "node_type": 3, "os": 4}
ROW_STATUS = (DECIDED, PENDING, "partly")


def _multi(p, k):
    v = p.get(k)
    if isinstance(v, list):
        return [str(x) for x in v]
    return [x for x in str(v or "").split("|") if x]


def _effective(g):
    return g["decision"] or g["suggested"]


def _row_remark(combos):
    """"4 nodes on supported OS · 2 on legacy OS (last sensor 6.x) · …" plus the rule-c note when it applies."""
    sup = leg = uns = unk = other = 0
    lasts = set()
    for g in combos:
        st = g["os_status"]
        if st == "Supported":
            sup += g["nodes"]
        elif st == "Legacy":
            leg += g["nodes"]
            if g.get("last_sensor"):
                lasts.add(g["last_sensor"])
        elif st == "Not supported":
            uns += g["nodes"]
        elif not g["os_key"]:
            unk += g["nodes"]
        else:
            other += g["nodes"]
    parts = []
    if sup:
        parts.append(f"{sup} node{'s' if sup != 1 else ''} on supported OS")
    if leg:
        parts.append(f"{leg} on legacy OS" + (f" (last sensor {', '.join(sorted(lasts))})" if lasts else ""))
    if uns:
        parts.append(f"{uns} on OS not supported by CrowdStrike")
    if other:
        parts.append(f"{other} on OS not in the sensor catalog")
    if unk:
        parts.append(f"{unk} OS unknown")
    g0 = combos[0]
    if g0["nt_key"] and g0.get("ldn"):
        parts.append(f"EDR running on {g0['ldn']} {g0['node_type']} node{'s' if g0['ldn'] != 1 else ''} in {g0['domain'] or '(no domain)'} / {g0['lob']}")
    return " · ".join(parts)


def group_rows(combos):
    """{(lob_id, msp, domain, node_type): row} with the row's OS combinations as sub-rows (`os_rows`)."""
    rows = {}
    for key, g in combos.items():
        rows.setdefault(key[:4], []).append(g)
    out = {}
    for k4, subs in rows.items():
        subs.sort(key=lambda g: (-g["nodes"], g["os"].lower()))
        g0 = subs[0]
        decided = [g for g in subs if g["decision"]]
        remarks = {g["remark"] for g in decided if g["remark"]}
        out[k4] = {
            "key": k4, "lob_id": g0["lob_id"], "lob": g0["lob"], "msp": g0["msp"], "domain": g0["domain"], "node_type": g0["node_type"],
            "os_list": [g["os"] or "(unknown)" for g in subs], "os_keys": [g["os_key"] for g in subs],
            "combos": len(subs), "nodes": sum(g["nodes"] for g in subs), "installed": sum(g["installed"] for g in subs),
            "feasible": sum(g["nodes"] for g in subs if _effective(g) == "Yes"),
            "not_feasible": sum(g["nodes"] for g in subs if _effective(g) == "No"),
            "to_be_decided": sum(g["nodes"] for g in subs if _effective(g) == TO_DECIDE),
            "pending_nodes": sum(g["nodes"] for g in subs if not g["decision"]), "pending_combos": len(subs) - len(decided),
            "status": DECIDED if len(decided) == len(subs) else PENDING if not decided else "partly",
            "suggested_set": sorted({g["suggested"] for g in subs}),
            "remark": _row_remark(subs),
            "decision_remark": (next(iter(remarks)) if len(remarks) == 1 else f"{len(remarks)} different remarks" if remarks else None),
            "set_at": max((g["set_at"] for g in decided if g["set_at"]), default=None),
            "set_by": (lambda b: next(iter(b)) if len(b) == 1 else None)({g["set_by"] for g in decided if g["set_by"]}),
            "overrides": sum(g["overrides"] for g in subs), "subs": subs,
            "inv_installed": sum(g["inv_installed"] for g in subs), "inv_feasible": sum(g["inv_feasible"] for g in subs),
            "inv_not_feasible": sum(g["inv_not_feasible"] for g in subs),
            "blank": [d for d, v in (("msp", g0["msp"]), ("domain", g0["domain"]), ("node_type", g0["node_type"])) if not v]}
        out[k4]["not_installed"] = out[k4]["nodes"] - out[k4]["installed"]
    return out


def _filter_rows(rows, p):
    """Rows matching the page filters: lob (id or name) / msp / domain / node_type / os (a row containing that OS group),
    "|" = any of, "(blank)" = empty; status (pending = something pending | decided | partly); suggested (a row with an OS
    combination suggested Yes / No / To be decided); q (text). Unknown parameters are ignored."""
    want = {}
    for dim, i in FILTER_DIMS.items():
        vals = _multi(p, dim)
        if vals:
            want[i] = {(int(v) if dim == "lob" and v.isdigit() else v.lower() if dim == "lob" else ("" if v == BLANK else _k(v))) for v in vals}
    status = p.get("status") if p.get("status") in ROW_STATUS else None
    sugg = set(_multi(p, "suggested")) & set(VALID)
    q = (p.get("q") or "").strip().lower()
    missing = set(_multi(p, "missing")) & {"msp", "domain", "node_type"}
    out = []
    for k4, r in rows.items():
        if missing and not missing & set(r["blank"]):
            continue
        if 0 in want and k4[0] not in want[0] and r["lob"].lower() not in want[0]:
            continue
        if any(k4[i] not in want[i] for i in (1, 2, 3) if i in want):
            continue
        if 4 in want and not want[4] & set(r["os_keys"]):
            continue
        if status == PENDING and not r["pending_combos"] or status in (DECIDED, "partly") and r["status"] != status:
            continue
        if sugg and not sugg & set(r["suggested_set"]):
            continue
        if q and q not in " ".join([r["lob"], r["msp"], r["domain"], r["node_type"], r["remark"], r["decision_remark"] or "", *r["os_list"]]).lower():
            continue
        out.append(r)
    return out


def _filter(combos, p):
    """The OS combinations of the rows matching the page filters."""
    return [g for r in _filter_rows(group_rows(combos), p) for g in r["subs"]]


def _sub_view(g):
    return {**{k: v for k, v in g.items() if k not in ("key", "domain_key", "nt_key")}, "id": json.dumps(list(g["key"])), "keys": list(g["key"])}


def _row_view(r):
    return {**{k: v for k, v in r.items() if k not in ("key", "subs")}, "id": json.dumps(list(r["key"])), "keys": list(r["key"]),
            "os_rows": [_sub_view(g) for g in r["subs"]]}


ROW_SORT = ("lob", "msp", "domain", "node_type", "nodes", "installed", "not_installed", "feasible", "not_feasible", "status", "set_at")


@router.get("/api/feasibility/combos")
def feasibility_combos(request: Request):
    """One row per LOB + MSP + Domain + Node Type (OS groups consolidated, with their OS sub-rows), with filters, paging and
    the filter options."""
    p = dict(request.query_params)
    page, size = db.page_args(p)
    with db.get_conn() as c:
        _, combos = build(c)
        summary = _summary(c)
    allrows = group_rows(combos)
    rows = _filter_rows(allrows, p)
    s = {"decided": "set_at"}.get(p.get("sort") or "", p.get("sort") or "")
    if s in ROW_SORT:
        num = s in ("nodes", "installed", "not_installed", "feasible", "not_feasible")
        rows.sort(key=lambda r: (r[s] or 0) if num else str(r[s] or "").lower(), reverse=p.get("dir") == "desc")
    else:  # something pending first, then by LOB / MSP / domain / node type
        rows.sort(key=lambda r: (r["status"] == DECIDED, r["lob"].lower(), r["msp"].lower(), r["domain"].lower(), r["node_type"].lower()))

    def facet(dim, i, label):
        out = {}
        for r in allrows.values():
            for g in (r["subs"] if dim == "os" else r["subs"][:1]):
                v = str(g["key"][i]) if dim == "lob" else (g["key"][i] or BLANK)
                o = out.setdefault(v, {"value": v, "label": label(g) or BLANK, "rows": 0, "nodes": 0})
                o["rows"] += 1
                o["nodes"] += g["nodes"] if dim == "os" else r["nodes"]
        return sorted(out.values(), key=lambda o: o["label"].lower())
    facets = {"lob": facet("lob", 0, lambda g: g["lob"]), "msp": facet("msp", 1, lambda g: g["msp"]),
              "domain": facet("domain", 2, lambda g: g["domain"]), "node_type": facet("node_type", 3, lambda g: g["node_type"]),
              "os": facet("os", 4, lambda g: g["os"] or "(unknown)")}
    vals = list(allrows.values())
    totals = {"rows": len(vals), "combos": len(combos), "pending_rows": sum(r["status"] == PENDING for r in vals),
              "partly_rows": sum(r["status"] == "partly" for r in vals), "decided_rows": sum(r["status"] == DECIDED for r in vals),
              "missing_rows": sum(bool({"domain", "node_type"} & set(r["blank"])) for r in vals),
              "matching_nodes": sum(r["nodes"] for r in rows)}
    return {"total": len(rows), "rows": [_row_view(r) for r in rows[(page - 1) * size: page * size]], "facets": facets,
            "totals": totals, "summary": summary}


@router.get("/api/feasibility/combos/row")
def feasibility_combo_row(id: str):
    """One page row (id = JSON [lob_id, msp, domain, node_type]) with its OS sub-rows, for the decide screen."""
    try:
        k4 = tuple(json.loads(id))
        k4 = (int(k4[0]), *k4[1:4])
    except (ValueError, TypeError, IndexError):
        raise HTTPException(400, "id must be [lob_id, msp, domain, node_type]")
    with db.get_conn() as c:
        _, combos = build(c)
    r = group_rows({k: g for k, g in combos.items() if k[:4] == k4}).get(k4)
    if not r:
        raise HTTPException(404, "No nodes in this row any more")
    return _row_view(r)


def _node_state(c):
    return {(r[0], r[1]): (r[2], r[3] or PENDING) for r in c.execute(
        "SELECT lob_id, item_key, feasible, feasible_state FROM inventory_current")}


def _combo_ops(c, combos, targets, action, feasible, remark, by):
    """Write decisions for the target combinations; -> number of combinations whose decision changes."""
    now, n = db.now_iso(), 0
    put = """INSERT OR REPLACE INTO feasibility_combos(lob_id, msp, domain, node_type, os_key, feasible, remark, set_by, set_at)
             VALUES (?,?,?,?,?,?,?,?,?)"""
    for g in targets:
        if action == "mark":
            n += g["decision"] != feasible
            c.execute(put, (*g["key"], feasible, remark, by, now))
        elif action == "accept":
            if g["status"] == PENDING and g["suggested"] in ("Yes", "No"):
                n += 1
                c.execute(put, (*g["key"], g["suggested"], remark or g["suggested_remark"], by, now))
        elif action == "reset":
            if g["decision"]:
                n += 1
                c.execute("DELETE FROM feasibility_combos WHERE lob_id=? AND msp=? AND domain=? AND node_type=? AND os_key=?", g["key"])
        else:
            raise HTTPException(400, "action must be mark, accept or reset")
    return n


def apply_combos(c, data, by=None):
    """{action: mark | accept | reset, feasible (mark), remark, dry_run, and the target: rows [[lob_id, msp, domain,
    node_type]] (every OS combination inside), keys [[lob_id, msp, domain, node_type, os_key]] (OS sub-rows) or
    filter {page filters} (every OS combination of the matching rows)} -> rows / combinations / nodes in scope and changed."""
    action, feasible = data.get("action"), data.get("feasible")
    if action == "mark" and feasible not in ("Yes", "No"):
        raise HTTPException(400, "feasible must be Yes or No")
    remark = (data.get("remark") or "").strip() or None
    _, combos = build(c)
    if isinstance(data.get("filter"), dict):
        targets = _filter(combos, data["filter"])
    elif data.get("rows"):
        want = {tuple(x) for x in data["rows"]}
        targets = [g for k, g in combos.items() if k[:4] in want]
    elif data.get("keys"):
        targets = [combos[k] for k in (tuple(x) for x in data["keys"]) if k in combos]
    else:
        raise HTTPException(400, "Give rows, keys or filter")
    scope = {"rows": len({g["key"][:4] for g in targets}), "combos": len(targets), "nodes": sum(g["nodes"] for g in targets)}
    if action not in ("mark", "accept", "reset"):
        raise HTTPException(400, "action must be mark, accept or reset")
    # only the nodes of the target combinations can change
    rows = nodes_of(c, {g["key"] for g in targets})
    if data.get("dry_run"):
        new = {}
        for g in targets:
            if action == "mark":
                new[g["key"]] = feasible
            elif action == "accept" and g["status"] == PENDING and g["suggested"] in ("Yes", "No"):
                new[g["key"]] = g["suggested"]
            elif action == "reset":
                new[g["key"]] = None
        changed = sum(1 for g in targets if g["key"] in new and new[g["key"]] != g["decision"])
        return {"dry_run": True, **scope, "combos_changed": changed, "rows_changed": changed,
                "nodes_changed": preview_nodes(rows, combos, new, _overrides_of(c, rows))}
    changed = _combo_ops(c, combos, targets, action, feasible, remark, by)
    nodes_changed = refresh_nodes(c, rows)  # also when no verdict changes: a new remark changes the nodes' reason
    return {"ok": True, **scope, "combos_changed": changed, "rows_changed": changed, "nodes_changed": nodes_changed,
            "summary": _summary(c)}


@router.post("/api/feasibility/combos/decide")
def feasibility_combos_decide(request: Request, data: dict = Body(...)):
    """Mark feasible / not feasible, accept each OS combination's suggestion (pending ones with a Yes / No suggestion) or
    reset to pending, for node-type rows (rows), OS sub-rows (keys) or every row matching the filters; dry_run counts only."""
    with db.get_conn() as c:
        return apply_combos(c, data, actor(request))


@router.get("/api/feasibility")
def feasibility_get(lob: int = 0):
    """First API: node summary, retired marks, simple per-dimension counts and the LOB list."""
    with db.get_conn() as c:
        rows = db.rows(c, """SELECT ic.lob_id, l.name lob, ic.node_type, ic.domain, ic.os_resolved, ic.edr_state, ic.feasible
                             FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id""")

        def agg(key):
            out = {}
            for r in rows:
                k, v = key(r)
                a = out.setdefault(k, {"key": k, "value": v, "nodes": 0, "installed": 0, "feasible": 0, "not_feasible": 0, "to_be_decided": 0, "mark": None})
                a["nodes"] += 1
                a["installed"] += r["edr_state"] in INSTALLED
                a["feasible"] += r["feasible"] == "Yes"
                a["not_feasible"] += r["feasible"] == "No"
                a["to_be_decided"] += r["feasible"] == TO_DECIDE
            return sorted(out.values(), key=lambda a: -a["nodes"])
        dims = {"node_type": agg(lambda r: (_k(r["node_type"]), _clean(r["node_type"]) or BLANK)),
                "os": agg(lambda r: (_k(r["os_resolved"]), _clean(r["os_resolved"]) or "(unknown)")),
                "lob": agg(lambda r: (str(r["lob_id"]), r["lob"])), "domain": agg(lambda r: (_k(r["domain"]), _clean(r["domain"]) or BLANK)),
                "sheet": db.one(c, "SELECT COUNT(*) n, MAX(set_at) at FROM feasibility_combos WHERE remark LIKE 'Feasibility sheet%'")}
        return {"summary": _summary(c, lob or None), "marks": get_marks(c), "dims": dims,
                "lobs": db.rows(c, "SELECT id, name FROM lobs ORDER BY name COLLATE NOCASE")}


def _combos_where(combos, lob=0, **match):
    """Combinations in a LOB (0 = every LOB) whose msp / domain / node_type / os_key / lob_id equal the given keys."""
    idx = {"lob_id": 0, "msp": 1, "domain": 2, "node_type": 3, "os_key": 4}
    return [g for k, g in combos.items() if (not lob or k[0] == int(lob)) and all(k[idx[f]] == v for f, v in match.items())]


@router.put("/api/feasibility/mark")
def feasibility_mark(request: Request, data: dict = Body(...)):
    """First API: {dim: lob | msp | domain | node_type | os, key, feasible: Yes | No | null, lob?, note?}. Now sets (or, with
    null, removes) the decision of every matching combination."""
    dim, key, val = data.get("dim"), data.get("key"), data.get("feasible")
    if dim not in DIMS or not str(key or "").strip():
        raise HTTPException(400, "dim must be lob, msp, domain, node_type or os, with a key")
    if val not in ("Yes", "No", None):
        raise HTTPException(400, "feasible must be Yes, No or null")
    with db.get_conn() as c:
        before = _summary(c)
        _, combos = build(c)
        if dim == "lob":
            targets = _combos_where(combos, lob_id=int(key))
        elif dim == "os":
            from .sensor_support import classifier
            ok = _k(key)
            targets = _combos_where(combos, data.get("lob") or 0, os_key=ok) or _combos_where(combos, data.get("lob") or 0, os_key=os_group(classifier(c), key)[0])
        else:
            targets = _combos_where(combos, data.get("lob") or 0, **{dim: _k(key)})
        remark = ((data.get("note") or "").strip() or f"{dim.replace('_', ' ').capitalize()} marked {_fw(val)}") if val else None
        _combo_ops(c, combos, targets, "mark" if val else "reset", val, remark, actor(request))
        _refresh(c)
        after = _summary(c)
    return {"ok": True, "rows": len(targets), "summary": after,
            "delta": {k: after[k] - before[k] for k in ("feasible", "not_feasible", "to_be_decided")}}


# ------------------------------------------------------------------ feasibility sheet (download, edit, upload)
SHEET_PAIRS = [("node_type", "Node Type"), ("os", "OS"), ("feasible", "Feasible (Yes/No)"), ("suggested", "Suggested"),
               ("os_support", "OS Support"), ("last_sensor", "Last Sensor Version"), ("why", "Why"), ("lob", "LOB"),
               ("nodes", "Nodes"), ("installed", "With EDR (online or offline)"), ("types", "Inventory Types"), ("remarks", "Remarks")]
SHEET_SCOPE = [("value", "{dim}"), ("feasible", "Feasible (Yes/No)"), ("nodes", "Nodes"), ("installed", "With EDR (online or offline)"),
               ("remarks", "Remarks")]
GUIDE = [("step", "How to use"), ("text", "")]
ALL_LOBS = "All LOBs"
SHEET_REMARK = "Feasibility sheet"


def _uniform(vals):
    s = set(vals)
    return s.pop() if len(s) == 1 else None


@router.get("/api/feasibility/sheet")
def feasibility_sheet_download(lob: int = 0, type: str = "", node_type: str = ""):
    """The whole estate, or one LOB, one inventory type and / or one node type at a time; one row per Node Type + OS."""
    with db.get_conn() as c:
        w, params = [], []
        if lob:
            w.append("ic.lob_id=?")
            params.append(int(lob))
        if type == "main":
            w.append("ic.type_id IS NULL")
        elif type:
            w.append("ic.type_id=?")
            params.append(int(type))
        if node_type:
            w.append("LOWER(TRIM(COALESCE(ic.node_type,'')))=?")
            params.append("" if node_type == BLANK else _k(node_type))
        where = ("WHERE " + " AND ".join(w)) if w else ""
        rows = db.rows(c, f"""SELECT ic.lob_id, l.name lob, ic.item_key, ic.node_type, ic.domain, ic.msp, ic.os_resolved, ic.edr_state,
            ic.edr_feasible, COALESCE(t.name, 'Main') inv_type FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id
            LEFT JOIN lob_types t ON t.id=ic.type_id {where}""", params)
        _, combos = build(c, [dict(r) for r in rows])
        # suggestions and decisions are per combination: build() on a subset sees only that subset's EDR, so take them from the whole picture
        _, full = build(c)
        lob_name = db.one(c, "SELECT name FROM lobs WHERE id=?", (lob,))["name"] if lob else None
        type_name = ("Main" if type == "main" else (db.one(c, "SELECT name FROM lob_types WHERE id=?", (int(type),)) or {}).get("name")) if type else None
    pairs = {}
    for key, g in combos.items():
        f = full.get(key, g)
        p = pairs.setdefault((key[3], key[4]), {"node_type": g["node_type"], "os": g["os"], "status": g["os_status"], "last": g["last_sensor"],
                                                 "nodes": 0, "installed": 0, "sugg": [], "why": [], "dec": []})
        p["nodes"] += g["nodes"]
        p["installed"] += g["installed"]
        p["sugg"].append(f["suggested"])
        p["why"].append(f["suggested_remark"])
        p["dec"].append(f["decision"])
    types = {}
    for r in rows:
        types.setdefault(_k(r["node_type"]), set()).add(r["inv_type"])
    out = []
    for (ntk, ok), p in sorted(pairs.items(), key=lambda kv: (kv[1]["node_type"].lower(), -kv[1]["nodes"])):
        sugg = _uniform(p["sugg"]) or "Mixed"
        dec = _uniform(p["dec"])
        out.append({"node_type": p["node_type"] or BLANK, "os": p["os"] or "(unknown)", "nodes": p["nodes"], "installed": p["installed"],
                    "types": ", ".join(sorted(types.get(ntk, ()))), "lob": lob_name or ALL_LOBS,
                    "os_support": {"Legacy": "Old sensors only", "Not supported": "No sensor", "Supported": "Supported"}.get(p["status"], ""),
                    "last_sensor": p["last"] or "", "suggested": sugg, "why": _uniform(p["why"]) or "varies by MSP / domain",
                    "feasible": dec or "", "remarks": ""})
    lob_rows, dom_rows = {}, {}
    for g in combos.values():
        f = full.get(g["key"], g)
        a = lob_rows.setdefault(g["lob_id"], {"value": g["lob"], "nodes": 0, "installed": 0, "dec": []})
        b = dom_rows.setdefault(g["domain_key"], {"value": g["domain"] or BLANK, "nodes": 0, "installed": 0, "dec": []}) if g["domain_key"] else None
        for x in (a, b):
            if x is not None:
                x["nodes"] += g["nodes"]
                x["installed"] += g["installed"]
                x["dec"].append(f["decision"])

    def scope(title, items):
        return (title, [(k, l.format(dim=title)) for k, l in SHEET_SCOPE],
                [{"value": a["value"], "nodes": a["nodes"], "installed": a["installed"], "remarks": "",
                  "feasible": "No" if _uniform(a["dec"]) == "No" else ""} for a in sorted(items.values(), key=lambda a: -a["nodes"])])
    scope_txt = " · ".join(x for x in (f"LOB: {lob_name}" if lob_name else ALL_LOBS, f"Inventory type: {type_name}" if type_name else "",
                                       f"Node type: {node_type}" if node_type else "") if x)
    guide = [{"step": s, "text": t} for s, t in [
        ("Scope", scope_txt),
        ("1", "Sheet 'Node Type x OS': one row per Node Type + OS pair in this scope. 'Suggested' is what the console suggests ('Mixed' when it differs by MSP / domain)."),
        ("2", "Set 'Feasible (Yes/No)'. It becomes the decision of every LOB + MSP + domain combination of that pair in the LOB column's scope. Empty = no change."),
        ("3", "The LOB column says where the decision applies: a LOB name = that LOB only, 'All LOBs' = every LOB. Keep it as downloaded."),
        ("4", "Sheets 'LOB' and 'Domain': No = every combination of that LOB / domain is decided not feasible. Empty / Yes = no change."),
        ("5", "Upload on the EDR feasibility page. Only the rows in the file are changed."),
    ]]
    name = "_".join(x for x in ("edr_feasibility", (lob_name or "all_lobs"), type_name or "", node_type or "") if x)
    return xlsx_response([("Node Type x OS", SHEET_PAIRS, out), scope("LOB", lob_rows), scope("Domain", dom_rows),
                          ("How to use", GUIDE, guide)], "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in name))


def _yn(v):
    v = _k(v)
    return "Yes" if v in ("yes", "y", "true", "1", "feasible") else "No" if v in ("no", "n", "false", "0", "not feasible", "notfeasible") else None


@router.post("/api/feasibility/sheet")
async def feasibility_sheet_upload(request: Request, file: UploadFile = File(...)):
    """Apply a filled-in sheet: each Yes / No becomes the decision of the matching combinations. Only rows in the file change."""
    from .inventory import read_xlsx
    try:
        book = read_xlsx(await file.read(), all_sheets=True)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"Not an Excel file: {e}")
    by = actor(request)
    stats = {"pairs": 0, "pairs_stored": 0, "pairs_auto": 0, "lob_no": 0, "domain_no": 0, "skipped": 0}
    with db.get_conn() as c:
        from .sensor_support import classifier
        cls = classifier(c)
        _, combos = build(c)
        lob_ids = {_k(r["name"]): r["id"] for r in db.rows(c, "SELECT id, name FROM lobs")}
        found = False

        def decide(targets, val, remarks):
            todo = [g for g in targets if g["decision"] != val and not (g["decision"] is None and g["suggested"] == val and not remarks)]
            _combo_ops(c, combos, todo, "mark", val, SHEET_REMARK + (f": {remarks}" if remarks else ""), by)
            return len(todo)
        for rows_ in book.values():
            it = iter(rows_)
            head = [_k(h) for h in (next(it, None) or [])]
            col = lambda *names: next((i for i, h in enumerate(head) if any(h.startswith(n) for n in names)), None)  # noqa: E731
            fcol = col("feasible")
            if fcol is None:
                continue
            ntc, osc, lc, rc = col("node type"), col("os"), col("lob"), col("remarks")
            if ntc is not None and osc is not None:
                found = True
                for row in it:
                    nt = "" if row[ntc] in (None, BLANK) else str(row[ntc]).strip()
                    os_ = "" if row[osc] in (None, "(unknown)") else str(row[osc]).strip()
                    if not nt and not os_:
                        continue
                    lname = _k(row[lc]) if lc is not None else ""
                    scope_id = 0 if lname in ("", _k(ALL_LOBS)) else lob_ids.get(lname)
                    if scope_id is None:
                        stats["skipped"] += 1
                        continue
                    stats["pairs"] += 1
                    val = _yn(row[fcol])
                    if val is None:
                        stats["pairs_auto"] += 1
                        continue
                    remarks = str(row[rc] or "").strip() if rc is not None else ""
                    n = decide(_combos_where(combos, scope_id, node_type=_k(nt), os_key=os_group(cls, os_)[0]), val, remarks)
                    stats["pairs_stored" if n else "pairs_auto"] += 1
                continue
            for dim in ("lob", "domain"):
                vc = col(dim)
                if vc is None:
                    continue
                found = True
                for row in it:
                    name = _k(row[vc])
                    if not name or name == BLANK:
                        continue
                    if dim == "lob" and name not in lob_ids:
                        stats["skipped"] += 1
                        continue
                    if _yn(row[fcol]) == "No":
                        targets = _combos_where(combos, lob_id=lob_ids[name]) if dim == "lob" else _combos_where(combos, domain=name)
                        decide(targets, "No", "")
                        stats[f"{dim}_no"] += 1
                break
        if not found:
            raise HTTPException(400, "No sheet with a 'Feasible' column and Node Type + OS, LOB or Domain columns")
        _refresh(c)
        stats["summary"] = _summary(c)
    return stats


@router.delete("/api/feasibility/sheet")
def feasibility_sheet_clear():
    """Decisions that came from a feasibility sheet go back to pending."""
    with db.get_conn() as c:
        n = c.execute("DELETE FROM feasibility_combos WHERE remark LIKE ?", (SHEET_REMARK + "%",)).rowcount
        _refresh(c)
    return {"ok": True, "cleared": n}


# ------------------------------------------------------------------ single nodes
@router.post("/api/feasibility/override")
def feasibility_override(request: Request, data: dict = Body(...)):
    """Set (Yes / No / To be decided) or clear (null) the decision for inventory nodes: items [{lob_id, item_key}] or
    filter {...} (every node matching the node list's filters). A node override wins over its combination's decision."""
    val, items = data.get("feasible"), data.get("items") or []
    if val is not None and val not in VALID:
        raise HTTPException(400, "feasible must be one of " + ", ".join(VALID) + " or null")
    with db.get_conn() as c:
        _fns(c)
        if isinstance(data.get("filter"), dict):
            from .queries import prepare_outdated_temp
            prepare_outdated_temp(c)
            where, params, _ = _query({k: str(v) for k, v in data["filter"].items() if v not in (None, "")})
            items = db.rows(c, f"SELECT ic.lob_id, ic.item_key FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id {where}", params)
        if val:
            c.executemany("""INSERT OR REPLACE INTO feasibility_overrides(lob_id, item_key, feasible, note, set_at, set_by)
                             VALUES (?,?,?,?,?,?)""",
                          [(int(i["lob_id"]), i["item_key"], val, (data.get("note") or "").strip() or None, db.now_iso(), actor(request))
                           for i in items])
        else:
            c.executemany("DELETE FROM feasibility_overrides WHERE lob_id=? AND item_key=?", [(int(i["lob_id"]), i["item_key"]) for i in items])
        changed = refresh_nodes(c, nodes_of(c, items=items)) if items else 0
        return {"ok": True, "updated": len(items), "nodes_changed": changed, "summary": _summary(c)}


# Inventory sheet vs reality: what the LOB's inventory says (EDR Installed / EDR Feasible columns) against CrowdStrike and
# the feasibility decided here. id -> (label, SQL condition on inventory_current ic, tone, what to do)
NOT_INST = "COALESCE(ic.edr_state,'Not Installed') NOT IN ('Online','Offline')"
GAPS = {
    "claimed_missing": ("Inventory: installed · CrowdStrike: not installed", f"ic.edr_installed='Yes' AND {NOT_INST}", "crit",
                        "The inventory claims an agent CrowdStrike does not have: install it, or correct the inventory"),
    "claimed_offline": ("Inventory: installed · CrowdStrike: offline", "ic.edr_installed='Yes' AND ic.edr_state='Offline'", "serious",
                        "The agent exists but has not checked in: check the host / network"),
    "feasible_missing": ("Inventory: feasible · not installed", f"ic.edr_feasible='Yes' AND {NOT_INST}", "warn",
                         "Feasible per the inventory but no agent: install backlog"),
    "not_feasible_installed": ("Inventory: not feasible · EDR installed", "ic.edr_feasible='No' AND ic.edr_state IN ('Online','Offline')", "info",
                               "The inventory says not feasible but an agent runs: correct the inventory"),
    "unclaimed_installed": ("Inventory: not installed · EDR installed", "ic.edr_installed='No' AND ic.edr_state IN ('Online','Offline')", "info",
                            "An agent runs but the inventory says not installed: correct the inventory"),
    "decision_differs": ("Inventory feasibility ≠ decision here",
                         "ic.edr_feasible IN ('Yes','No') AND ic.feasible_state='decided' AND ic.edr_feasible<>ic.feasible", "violet",
                         "The inventory's EDR Feasible column disagrees with the decision on this page"),
}


@router.get("/api/feasibility/gaps")
def feasibility_gaps(lob: str = ""):
    """Counts of every inventory-vs-reality gap, in total and per LOB (lob = id, '|' = any of)."""
    lobs = [int(x) for x in lob.split("|") if x.isdigit()]
    where, params = (db.in_clause("ic.lob_id", lobs) if lobs else ("1=1", []))
    sums = ", ".join(f"SUM(CASE WHEN {sql} THEN 1 ELSE 0 END) {gid}" for gid, (_, sql, _, _) in GAPS.items())
    with db.get_conn() as c:
        per = db.rows(c, f"""SELECT ic.lob_id, l.name lob, COUNT(*) nodes, SUM(COALESCE(ic.edr_installed,'') IN ('Yes','No')) has_installed,
            SUM(COALESCE(ic.edr_feasible,'') IN ('Yes','No')) has_feasible, {sums}
            FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id WHERE {where} GROUP BY ic.lob_id ORDER BY l.name COLLATE NOCASE""", params)
    tot = {k: sum((r[k] or 0) for r in per) for k in ("nodes", "has_installed", "has_feasible", *GAPS)}
    return {"gaps": [{"id": gid, "label": lab, "tone": tone, "hint": hint, "nodes": tot[gid]} for gid, (lab, _, tone, hint) in GAPS.items()],
            "by_lob": [{k: (v or 0) if k not in ("lob",) else v for k, v in r.items()} for r in per], "totals": tot}


SORTS = {"ip": "ic.ip", "node_name": "ic.node_name COLLATE NOCASE", "lob": "l.name", "node_type": "ic.node_type",
         "domain": "ic.domain", "msp": "ic.msp COLLATE NOCASE", "os": "ic.os_resolved COLLATE NOCASE", "feasible": "ic.feasible",
         "reason": "ic.feasible_reason", "edr": "ic.edr_state", "state": "ic.feasible_state"}


def _query(p):
    """WHERE / ORDER BY of the node list. combo = JSON [lob_id, msp, domain, node_type, os_key] needs _fns(c)."""
    w, params = [], []
    if db.multi(p, "lob"):
        s, v = db.in_clause("ic.lob_id", [int(x) for x in db.multi(p, "lob")])
        w.append(s)
        params += v
    fz = [x for x in db.multi(p, "feasible") if x in VALID]
    if fz:
        s, v = db.in_clause("ic.feasible", fz)
        w.append(s)
        params += v
    if p.get("state") == DECIDED:
        w.append("ic.feasible_state='decided'")
    elif p.get("state") == PENDING:
        w.append("COALESCE(ic.feasible_state,'pending')<>'decided'")
    srcs = db.multi(p, "source")
    if srcs:
        s, v = db.in_clause("ic.feasible_source", srcs)
        w.append(s)
        params += v
    if p.get("combo"):
        try:
            lob, msp, dom, nt, ok = json.loads(p["combo"])
        except (ValueError, TypeError):
            raise HTTPException(400, "combo must be [lob_id, msp, domain, node_type, os_key]")
        w.append("ic.lob_id=? AND fkey(ic.msp)=? AND fkey(ic.domain)=? AND fkey(ic.node_type)=? AND COALESCE(ic.os_group_key,'')=?")
        params += [int(lob), msp, dom, nt, ok]
    if p.get("row"):  # one page row: LOB + MSP + domain + node type (every OS)
        try:
            lob, msp, dom, nt = json.loads(p["row"])
        except (ValueError, TypeError):
            raise HTTPException(400, "row must be [lob_id, msp, domain, node_type]")
        w.append("ic.lob_id=? AND fkey(ic.msp)=? AND fkey(ic.domain)=? AND fkey(ic.node_type)=?")
        params += [int(lob), msp, dom, nt]
    oks = db.multi(p, "os_key")  # OS groups of the row ("(blank)" = OS unknown)
    if oks:
        s, v = db.in_clause("COALESCE(ic.os_group_key,'')", ["" if x == BLANK else x for x in oks])
        w.append(s)
        params += v
    edr = [x for x in db.multi(p, "edr") if x in ("Online", "Offline", "Not Installed")]
    if edr:
        s, v = db.in_clause("COALESCE(ic.edr_state,'Not Installed')", edr)
        w.append(s)
        params += v
    gaps = [GAPS[g][1] for g in db.multi(p, "gap") if g in GAPS]
    if gaps:
        w.append("(" + " OR ".join(gaps) + ")")
    rconds = []
    for reason in db.multi(p, "reason"):
        if reason in ("OS not supported", "Suggested", "Decided", "Set manually", "EDR installed"):
            rconds.append("ic.feasible_reason LIKE ?")
            params.append(reason + "%")
    if rconds:
        w.append("(" + " OR ".join(rconds) + ")")
    if p.get("os_support") in ("Supported", "Legacy", "Not supported"):
        w.append("ic.os_support=?")
        params.append(p["os_support"])
    elif p.get("os_support") == "unknown":
        w.append("ic.os_support IS NULL")
    sens = [x for x in db.multi(p, "sensor") if x in ("N", "N-1", "N-2", "older")]
    if sens:
        w.append(f"""(SELECT s.lvl FROM _sensor_rel s JOIN hosts h ON h.aid=ic.matched_aid
                     WHERE s.platform=COALESCE(h.platform_name,'') AND s.v=h.agent_version) IN ({','.join('?' * len(sens))})""")
        params += sens
    if p.get("differs") == "1":
        w.append("ic.edr_feasible IN ('Yes','No') AND ic.edr_feasible<>ic.feasible")
    if p.get("os_source"):
        if p["os_source"] == "none":
            w.append("COALESCE(ic.os_resolved,'')=''")
        else:
            w.append("ic.os_source=?")
            params.append(p["os_source"])
    for f in ("node_type", "domain", "msp"):
        if db.multi(p, f):
            vals = db.multi(p, f)
            w.append("(" + " OR ".join(f"COALESCE(TRIM(ic.{f}),'')=''" if v == BLANK else f"ic.{f}=? COLLATE NOCASE" for v in vals) + ")")
            params += [v for v in vals if v != BLANK]
    if db.multi(p, "os"):
        s, v = db.or_like("ic.os_resolved", db.multi(p, "os"))
        w.append(s)
        params += v
    q = (p.get("q") or "").strip()
    if q:
        if db.is_ip(q):
            w.append("ic.ip=?")
            params.append(db.canon_ip(q))
        else:
            like = f"%{q}%"
            w.append("(ic.ip LIKE ? OR ic.node_name LIKE ? OR ic.os_resolved LIKE ? OR ic.node_type LIKE ? OR ic.domain LIKE ? OR ic.msp LIKE ?)")
            params += [q + "%", like, like, like, like, like]
    where = ("WHERE " + " AND ".join(w)) if w else ""
    order = f"ORDER BY {SORTS.get(p.get('sort') or '', 'l.name, ic.ip')} {'DESC' if p.get('dir') == 'desc' else 'ASC'}"
    return where, params, order


COLS = """ic.lob_id, l.name lob, ic.item_key, ic.ip, ic.node_name, ic.msp, ic.node_type, ic.domain, ic.live, ic.os os_inventory,
    ic.cs_os, ic.os_resolved, ic.os_source, ic.os_support, ic.edr_feasible, ic.edr_installed, ic.feasible, ic.feasible_reason, ic.applicable,
    ic.feasible_state, ic.feasible_source, ic.feasible_by, ic.feasible_at,
    ic.edr_state, ic.cs_agent_version,
    (SELECT s.lvl FROM _sensor_rel s JOIN hosts h ON h.aid=ic.matched_aid
     WHERE s.platform=COALESCE(h.platform_name,'') AND s.v=h.agent_version AND ic.edr_state IN ('Online','Offline')) sensor_level"""


@router.get("/api/feasibility/nodes")
def feasibility_nodes(request: Request):
    p = dict(request.query_params)
    page, size = db.page_args(p)
    where, params, order = _query(p)
    with db.get_conn() as c:
        _fns(c)
        from .queries import prepare_outdated_temp
        prepare_outdated_temp(c)
        frm = "inventory_current ic JOIN lobs l ON l.id=ic.lob_id"
        total = c.execute(f"SELECT COUNT(*) FROM {frm} {where}", params).fetchone()[0]
        rows = db.rows(c, f"SELECT {COLS} FROM {frm} {where} {order} LIMIT ? OFFSET ?", params + [size, (page - 1) * size])
    return {"total": total, "rows": rows}


@router.get("/api/feasibility/export")
def feasibility_export(request: Request):
    p = dict(request.query_params)
    where, params, order = _query(p)
    with db.get_conn() as c:
        _fns(c)
        from .queries import prepare_outdated_temp
        prepare_outdated_temp(c)
        rows = db.rows(c, f"SELECT {COLS} FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id {where} {order}", params)
    for r in rows:
        r["feasible_state"] = (r["feasible_state"] or PENDING).capitalize()
    cols = [("lob", "LOB"), ("ip", "IP"), ("node_name", "Node Name"), ("msp", "MSP"), ("node_type", "Node Type"), ("domain", "Domain"),
            ("live", "Live / Non Live"), ("os_resolved", "OS"), ("os_source", "OS Source"),
            ("feasible", "EDR Feasible"), ("feasible_state", "Decided / Pending"), ("feasible_source", "Decided by step"),
            ("feasible_by", "Decided by"), ("feasible_at", "Decided at"), ("cs_agent_version", "Sensor Version"), ("sensor_level", "Sensor Level"),
            ("feasible_reason", "Reason"), ("edr_feasible", "EDR Feasible (inventory sheet)"),
            ("edr_installed", "EDR Installed (inventory sheet)"), ("edr_state", "EDR Status")]
    return xlsx_response([("EDR feasibility", cols, rows)], "edr_feasibility")


@router.get("/api/feasibility/combos/export")
def feasibility_combos_export(request: Request):
    p = dict(request.query_params)
    with db.get_conn() as c:
        _, combos = build(c)
    rows = sorted(_filter(combos, p), key=lambda g: (g["lob"], g["msp"], g["domain"], g["node_type"], g["os"]))
    cols = [("lob", "LOB"), ("msp", "MSP"), ("domain", "Domain"), ("node_type", "Node Type"), ("os", "OS"), ("nodes", "Nodes"),
            ("installed", "EDR installed"), ("suggested", "Suggested"), ("suggested_remark", "Suggestion remark"),
            ("decision", "Decision"), ("remark", "Decision remark"), ("set_by", "Decided by"), ("set_at", "Decided at"), ("status", "Status")]
    return xlsx_response([("Feasibility decisions", cols, rows)], "edr_feasibility_decisions")


# ------------------------------------------------------------------ decide by Node type + OS pair (first API)
@router.get("/api/feasibility/pairs")
def feasibility_pairs(status: str = "", q: str = ""):
    """Inventory grouped by Node type + OS with feasible / not / to be decided counts, EDR installed, and the decision
    shared by all its combinations (if they agree)."""
    want = [s for s in status.split("|") if s]
    with db.get_conn() as c:
        rows, combos = build(c, db.rows(c, NODE_SQL.replace("edr_feasible", "edr_feasible, feasible, feasible_state")))
    groups = {}
    for r in rows:
        key = r["_key"]
        g = groups.setdefault((key[3], key[4]), {"node_type": _clean(r["node_type"]), "os": combos[key]["os"], "os_key": key[4], "nodes": 0,
                                                 "Yes": 0, "No": 0, TO_DECIDE: 0, "installed": 0, "pending": 0, "lobs": set(),
                                                 "support": combos[key]["os_status"], "dec": set()})
        g["nodes"] += 1
        g[r["feasible"] if r["feasible"] in VALID else TO_DECIDE] += 1
        g["pending"] += r["feasible_state"] != DECIDED
        g["installed"] += r["edr_state"] in INSTALLED
        g["lobs"].add(r["lob_id"])
        g["dec"].add(combos[key]["decision"])
    out = []
    for g in groups.values():
        g["lobs"] = len(g["lobs"])
        dec = g.pop("dec")
        g["decision"] = next(iter(dec)) if len(dec) == 1 else None
        g["feasible"], g["not_feasible"], g["to_be_decided"] = g.pop("Yes"), g.pop("No"), g.pop(TO_DECIDE)
        if want and not any((w == TO_DECIDE and g["to_be_decided"]) or (w == "Yes" and g["feasible"]) or (w == "No" and g["not_feasible"])
                             or (w == "decided" and g["decision"]) or (w == PENDING and g["pending"]) for w in want):
            continue
        if q and q.lower() not in f"{g['node_type']} {g['os']}".lower():
            continue
        out.append(g)
    out.sort(key=lambda g: (-g["to_be_decided"], -g["nodes"]))
    return {"rows": out, "total": len(out)}


@router.put("/api/feasibility/pair")
def feasibility_pair_set(request: Request, data: dict = Body(...)):
    """First API: {"pairs": [{node_type, os, os_key?}], "feasible": "Yes" | "No" | null, "lob": id?} sets (or removes) the
    decision of every combination of those Node Type + OS pairs (lob missing / 0 = every LOB)."""
    feasible = data.get("feasible")
    if feasible not in ("Yes", "No", None):
        raise HTTPException(400, "feasible must be Yes, No or null")
    from .sensor_support import classifier
    lob = int(data.get("lob") or 0)
    with db.get_conn() as c:
        cls = classifier(c)
        _, combos = build(c)
        n = 0
        for p in data.get("pairs") or []:
            nt, os_ = str(p.get("node_type") or "").strip(), str(p.get("os") or "").strip()
            ok = p.get("os_key") if p.get("os_key") is not None else os_group(cls, os_)[0]
            targets = _combos_where(combos, lob, node_type=_k(nt), os_key=ok)
            _combo_ops(c, combos, targets, "mark" if feasible else "reset", feasible, "Node Type + OS decided on the page", actor(request))
            n += 1
        _refresh(c)
    return {"updated": n}
