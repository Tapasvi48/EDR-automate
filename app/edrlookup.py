"""EDR lookup: match any uploaded list (an IP column and / or a hostname column) to CrowdStrike and hand back the same file
with EDR columns appended. Stand-alone and read-only: nothing is stored, inventories and every other page are untouched.

Matched against every EDR asset: agents in the console (online / offline / inactive), agents removed from it and the old EDR
inventory import. The steps are the ones LOB inventory matching uses (inventory.refresh_matches), re-implemented here so that
feature is not touched:
  1. the IP is an agent's connection IP                         (+ same hostname, when there is one, picks among several)
  2. the IP is an earlier connection IP of the agent (history)  -> with the same hostname (by IP only: noted as such)
  3. same hostname                                              (hostname, case-insensitive, domain dropped)
  4. the IP is a NAT IP / the private IP behind one / an agent's external IP -> when exactly one active agent sits behind it
"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, HTTPException, Request

from . import db, inventory
from .exporter import xlsx_response

router = APIRouter()

MODES = {"both": "IP and hostname", "ip": "IP only", "hostname": "Hostname only"}
OUT = [("edr_status", "EDR Status"), ("edr_match", "Match by"), ("cs_hostname", "CrowdStrike Hostname"), ("cs_aid", "CrowdStrike AID"),
       ("cs_os", "OS (CrowdStrike)"), ("cs_platform", "Platform"), ("cs_agent", "Sensor Version"), ("cs_last_seen", "EDR Last Seen"),
       ("cs_first_seen", "EDR First Seen"), ("cs_conn_ip", "Connection IP"), ("cs_ext_ip", "External IP"), ("cs_agents", "Agents Matching")]


def _ts(ts):
    return ts or ""


class Matcher:
    """Indexes of every non-hidden CrowdStrike asset (console, removed, old EDR import), built once per lookup."""

    def __init__(self, c):
        st = db.get_settings(c)
        self.stale_cut = (datetime.now(timezone.utc) - timedelta(days=float(st.get("inventory_stale_days") or 7))).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.hosts, self.by_conn, self.by_nic, self.by_hn, self.by_ext = {}, {}, {}, {}, {}
        for r in db.rows(c, """SELECT aid, hostname, hostname_norm, local_ip, connection_ip, external_ip, console_state, online_state,
                               last_seen, first_seen, agent_version, os_version, platform_name, removal_type FROM hosts
                               WHERE console_state<>'hidden'"""):
            self.hosts[r["aid"]] = r
            if r["connection_ip"]:
                self.by_conn.setdefault(r["connection_ip"], set()).add(r["aid"])
            if r["hostname_norm"]:
                self.by_hn.setdefault(r["hostname_norm"], set()).add(r["aid"])
            if r["external_ip"]:
                self.by_ext.setdefault(r["external_ip"], set()).add(r["aid"])
        for r in c.execute("""SELECT DISTINCT ih.ip, ih.aid FROM ip_history ih JOIN hosts h ON h.aid=ih.aid
                              WHERE ih.kind='connection' AND h.console_state<>'hidden'"""):
            self.by_nic.setdefault(r["ip"], set()).add(r["aid"])
        from .commatrix import nat_map
        self.nat = nat_map(c)
        self.back = {}
        for pub, privs in self.nat.items():
            for p in privs:
                self.back.setdefault(p, set()).add(pub)

    def _rank(self, aid):
        h = self.hosts[aid]
        return ({"active": 0, "hidden": 1}.get(h["console_state"], 2), -(inventory._ts_num(h["last_seen"])))

    def status(self, h):
        if h["console_state"] == "removed":
            return "Old EDR import" if h["removal_type"] == "imported" else "Removed from console"
        if h["online_state"] == "online":
            return "Online"
        return "Inactive" if (h["last_seen"] or "") < self.stale_cut else "Offline"

    def match(self, ip, hostname, mode="both"):
        ip = db.canon_ip((ip or "").strip()) if ip and mode != "hostname" else ""
        hn = db.norm_hostname(hostname) if hostname and mode != "ip" else ""
        conn = self.by_conn.get(ip, set()) if ip else set()
        nic = (self.by_nic.get(ip, set()) - conn) if ip else set()
        same = self.by_hn.get(hn, set()) if hn else set()
        method, pool = None, set()
        if conn:
            named = conn & same
            method, pool = ("connection ip + hostname", named) if named else ("connection ip", conn)
        elif nic & same:
            method, pool = "earlier ip + hostname", nic & same
        elif same:
            method, pool = "hostname", same
        elif ip and (self.nat.get(ip) or self.back.get(ip) or self.by_ext.get(ip)):
            via = set()
            for x in self.nat.get(ip, set()) | self.back.get(ip, set()):
                via |= self.by_conn.get(x, set()) | self.by_nic.get(x, set())
            via |= self.by_ext.get(ip, set())
            active = {a for a in via if self.hosts[a]["console_state"] == "active"}
            if len(active) == 1:
                method, pool = "nat / external ip", active
        if not pool and nic and not hn:  # IP only, seen earlier on an agent: reported, flagged as unconfirmed
            method, pool = "earlier ip (no hostname to confirm)", nic
        if not pool:
            return {"edr_status": "IP used by another host" if nic else "Not found", "edr_match": "", "cs_agents": 0}
        best = sorted(pool, key=self._rank)[0]
        h = self.hosts[best]
        return {"edr_status": self.status(h), "edr_match": method, "cs_hostname": h["hostname"], "cs_aid": h["aid"],
                "cs_os": h["os_version"], "cs_platform": h["platform_name"], "cs_agent": h["agent_version"],
                "cs_last_seen": _ts(h["last_seen"]), "cs_first_seen": _ts(h["first_seen"]), "cs_conn_ip": h["connection_ip"],
                "cs_ext_ip": h["external_ip"], "cs_agents": len(pool)}


# ---------------------------------------------------------------------------------------------------------------------
# Telco "Hostname + O&M IP" matcher. Built for networks where the same hostname and the same private IP both repeat
# (multi-NIC O&M / signalling / media planes, IP reuse across VRFs). It is STATEFUL and runs in ordered passes over all
# rows, so an agent that a strong row already claimed is recognised (not re-matched) by later, weaker rows:
#
#   0. drop rows that are an exact duplicate (same Hostname AND same O&M IP) — reported on their own sheet.
#   1. O&M IP is the agent's connection IP AND the hostname matches            -> Connection IP + hostname   (strongest)
#   2. hostname matches and the O&M IP is one of that agent's other NIC IPs    -> Hostname + NIC IP (extra NIC of the
#      (local / earlier connection IP). If that agent was already matched in       same host when already claimed)
#      pass 1, this row is just another NIC of the same physical host.
#   3. hostname matches but the O&M IP is on no agent at all                   -> if an agent of this name was already
#                                                                                 matched, this row is a duplicate /
#                                                                                 different host; else Hostname only.
#   4. the O&M IP is on an agent but no agent at that IP shares the hostname   -> if that agent is already matched, the
#                                                                                 IP is a duplicate; else Connection/NIC
#                                                                                 IP only (hostname differs).
#   5. neither matches                                                         -> Not found.
#
# external_ip is never used for identity (shared egress), and IPs in the dup_ip_exclude setting are ignored.
STATUS_PRESENT = ("Online", "Offline", "Inactive")


def _excluder(patterns):
    exact, prefixes = set(), []
    for p in (patterns or "").split(","):
        p = p.strip()
        if not p:
            continue
        (prefixes.append(p[:-1]) if p.endswith("*") else exact.add(p))
    return lambda ip: ip in exact or any(ip.startswith(pre) for pre in prefixes)


def build_index(c):
    """Index every non-hidden CrowdStrike asset (console, removed, old import) by connection IP, by any NIC IP
    (connection + local + earlier-connection history, minus excluded / external) and by normalised hostname."""
    st = db.get_settings(c)
    stale_cut = (datetime.now(timezone.utc) - timedelta(days=float(st.get("inventory_stale_days") or 7))).strftime("%Y-%m-%dT%H:%M:%SZ")
    excluded = _excluder(st.get("dup_ip_exclude"))
    agents, by_conn, by_nic, by_hn, nic_fetched = {}, {}, {}, {}, set()
    for r in db.rows(c, """SELECT aid, hostname, hostname_norm, local_ip, connection_ip, console_state, online_state,
                           last_seen, first_seen, agent_version, os_version, platform_name, removal_type FROM hosts
                           WHERE console_state<>'hidden'"""):
        aid = r["aid"]
        nics = {ip for ip in (r["connection_ip"], r["local_ip"]) if ip and not excluded(ip)}
        agents[aid] = {**dict(r), "nics": nics}
        if r["connection_ip"] and not excluded(r["connection_ip"]):
            by_conn.setdefault(r["connection_ip"], set()).add(aid)
        if r["hostname_norm"]:
            by_hn.setdefault(r["hostname_norm"], set()).add(aid)
    for r in c.execute("""SELECT ih.aid, ih.ip FROM ip_history ih JOIN hosts h ON h.aid=ih.aid
                          WHERE h.console_state<>'hidden' AND ih.kind IN ('local','connection')"""):
        if r["aid"] in agents:
            nic_fetched.add(r["aid"])
            if r["ip"] and not excluded(r["ip"]):
                agents[r["aid"]]["nics"].add(r["ip"])
    for aid, a in agents.items():
        for ip in a["nics"]:
            by_nic.setdefault(ip, set()).add(aid)
    return {"agents": agents, "by_conn": by_conn, "by_nic": by_nic, "by_hn": by_hn, "nic_fetched": nic_fetched, "stale_cut": stale_cut}


def _status(idx, a):
    if a["console_state"] == "removed":
        return "Old EDR import" if a["removal_type"] == "imported" else "Removed from console"
    if a["online_state"] == "online":
        return "Online"
    return "Inactive" if (a["last_seen"] or "") < idx["stale_cut"] else "Offline"


def _rank(idx, aid):
    a = idx["agents"][aid]
    return ({"active": 0, "removed": 2}.get(a["console_state"], 1), 0 if a["online_state"] == "online" else 1, -_ts_num(a["last_seen"]))


def _ts_num(ts):
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").timestamp()
    except (TypeError, ValueError):
        return 0.0


def _best(idx, aids):
    return sorted(aids, key=lambda a: _rank(idx, a))[0]


def _cs(idx, aid, agents_cnt):
    a = idx["agents"][aid]
    return {"cs_hostname": a["hostname"], "cs_aid": aid, "cs_os": a["os_version"], "cs_platform": a["platform_name"],
            "cs_agent": a["agent_version"], "cs_last_seen": a["last_seen"] or "", "cs_first_seen": a["first_seen"] or "",
            "cs_conn_ip": a["connection_ip"], "cs_agents": agents_cnt}


def match_inventory(rows, idx):
    """Pure, order-independent telco match. `rows` is a list of {row_no, hn, ip} (already normalised, exact duplicates
    already removed). Returns a result dict per row_no: {edr_status, edr_match, matched_aid, cs_*}. Deterministic: each
    pass sweeps every row, and when two rows contend for one agent in the same pass the loser is told which row won."""
    res = {}
    claimed = {}        # aid -> row_no that matched it
    name_matched = {}   # hostname_norm -> row_no that matched an agent of that name (passes 1-2)
    claimed_ips = {}    # O&M IP value -> row_no that first matched through it (so a reused IP is caught, not re-matched)
    a = idx["agents"]

    def ev(r):
        conn = idx["by_conn"].get(r["ip"], set()) if r["ip"] else set()
        nic = idx["by_nic"].get(r["ip"], set()) if r["ip"] else set()
        hn = idx["by_hn"].get(r["hn"], set()) if r["hn"] else set()
        return conn, nic, hn

    def finish(r, aid, method, status=None, extra=""):
        res[r["row_no"]] = {"edr_status": status or _status(idx, a[aid]), "edr_match": method + (f" · {extra}" if extra else ""),
                            "matched_aid": aid, **_cs(idx, aid, 1)}

    # pass 1 — connection IP + hostname
    for r in rows:
        conn, _nic, hn = ev(r)
        pool = conn & hn
        if pool:
            aid = _best(idx, pool)
            if aid in claimed:
                res[r["row_no"]] = {"edr_status": "Duplicate (same host)", "matched_aid": aid,
                                    "edr_match": f"Connection IP + hostname, but this agent was already matched by row {claimed[aid] + 1} (duplicate inventory row)", **_cs(idx, aid, len(pool))}
            else:
                claimed[aid] = r["row_no"]
                claimed_ips.setdefault(r["ip"], r["row_no"])
                finish(r, aid, "Connection IP + hostname")
            name_matched.setdefault(r["hn"], r["row_no"])
    # pass 2 — hostname + another NIC IP of the agent (multi-NIC host)
    for r in rows:
        if r["row_no"] in res:
            continue
        conn, nic, hn = ev(r)
        pool = (nic & hn) - conn  # conn+hostname was pass 1
        if pool:
            aid = _best(idx, pool)
            same = aid in claimed
            finish(r, aid, "Hostname + NIC IP",
                   extra=(f"extra NIC of the host matched by row {claimed[aid] + 1}" if same else "O&M IP is a secondary NIC of this agent"))
            if not same:
                claimed[aid] = r["row_no"]
            claimed_ips.setdefault(r["ip"], r["row_no"])
            name_matched.setdefault(r["hn"], r["row_no"])
    # pass 3 — hostname exists in the console, O&M IP on no agent
    for r in rows:
        if r["row_no"] in res:
            continue
        _conn, nic, hn = ev(r)
        if hn and not nic:
            aid = _best(idx, hn)
            nic_note = "O&M IP not on any CrowdStrike NIC" if aid in idx["nic_fetched"] else "no NIC list fetched for this agent, so the O&M IP could not be confirmed"
            if r["hn"] in name_matched:
                res[r["row_no"]] = {"edr_status": "Duplicate (same host)", "matched_aid": None,
                                    "edr_match": f"Hostname only — the host of this name is already matched by row {name_matched[r['hn']] + 1}; {nic_note} (duplicate / different node)", "cs_hostname": a[aid]["hostname"], "cs_agents": len(hn)}
            else:
                claimed[aid] = r["row_no"]
                name_matched[r["hn"]] = r["row_no"]
                finish(r, aid, "Hostname only", extra=nic_note)
    # pass 4 — O&M IP on an agent, but no agent at that IP shares the hostname
    for r in rows:
        if r["row_no"] in res:
            continue
        conn, nic, _hn = ev(r)
        if nic:
            free = {x for x in nic if x not in claimed}
            if r["ip"] in claimed_ips or not free:
                # the O&M IP was already matched through an earlier row (reused IP), or every agent at it is already
                # taken — the real host is matched, so this row is an IP duplicate, not a second match.
                owner_row = (claimed_ips.get(r["ip"], claimed.get(_best(idx, nic))) or 0) + 1
                owner = _best(idx, {x for x in nic if x in claimed} or nic)
                res[r["row_no"]] = {"edr_status": "IP duplicate (already matched)", "matched_aid": None,
                                    "edr_match": f"O&M IP already matched by row {owner_row} ({a[owner]['hostname']}); hostname differs, so this row is an IP duplicate", "cs_hostname": a[owner]["hostname"], "cs_agents": len(nic)}
            else:
                aid = _best(idx, (free & conn) or free)
                how = "Connection IP only" if aid in conn else "NIC IP only"
                hn_note = f"file hostname differs (console: {a[aid]['hostname']})" if r["hn"] else "no hostname in the file"
                claimed[aid] = r["row_no"]
                claimed_ips[r["ip"]] = r["row_no"]
                finish(r, aid, how, extra=hn_note)
    # pass 5 — nothing matched
    for r in rows:
        if r["row_no"] in res:
            continue
        status = "No hostname or O&M IP" if not r["hn"] and not r["ip"] else "Not found"
        res[r["row_no"]] = {"edr_status": status, "edr_match": "", "matched_aid": None, "cs_agents": 0}
    return res


def _guess(headers):
    norm = {h: "".join(ch for ch in str(h).lower() if ch.isalnum()) for h in headers}
    ip = next((h for h in headers if norm[h] in ("ip", "ipaddress", "hostip", "privateip", "localip", "nodeip", "serverip", "address")), None) \
        or next((h for h in headers if "ip" in norm[h]), None)
    hn = next((h for h in headers if norm[h] in ("hostname", "host", "nodename", "devicename", "servername", "computername", "name")), None) \
        or next((h for h in headers if "host" in norm[h] or "name" in norm[h]), None)
    return ip, hn


def _norm_rows(parsed, headers, ip_col, hn_col):
    ii = headers.index(ip_col) if ip_col else None
    hi = headers.index(hn_col) if hn_col else None
    rows = []
    for idx, r in enumerate(parsed["rows"]):
        def cell(i):
            return str(r[i] if i is not None and i < len(r) and r[i] is not None else "").strip()
        rows.append({"row_no": idx, "raw_ip": cell(ii), "raw_hn": cell(hi),
                     "ip": db.canon_ip(cell(ii)) if cell(ii) else "", "hn": db.norm_hostname(cell(hi)) if cell(hi) else "",
                     "orig": {f"c{i}": (r[i] if i < len(r) else "") for i in range(len(headers))}})
    return rows


def _run_both(parsed, headers, rows):
    """Telco path: drop exact (Hostname + O&M IP) duplicates, then run the stateful matcher over the rest."""
    seen, kept, removed = {}, [], []
    for r in rows:
        key = (r["hn"], r["ip"])
        if (r["hn"] or r["ip"]) and key in seen:  # exact duplicate (blank rows are never collapsed)
            removed.append((r["orig"], {"edr_status": "Exact duplicate", "edr_match": f"same Hostname and O&M IP as row {seen[key] + 1}"}))
        else:
            seen.setdefault(key, r["row_no"])
            kept.append(r)
    with db.get_conn() as c:
        idx = build_index(c)
    res = match_inventory([{"row_no": r["row_no"], "hn": r["hn"], "ip": r["ip"]} for r in kept], idx)
    out = [(r["orig"], res[r["row_no"]]) for r in kept]
    meta = {"removed": len(removed), "distinct_agents": len({v["matched_aid"] for v in res.values() if v.get("matched_aid")})}
    return parsed, headers, out, removed, meta


def _run(data):
    if not (data.get("token") or "").strip():
        raise HTTPException(400, "No uploaded file to look up — upload one first")
    parsed = inventory.parse_upload(data["token"], data.get("sheet"), data.get("header_row"))
    headers = parsed["headers"]
    ip_col, hn_col, mode = data.get("ip_col") or "", data.get("host_col") or "", data.get("mode") or "both"
    if mode not in MODES:
        raise HTTPException(400, "Unknown match mode")
    if mode in ("both", "ip") and ip_col and ip_col not in headers or hn_col and hn_col not in headers:
        raise HTTPException(400, "Pick columns from this sheet")
    if (mode == "ip" and not ip_col) or (mode == "hostname" and not hn_col) or (mode == "both" and not (ip_col or hn_col)):
        raise HTTPException(400, "Pick the IP column and / or the hostname column")
    rows = _norm_rows(parsed, headers, ip_col, hn_col)
    if mode == "both":  # telco Hostname + O&M IP matcher (dedup + ordered passes + duplicate detection)
        return _run_both(parsed, headers, rows)
    with db.get_conn() as c:  # IP-only / hostname-only: the stateless per-row matcher
        m = Matcher(c)
    out = [(r["orig"], m.match(r["raw_ip"], r["raw_hn"], mode)) for r in rows]
    return parsed, headers, out, [], {}


@router.post("/api/edr-lookup/parse")
def lookup_parse(data: dict = Body(...)):
    parsed = inventory.parse_upload(data["token"], data.get("sheet"), data.get("header_row"))
    ip, hn = _guess(parsed["headers"])
    return {"token": data["token"], "filename": parsed["filename"], "sheets": parsed["sheets"], "sheet": parsed["sheet"],
            "header_row": parsed["header_row"], "headers": parsed["headers"], "row_count": len(parsed["rows"]),
            "sample": parsed["rows"][:5], "ip_col": ip, "host_col": hn, "mode": "both" if ip and hn else ("ip" if ip else "hostname"),
            "modes": [{"value": k, "label": v} for k, v in MODES.items()]}


ORDER = ["Online", "Offline", "Inactive", "Removed from console", "Old EDR import", "Duplicate (same host)",
         "IP duplicate (already matched)", "IP used by another host", "No hostname or O&M IP", "Not found"]


@router.post("/api/edr-lookup/preview")
def lookup_preview(data: dict = Body(...)):
    _, headers, out, removed, meta = _run(data)
    counts = {}
    for _, res in out:
        counts[res["edr_status"]] = counts.get(res["edr_status"], 0) + 1
    if removed:
        counts["Exact duplicate (removed)"] = len(removed)
    key = lambda col: f"c{headers.index(col)}" if col in headers else None  # noqa: E731
    ki, kh = key(data.get("ip_col")), key(data.get("host_col"))
    return {"rows": len(out), "removed": len(removed), "distinct_agents": meta.get("distinct_agents"),
            "counts": [[k, counts[k]] for k in ORDER if k in counts] + [[k, v] for k, v in counts.items() if k not in ORDER],
            "sample": [{"ip": orig.get(ki, "") if ki else "", "hostname": orig.get(kh, "") if kh else "", **res} for orig, res in out[:30]]}


@router.get("/api/edr-lookup/export")
def lookup_export(request: Request):
    p = dict(request.query_params)
    if p.get("header_row"):
        p["header_row"] = int(p["header_row"])
    parsed, headers, out, removed, meta = _run(p)
    cols = [(f"c{i}", h or f"Column {i + 1}") for i, h in enumerate(headers)] + OUT
    rows = [{**orig, **res} for orig, res in out]
    counts = {}
    for _, res in out:
        counts[res["edr_status"]] = counts.get(res["edr_status"], 0) + 1
    summary = [{"k": "File", "v": parsed["filename"]}, {"k": "Matched by", "v": MODES[p.get("mode") or "both"]},
               {"k": "IP / O&M IP column", "v": p.get("ip_col") or "–"}, {"k": "Hostname column", "v": p.get("host_col") or "–"},
               {"k": "Rows matched", "v": len(out)}]
    if removed:
        summary.append({"k": "Exact duplicate rows removed", "v": len(removed)})
    if meta.get("distinct_agents") is not None:
        summary.append({"k": "Distinct CrowdStrike agents matched", "v": meta["distinct_agents"]})
    summary += [{"k": k, "v": v} for k, v in sorted(counts.items(), key=lambda x: -x[1])]
    summary.append({"k": "Matched against", "v": "every CrowdStrike asset: in the console, removed from it, and the old EDR inventory import"})
    sheets = [((parsed["sheet"] or "Lookup")[:31], cols, rows), ("Summary", [("k", "Item"), ("v", "Value")], summary)]
    if removed:  # exact duplicates are not dropped silently — they get their own sheet
        sheets.append(("Removed duplicates", cols, [{**orig, **res} for orig, res in removed]))
    base = (parsed["filename"].rsplit(".", 1)[0] or "lookup")[:40]
    return xlsx_response(sheets, f"{base}_with_edr")
