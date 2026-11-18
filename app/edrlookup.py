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
OUT = [("duplicate", "Duplicate"), ("edr_status", "EDR Status"), ("edr_match", "Match by"), ("matched_aid", "Matched AID"),
       ("cs_hostname", "CrowdStrike Hostname"), ("ip_matched", "IP Matched"), ("ip_type", "IP Type"), ("cs_last_seen", "EDR Last Seen"),
       ("all_aids", "All Matching AIDs"), ("cs_os", "OS (CrowdStrike)"), ("cs_agent", "Sensor Version"),
       ("cs_first_seen", "EDR First Seen"), ("cs_conn_ip", "Connection IP"), ("cs_agents", "Agents Matching")]
# Columns for the IP-only / hostname-only modes keep the older per-row matcher's field names.
OUT_SIMPLE = [("edr_status", "EDR Status"), ("edr_match", "Match by"), ("cs_hostname", "CrowdStrike Hostname"), ("cs_aid", "CrowdStrike AID"),
              ("cs_os", "OS (CrowdStrike)"), ("cs_agent", "Sensor Version"), ("cs_last_seen", "EDR Last Seen"),
              ("cs_conn_ip", "Connection IP"), ("cs_ext_ip", "External IP"), ("cs_agents", "Agents Matching")]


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
# Telco Hostname + O&M IP matcher. Built for networks where the same hostname and the same private IP both repeat
# (multi-NIC O&M / signalling planes, IP reuse across VRFs) and CrowdStrike itself carries duplicate agents. Every
# uploaded row is kept (exact duplicates are flagged, not dropped) and annotated. Ordered passes:
#
#   1. connection IP + hostname                         strong, unique  -> subtract: these AIDs leave the pool
#   2. hostname + another IP of the agent               (local / external / earlier-connection / NIC history, the IP
#                                                        type is named)  -> subtract
#   3. connection IP only (hostname differs)            ambiguous        -> list every AID at that IP, do not subtract
#   4. hostname only (IP not on the agent)              ambiguous        -> list every AID of that name, do not subtract
#   5. another IP only (hostname differs)               ambiguous        -> list every AID with that IP, do not subtract
#   6. neither                                          Not found
#
# Primary AID in each result is the one with the latest last-seen (the newest reporting agent); every candidate AID is
# listed too, with its last seen. IPs in the dup_ip_exclude setting are ignored; external IP is matched but labelled so
# a shared-egress hit is obvious.
STATUS_PRESENT = ("Online", "Offline", "Inactive")
IP_ORDER = {"connection IP": 0, "local IP": 1, "external IP": 2, "earlier connection IP": 3, "NIC IP": 4}
MAX_AIDS = 12  # cap the all-AIDs cell (a shared external IP can touch hundreds)


def _excluder(patterns):
    exact, prefixes = set(), []
    for p in (patterns or "").split(","):
        p = p.strip()
        if not p:
            continue
        (prefixes.append(p[:-1]) if p.endswith("*") else exact.add(p))
    return lambda ip: ip in exact or any(ip.startswith(pre) for pre in prefixes)


def build_index(c):
    """Index every non-hidden CrowdStrike asset (console, removed, old import). Each agent carries nics = {ip: type},
    where type is connection / local / external / earlier connection / NIC IP."""
    st = db.get_settings(c)
    stale_cut = (datetime.now(timezone.utc) - timedelta(days=float(st.get("inventory_stale_days") or 7))).strftime("%Y-%m-%dT%H:%M:%SZ")
    excluded = _excluder(st.get("dup_ip_exclude"))
    agents, by_conn, by_any, by_hn, nic_fetched = {}, {}, {}, {}, set()
    for r in db.rows(c, """SELECT aid, hostname, hostname_norm, local_ip, connection_ip, external_ip, console_state,
                           online_state, last_seen, first_seen, agent_version, os_version, platform_name, removal_type
                           FROM hosts WHERE console_state<>'hidden'"""):
        aid = r["aid"]
        nics = {}
        for ip, typ in ((r["external_ip"], "external IP"), (r["local_ip"], "local IP"), (r["connection_ip"], "connection IP")):
            if ip and not excluded(ip):
                nics[ip] = typ   # connection wins over local wins over external for the same value
        agents[aid] = {**dict(r), "nics": nics}
        if r["connection_ip"] and not excluded(r["connection_ip"]):
            by_conn.setdefault(r["connection_ip"], set()).add(aid)
        if r["hostname_norm"]:
            by_hn.setdefault(r["hostname_norm"], set()).add(aid)
    for r in c.execute("""SELECT ih.aid, ih.ip, ih.kind FROM ip_history ih JOIN hosts h ON h.aid=ih.aid
                          WHERE h.console_state<>'hidden' AND ih.kind IN ('local','connection')"""):
        if r["aid"] in agents:
            nic_fetched.add(r["aid"])
            if r["ip"] and not excluded(r["ip"]):
                agents[r["aid"]]["nics"].setdefault(r["ip"], "earlier connection IP" if r["kind"] == "connection" else "NIC IP")
    for aid, a in agents.items():
        for ip in a["nics"]:
            by_any.setdefault(ip, set()).add(aid)
    return {"agents": agents, "by_conn": by_conn, "by_any": by_any, "by_hn": by_hn, "nic_fetched": nic_fetched, "stale_cut": stale_cut}


def _status(idx, a):
    if a["console_state"] == "removed":
        return "Old EDR import" if a["removal_type"] == "imported" else "Removed from console"
    if a["online_state"] == "online":
        return "Online"
    return "Inactive" if (a["last_seen"] or "") < idx["stale_cut"] else "Offline"


def _ts_num(ts):
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").timestamp()
    except (TypeError, ValueError):
        return 0.0


def _latest(idx, aids):
    # primary = newest last-seen (latest reporting date); tie-break prefers an active agent
    return sorted(aids, key=lambda a: (-_ts_num(idx["agents"][a]["last_seen"]), 0 if idx["agents"][a]["console_state"] == "active" else 1))


def _aid_list(idx, aids, matched_ip=None):
    """A readable 'all AIDs' cell: aid (hostname · status · last seen · which IP), newest first, capped."""
    ordered = _latest(idx, aids)
    out = []
    for aid in ordered[:MAX_AIDS]:
        a = idx["agents"][aid]
        ipt = f" · {matched_ip} {a['nics'].get(matched_ip, '')}" if matched_ip and matched_ip in a["nics"] else ""
        out.append(f"{aid} ({a['hostname']} · {_status(idx, a)} · {(a['last_seen'] or '')[:10]}{ipt})")
    if len(ordered) > MAX_AIDS:
        out.append(f"+{len(ordered) - MAX_AIDS} more")
    return "; ".join(out)


def _result(idx, primary, candidates, method, ip_matched="", ip_type="", status=None):
    a = idx["agents"][primary]
    return {"edr_status": status or _status(idx, a), "edr_match": method, "matched_aid": primary,
            "cs_hostname": a["hostname"], "ip_matched": ip_matched, "ip_type": ip_type,
            "cs_os": a["os_version"], "cs_agent": a["agent_version"], "cs_last_seen": a["last_seen"] or "",
            "cs_first_seen": a["first_seen"] or "", "cs_conn_ip": a["connection_ip"],
            "cs_agents": len(candidates), "all_aids": _aid_list(idx, candidates, ip_matched or None)}


def match_inventory(rows, idx):
    """Pure, order-independent telco match. rows = [{row_no, hn, ip}]. Returns {row_no: result}. Passes 1-2 subtract
    their AIDs from the pool; passes 3-5 list every candidate AID and subtract nothing. Within a pass every row is
    evaluated against the pool as it stood at the start of the pass, so the result never depends on row order."""
    res, claimed = {}, {}   # claimed: aid -> row_no that matched it (passes 1-2 only)
    A, by_conn, by_any, by_hn = idx["agents"], idx["by_conn"], idx["by_any"], idx["by_hn"]

    def ev(r):
        conn = by_conn.get(r["ip"], set()) if r["ip"] else set()
        anyip = by_any.get(r["ip"], set()) if r["ip"] else set()
        hn = by_hn.get(r["hn"], set()) if r["hn"] else set()
        return conn, (anyip - conn), hn   # conn (current connection IP), other IPs, hostname

    def itype(aids, ip):  # the IP type as the primary (newest) matching agent sees it
        return A[_latest(idx, aids)[0]]["nics"].get(ip, "")

    # ---- passes 1-2 subtract. Evaluate against `claimed` at pass start, collect, then subtract. ----
    for rank in (1, 2):
        newly = {}
        for r in rows:
            if r["row_no"] in res:
                continue
            conn, other, hn = ev(r)
            cand = (conn if rank == 1 else other) & hn
            if not cand:
                continue
            free = cand - claimed.keys()
            typ = "connection IP" if rank == 1 else itype(cand, r["ip"])
            label = "Connection IP + hostname" if rank == 1 else f"Hostname + {typ}"
            if free:
                primary = _latest(idx, free)[0]
                res[r["row_no"]] = _result(idx, primary, free, label, r["ip"], typ)
                for x in free:
                    newly[x] = r["row_no"]
            else:  # every agent that fits is already matched -> same host, not a new match
                primary = _latest(idx, cand)[0]
                where = sorted({claimed[x] + 1 for x in cand if x in claimed})
                res[r["row_no"]] = _result(idx, primary, cand, f"{label} — already matched by row {', '.join(map(str, where))} (same host)",
                                           r["ip"], typ, status="Already matched (same host)")
        claimed.update(newly)

    # ---- passes 3-5 do not subtract: list every candidate AID still in the pool (minus what 1-2 took) ----
    pool = lambda aids: aids - claimed.keys()  # noqa: E731
    for r in rows:
        if r["row_no"] in res:
            continue
        conn, other, hn = ev(r)
        c3, c4, c5 = pool(conn), pool(hn), pool(other)
        if c3:   # pass 3 — connection IP only, hostname differs
            primary = _latest(idx, c3)[0]
            clash = f"; file hostname also matches {len(c4)} other agent(s)" if c4 else ""
            res[r["row_no"]] = _result(idx, primary, c3, f"Connection IP only — hostname differs (console: {A[primary]['hostname']}){clash}",
                                       r["ip"], "connection IP")
        elif c4:  # pass 4 — hostname only, O&M IP not on the agent
            primary = _latest(idx, c4)[0]
            nic_note = "O&M IP not on any CrowdStrike NIC" if primary in idx["nic_fetched"] else "no NIC list fetched for this agent"
            res[r["row_no"]] = _result(idx, primary, c4, f"Hostname only — {nic_note}" + (f" · {len(c4)} agents share this name" if len(c4) > 1 else ""))
        elif c5:  # pass 5 — another IP only, hostname differs
            primary = _latest(idx, c5)[0]
            typ = itype(c5, r["ip"])
            res[r["row_no"]] = _result(idx, primary, c5, f"{typ} only — hostname differs (console: {A[primary]['hostname']})", r["ip"], typ)
        elif conn or hn or other:  # evidence existed, but every matching agent was already taken in passes 1-2
            cand = conn | hn | other
            primary = _latest(idx, cand)[0]
            where = sorted({claimed[x] + 1 for x in cand if x in claimed})
            res[r["row_no"]] = _result(idx, primary, cand, "Already matched (same host) — this hostname / IP belongs to the agent matched by row "
                                       + ", ".join(map(str, where)), r["ip"], itype(cand, r["ip"]) if r["ip"] in by_any else "",
                                       status="Already matched (same host)")
        else:     # pass 6 — nothing
            status = "No hostname or O&M IP" if not r["hn"] and not r["ip"] else "Not found"
            res[r["row_no"]] = {"edr_status": status, "edr_match": "", "matched_aid": None, "cs_agents": 0, "all_aids": "",
                                "cs_hostname": "", "ip_matched": "", "ip_type": "", "cs_last_seen": ""}
    return res




# ---------------------------------------------------------------------------------------------------------------------
# Full CrowdStrike inventory download — every agent, duplicate hostnames / connection IPs flagged, and each IPv6
# address written in every common format so the operator can match them by eye against an inventory that may spell
# IPv6 differently (compressed, fully exploded, or uncompressed without leading zeros).
import ipaddress


def _ipv6_formats(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "", "", ""
    if a.version != 6:
        return "", "", ""
    uncompressed = ":".join(h.lstrip("0") or "0" for h in a.exploded.split(":"))
    return a.compressed, a.exploded, uncompressed


def _ip_version(ip):
    try:
        return ipaddress.ip_address((ip or "").strip()).version
    except ValueError:
        return None


CS_COLS = [("aid", "Agent ID"), ("hostname", "Hostname"), ("connection_ip", "Connection IP"), ("local_ip", "Local IP"),
           ("external_ip", "External IP"), ("all_nic_ips", "All NIC IPs"), ("all_nic_ips_typed", "All NIC IPs (with type)"),
           ("conn_v6_compressed", "Connection IPv6 (compressed)"),
           ("conn_v6_exploded", "Connection IPv6 (exploded)"), ("conn_v6_uncompressed", "Connection IPv6 (uncompressed)"),
           ("dup_hostname", "Duplicate Hostname"), ("dup_hostname_aids", "Other AIDs (same hostname)"),
           ("dup_conn_ip", "Duplicate Connection IP"), ("dup_conn_ip_aids", "Other AIDs (same connection IP)"),
           ("console_state", "Console State"), ("online_state", "Online State"), ("last_seen", "Last Seen (UTC)"),
           ("first_seen", "First Seen (UTC)"), ("os_version", "OS"), ("platform_name", "Platform"),
           ("agent_version", "Sensor Version"), ("removal_type", "Removal Type")]
CS_IP_COLS = [("aid", "Agent ID"), ("hostname", "Hostname"), ("ip", "IP"), ("ip_type", "IP Type"),
              ("v6_compressed", "IPv6 (compressed)"), ("v6_exploded", "IPv6 (exploded)"), ("v6_uncompressed", "IPv6 (uncompressed)"),
              ("console_state", "Console State"), ("last_seen", "Last Seen (UTC)")]


@router.get("/api/edr-lookup/cs-inventory")
def cs_inventory_export():
    """One-click full CrowdStrike inventory: every agent (all console states), duplicate hostname / connection-IP
    flags, and each IP in a second per-IP sheet with every IPv6 format for manual matching."""
    with db.get_conn() as c:
        agents = db.rows(c, """SELECT aid, hostname, hostname_norm, connection_ip, local_ip, external_ip, console_state,
                               online_state, last_seen, first_seen, os_version, platform_name, agent_version, removal_type
                               FROM hosts""")
        iph = db.rows(c, "SELECT aid, ip, kind FROM ip_history")
    by_hn, by_conn = {}, {}
    nics = {}  # aid -> ordered list of (ip, type): connection, local, external, then history (earlier connection / NIC)
    for a in agents:
        if a["hostname_norm"]:
            by_hn.setdefault(a["hostname_norm"], []).append(a["aid"])
        if a["connection_ip"]:
            by_conn.setdefault(a["connection_ip"], []).append(a["aid"])
        lst, seen_ip = [], set()
        for ip, typ in ((a["connection_ip"], "connection IP"), (a["local_ip"], "local IP"), (a["external_ip"], "external IP")):
            if ip and ip not in seen_ip:
                seen_ip.add(ip)
                lst.append((ip, typ))
        nics[a["aid"]] = [lst, seen_ip]
    for r in iph:  # add every NIC / earlier-connection IP from ip_history
        if r["aid"] in nics and r["ip"] and r["ip"] not in nics[r["aid"]][1]:
            nics[r["aid"]][1].add(r["ip"])
            nics[r["aid"]][0].append((r["ip"], "earlier connection IP" if r["kind"] == "connection" else "NIC IP"))
    rows = []
    for a in agents:
        hn_dupes = [x for x in by_hn.get(a["hostname_norm"], []) if x != a["aid"]]
        ip_dupes = [x for x in by_conn.get(a["connection_ip"], []) if x != a["aid"]] if a["connection_ip"] else []
        comp, expl, unc = _ipv6_formats(a["connection_ip"] or "")
        agent_ips = nics[a["aid"]][0]
        rows.append({**a, "all_nic_ips": ", ".join(ip for ip, _ in agent_ips),
                     "all_nic_ips_typed": ", ".join(f"{ip} ({typ})" for ip, typ in agent_ips),
                     "conn_v6_compressed": comp, "conn_v6_exploded": expl, "conn_v6_uncompressed": unc,
                     "dup_hostname": "Yes" if hn_dupes else "No", "dup_hostname_aids": ", ".join(hn_dupes[:20]),
                     "dup_conn_ip": "Yes" if ip_dupes else "No", "dup_conn_ip_aids": ", ".join(ip_dupes[:20])})
    # per-IP sheet: connection / local / external from hosts + every ip_history row
    state = {a["aid"]: (a["console_state"], a["hostname"], a["last_seen"]) for a in agents}
    ip_rows, seen = [], set()
    for a in agents:
        for ip, typ in ((a["connection_ip"], "connection IP"), (a["local_ip"], "local IP"), (a["external_ip"], "external IP")):
            if ip and (a["aid"], ip, typ) not in seen:
                seen.add((a["aid"], ip, typ))
                comp, expl, unc = _ipv6_formats(ip)
                ip_rows.append({"aid": a["aid"], "hostname": a["hostname"], "ip": ip, "ip_type": typ, "v6_compressed": comp,
                                "v6_exploded": expl, "v6_uncompressed": unc, "console_state": a["console_state"], "last_seen": a["last_seen"]})
    for r in iph:
        typ = "earlier connection IP" if r["kind"] == "connection" else "NIC IP"
        if r["aid"] in state and r["ip"] and (r["aid"], r["ip"], typ) not in seen:
            seen.add((r["aid"], r["ip"], typ))
            cs, hn, last = state[r["aid"]]
            comp, expl, unc = _ipv6_formats(r["ip"])
            ip_rows.append({"aid": r["aid"], "hostname": hn, "ip": r["ip"], "ip_type": typ, "v6_compressed": comp,
                            "v6_exploded": expl, "v6_uncompressed": unc, "console_state": cs, "last_seen": last})
    summary = [{"k": "Agents", "v": len(agents)}, {"k": "Duplicate hostnames (agents)", "v": sum(1 for r in rows if r["dup_hostname"] == "Yes")},
               {"k": "Duplicate connection IPs (agents)", "v": sum(1 for r in rows if r["dup_conn_ip"] == "Yes")},
               {"k": "Total IP rows", "v": len(ip_rows)}]
    return xlsx_response([("CrowdStrike agents", CS_COLS, rows), ("Agent IPs", CS_IP_COLS, ip_rows),
                          ("Summary", [("k", "Item"), ("v", "Value")], summary)], "crowdstrike_inventory")


# ---------------------------------------------------------------------------------------------------------------------
# Convert one IP column to the CrowdStrike IP format. The operator picks the IP column of an uploaded inventory and gets
# the same file back with that IP normalised the way CrowdStrike stores it (canonical, lower-case, compressed IPv6) plus
# every IPv6 spelling — compressed, fully exploded, and uncompressed-without-leading-zeros — so an inventory that writes
# IPv6 differently can be matched against the CrowdStrike download by eye. Read-only; nothing is stored.
IPV6_COLS = [("conv_value", "IP (from column)"), ("conv_canon", "CrowdStrike form (canonical)"), ("conv_version", "IP version"),
             ("conv_v6_compressed", "IPv6 (compressed)"), ("conv_v6_exploded", "IPv6 (exploded)"),
             ("conv_v6_uncompressed", "IPv6 (uncompressed)")]


def _convert_ip_cell(raw):
    raw = (raw or "").strip()
    if not raw:
        return {"conv_value": "", "conv_canon": "", "conv_version": "", "conv_v6_compressed": "", "conv_v6_exploded": "", "conv_v6_uncompressed": ""}
    canon = db.canon_ip(raw)
    ver = _ip_version(canon)
    comp, expl, unc = _ipv6_formats(canon)
    return {"conv_value": raw, "conv_canon": canon if ver else "", "conv_version": {4: "IPv4", 6: "IPv6"}.get(ver, "not an IP"),
            "conv_v6_compressed": comp, "conv_v6_exploded": expl, "conv_v6_uncompressed": unc}


@router.get("/api/edr-lookup/ipv6-convert")
def ipv6_convert(request: Request):
    """Convert the selected IP column of an uploaded inventory to the CrowdStrike IP format (canonical) and every IPv6
    spelling, so IPv6 written one way can be matched against the CrowdStrike inventory download by eye. Nothing is stored."""
    p = dict(request.query_params)
    if not (p.get("token") or "").strip():
        raise HTTPException(400, "No uploaded file to convert — upload one first")
    if p.get("header_row"):
        p["header_row"] = int(p["header_row"])
    parsed = inventory.parse_upload(p["token"], p.get("sheet"), p.get("header_row"))
    headers = parsed["headers"]
    ip_col = p.get("ip_col") or ""
    if not ip_col or ip_col not in headers:
        raise HTTPException(400, "Pick the IP column to convert")
    ii = headers.index(ip_col)
    rows, n_v6, n_v4, n_bad = [], 0, 0, 0
    for r in parsed["rows"]:
        orig = {f"c{i}": (r[i] if i < len(r) else "") for i in range(len(headers))}
        conv = _convert_ip_cell(str(r[ii]) if ii < len(r) and r[ii] is not None else "")
        if conv["conv_version"] == "IPv6":
            n_v6 += 1
        elif conv["conv_version"] == "IPv4":
            n_v4 += 1
        elif conv["conv_value"]:
            n_bad += 1
        rows.append({**orig, **conv})
    cols = [(f"c{i}", h or f"Column {i + 1}") for i, h in enumerate(headers)] + IPV6_COLS
    summary = [{"k": "File", "v": parsed["filename"]}, {"k": "IP column", "v": ip_col}, {"k": "Rows", "v": len(rows)},
               {"k": "IPv6 addresses", "v": n_v6}, {"k": "IPv4 addresses", "v": n_v4}, {"k": "Blank / not an IP", "v": n_bad + sum(1 for x in rows if not x["conv_value"])},
               {"k": "CrowdStrike form", "v": "canonical: lower-case, zero-compressed IPv6 — the value CrowdStrike stores and the inventory download shows"}]
    base = (parsed["filename"].rsplit(".", 1)[0] or "inventory")[:40]
    return xlsx_response([((parsed["sheet"] or "Converted")[:31], cols, rows),
                          ("Summary", [("k", "Item"), ("v", "Value")], summary)], f"{base}_ip_converted")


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
    """Telco path: keep every row, flag exact (Hostname + O&M IP) duplicates (not removed), then run the matcher."""
    groups = {}
    for r in rows:
        if r["hn"] or r["ip"]:
            groups.setdefault((r["hn"], r["ip"]), []).append(r["row_no"])
    dup = {}  # row_no -> "Yes (rows a, b)" when it shares Hostname+O&M IP with another row
    for members in groups.values():
        if len(members) > 1:
            for rn in members:
                others = [str(m + 1) for m in members if m != rn]
                dup[rn] = "Yes (rows " + ", ".join(others) + ")"
    with db.get_conn() as c:
        idx = build_index(c)
    res = match_inventory([{"row_no": r["row_no"], "hn": r["hn"], "ip": r["ip"]} for r in rows], idx)
    out = [(r["orig"], {**res[r["row_no"]], "duplicate": dup.get(r["row_no"], "No")}) for r in rows]
    meta = {"duplicates": len(dup), "distinct_agents": len({v["matched_aid"] for v in res.values() if v.get("matched_aid")})}
    return parsed, headers, out, [], meta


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


ORDER = ["Online", "Offline", "Inactive", "Removed from console", "Old EDR import", "Already matched (same host)",
         "IP used by another host", "No hostname or O&M IP", "Not found"]


@router.post("/api/edr-lookup/preview")
def lookup_preview(data: dict = Body(...)):
    _, headers, out, _removed, meta = _run(data)
    counts = {}
    for _, res in out:
        counts[res["edr_status"]] = counts.get(res["edr_status"], 0) + 1
    key = lambda col: f"c{headers.index(col)}" if col in headers else None  # noqa: E731
    ki, kh = key(data.get("ip_col")), key(data.get("host_col"))
    return {"rows": len(out), "duplicates": meta.get("duplicates"), "distinct_agents": meta.get("distinct_agents"),
            "counts": [[k, counts[k]] for k in ORDER if k in counts] + [[k, v] for k, v in counts.items() if k not in ORDER],
            "sample": [{"ip": orig.get(ki, "") if ki else "", "hostname": orig.get(kh, "") if kh else "", **res} for orig, res in out[:30]]}


@router.get("/api/edr-lookup/export")
def lookup_export(request: Request):
    p = dict(request.query_params)
    if p.get("header_row"):
        p["header_row"] = int(p["header_row"])
    parsed, headers, out, _removed, meta = _run(p)
    mode = p.get("mode") or "both"
    cols = [(f"c{i}", h or f"Column {i + 1}") for i, h in enumerate(headers)] + (OUT if mode == "both" else OUT_SIMPLE)
    rows = [{**orig, **res} for orig, res in out]
    counts = {}
    for _, res in out:
        counts[res["edr_status"]] = counts.get(res["edr_status"], 0) + 1
    summary = [{"k": "File", "v": parsed["filename"]}, {"k": "Matched by", "v": MODES[mode]},
               {"k": "IP / O&M IP column", "v": p.get("ip_col") or "–"}, {"k": "Hostname column", "v": p.get("host_col") or "–"},
               {"k": "Rows", "v": len(out)}]
    if meta.get("duplicates"):
        summary.append({"k": "Exact-duplicate rows (flagged, kept)", "v": meta["duplicates"]})
    if meta.get("distinct_agents") is not None:
        summary.append({"k": "Distinct CrowdStrike agents matched", "v": meta["distinct_agents"]})
    summary += [{"k": k, "v": v} for k, v in sorted(counts.items(), key=lambda x: -x[1])]
    summary.append({"k": "Matched against", "v": "every CrowdStrike asset: in the console, removed from it, and the old EDR inventory import"})
    sheets = [((parsed["sheet"] or "Lookup")[:31], cols, rows), ("Summary", [("k", "Item"), ("v", "Value")], summary)]
    base = (parsed["filename"].rsplit(".", 1)[0] or "lookup")[:40]
    return xlsx_response(sheets, f"{base}_with_edr")
