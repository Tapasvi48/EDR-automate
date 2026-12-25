"""Asset page (read-only): everything the full-page view of one IP needs that GET /api/easm/host/{ip} does not
already carry, in one call.

GET /api/easm/host/{ip}/detail
    hostnames     every name this address answers to: the host row, DNS A/AAAA records, sub-domains that resolve
                  here and certificate names seen on it
    certificates  one record per TLS endpoint (ports.tls, web.tls where the port has none), parsed by the same
                  ui_certweb.cert_from the Certificates page uses, with the number of other hosts serving it
    related       hosts sharing a certificate (same serial), the same /24, the same ASN and the same seed: a count
                  and the riskiest few of each
    history       a logbook: the change feed for this address plus what the stored rows prove (host, port, finding
                  and web service first seen, ports last seen before they closed, certificate expiry, scans)
    commands      the scan artifacts (exact commands) that targeted this address or a range holding it
    counts        tab badges

The page still loads /host/{ip} for identity, ports, findings and web rows (evidence annotations live there); this
endpoint adds the cross-host views, which are aggregated in SQL against indexes so it stays fast on a large surface.
Nothing here writes to the database."""
import ipaddress
import json

from fastapi import APIRouter, HTTPException

from . import db
from .ui_certweb import cert_from

router = APIRouter()

_SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_HISTORY_MAX = 400
_COMMANDS_MAX = 300
_RELATED_SAMPLE = 8


def _jload(raw, default=None):
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def _ts(iso):
    """Sortable key for an ISO time (missing times sort last)."""
    return str(iso or "")


def _supernets(ip):
    """Every CIDR string (canonical network/prefix) that holds this address, so a range command recorded as
    "198.18.4.0/22" is found with an indexed IN (...) instead of a scan over every artifact."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return []
    top = 32 if a.version == 4 else 128
    low = 8 if a.version == 4 else 16
    return [str(ipaddress.ip_network(f"{ip}/{p}", strict=False)) for p in range(low, top + 1)]


def _hosts_brief(where, params, exclude, limit=_RELATED_SAMPLE):
    """Count and the riskiest few hosts matching a WHERE clause (the address itself left out)."""
    n = db.one(f"SELECT COUNT(*) n FROM hosts WHERE {where} AND ip<>?", (*params, exclude))["n"]
    rows = db.rows(f"""SELECT ip, hostname, risk, open_ports, last_seen FROM hosts WHERE {where} AND ip<>?
                       ORDER BY risk DESC, ip_num LIMIT ?""", (*params, exclude, limit)) if n else []
    return n, rows


def _certificates(ip, ports, web):
    certs, seen = [], set()
    for p in ports:
        c = cert_from(p.get("tls"), ip, p["port"])
        if c:
            c.update(source="port", transport=p.get("proto") or "tcp", service=p.get("service") or "", state=p.get("state") or "",
                     first_seen=p.get("first_seen"), last_seen=p.get("last_seen"))
            certs.append(c)
            seen.add(p["port"])
    for w in web:
        if w["port"] in seen:
            continue
        c = cert_from(w.get("tls"), ip, w["port"])
        if c:
            c.update(source="web", transport="tcp", service=w.get("scheme") or "https", state="open",
                     first_seen=w.get("first_seen"), last_seen=w.get("last_seen"))
            certs.append(c)
    return certs


def _shared_cert_hosts(ip, certs):
    """Other endpoints serving a certificate with the same serial (a certificate deployed on several hosts)."""
    serials = sorted({c["serial"] for c in certs if c.get("serial") and c["serial"] != "—"})
    if not serials:
        return []
    marks = ",".join("?" * len(serials))
    hits = db.rows(f"""SELECT x.ip, x.port, x.serial, h.hostname, h.risk FROM (
                         SELECT ip, port, json_extract(tls, '$.serial') serial FROM ports
                          WHERE tls IS NOT NULL AND tls<>'' AND json_valid(tls) AND ip<>?
                         UNION
                         SELECT ip, port, json_extract(tls, '$.serial') serial FROM web
                          WHERE tls IS NOT NULL AND tls<>'' AND json_valid(tls) AND ip<>?) x
                       LEFT JOIN hosts h ON h.ip=x.ip
                       WHERE x.serial IN ({marks})
                       ORDER BY COALESCE(h.risk,0) DESC, x.ip, x.port""", (ip, ip, *serials))
    groups = {}
    for r in hits:
        g = groups.setdefault(str(r["serial"]), {})
        g.setdefault(r["ip"], {"ip": r["ip"], "hostname": r.get("hostname") or "", "risk": r.get("risk") or 0, "ports": []})
        if r["port"] not in g[r["ip"]]["ports"]:
            g[r["ip"]]["ports"].append(r["port"])
    out = []
    for c in certs:
        s = c.get("serial")
        if not s or s == "—" or s not in groups or any(o["serial"] == s for o in out):
            continue
        hosts = list(groups[s].values())
        out.append({"serial": s, "cn": c.get("cn"), "issuer": c.get("issuer"), "count": len(hosts), "hosts": hosts[:_RELATED_SAMPLE]})
    for c in certs:
        c["shared"] = len(groups.get(str(c.get("serial")), {}))
    return out


def _related(ip, h, certs):
    rel = {"certificate": _shared_cert_hosts(ip, certs)}
    # same /24 (or /64 for IPv6): ip_num is indexed for IPv4, IPv6 falls back to the prefix text
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        a = None
    if a is not None and a.version == 4 and h.get("ip_num") is not None:
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
        lo, hi = int(net.network_address), int(net.broadcast_address)
        n, rows = _hosts_brief("ip_num BETWEEN ? AND ?", (lo, hi), ip)
        rel["subnet"] = {"cidr": str(net), "count": n, "hosts": rows}
    elif a is not None and a.version == 6:
        net = ipaddress.ip_network(f"{ip}/64", strict=False)
        prefix = ":".join(a.exploded.split(":")[:4])
        rows_all = [r for r in db.rows("SELECT ip, hostname, risk, open_ports, last_seen FROM hosts WHERE ip LIKE '%:%' AND ip<>?", (ip,))
                    if _v6_prefix(r["ip"]) == prefix]
        rows_all.sort(key=lambda r: -(r.get("risk") or 0))
        rel["subnet"] = {"cidr": str(net), "count": len(rows_all), "hosts": rows_all[:_RELATED_SAMPLE]}
    else:
        rel["subnet"] = {"cidr": "", "count": 0, "hosts": []}
    if h.get("asn"):
        n, rows = _hosts_brief("asn=?", (h["asn"],), ip)
        rel["asn"] = {"asn": h["asn"], "holder": h.get("asn_holder") or h.get("org") or "", "count": n, "hosts": rows}
    else:
        rel["asn"] = {"asn": "", "holder": "", "count": 0, "hosts": []}
    if h.get("target_id"):
        t = db.one("SELECT id, label, value FROM targets WHERE id=?", (h["target_id"],)) or {"id": h["target_id"], "label": "", "value": ""}
        n, rows = _hosts_brief("target_id=?", (h["target_id"],), ip)
        rel["seed"] = {"id": t["id"], "label": t.get("label") or "", "value": t.get("value") or "", "count": n, "hosts": rows}
    else:
        rel["seed"] = {"id": None, "label": "", "value": "", "count": 0, "hosts": []}
    return rel


def _v6_prefix(s):
    try:
        return ":".join(ipaddress.ip_address(s).exploded.split(":")[:4])
    except ValueError:
        return ""


def _hostnames(ip, h, certs):
    names = []

    def add(n, src):
        n = str(n or "").strip().rstrip(".").lower()
        if n and n != ip and not any(x["name"] == n for x in names):
            names.append({"name": n, "source": src})

    add(h.get("hostname"), "Reverse DNS / scan")
    for r in db.rows("SELECT DISTINCT host FROM dns_records WHERE value=? AND type IN ('A','AAAA') LIMIT 50", (ip,)):
        add(r["host"], "DNS record")
    for r in db.rows("SELECT host, ips FROM subdomains WHERE ips LIKE ? LIMIT 200", (f"%{ip}%",)):
        ips = _jload(r.get("ips"), None)
        lst = ips if isinstance(ips, list) else str(r.get("ips") or "").replace(";", ",").split(",")
        if ip in [str(x).strip() for x in lst]:
            add(r["host"], "Sub-domain")
    for c in certs:
        if c.get("cn") and not str(c["cn"]).startswith("CN=") and "*" not in str(c["cn"]):
            add(c["cn"], "Certificate name")
    return names[:40]


def _history(ip, h, ports, vulns, web, certs, scans):
    ev = []
    changes = db.rows("SELECT id, at, port, kind, severity, detail, scan_id, acknowledged FROM changes WHERE ip=? ORDER BY id DESC LIMIT ?",
                      (ip, _HISTORY_MAX))
    have = set()
    for c in changes:
        k = str(c.get("kind") or "").lower().replace("-", "_")
        have.add((k, c.get("port")))
        ev.append({"at": c["at"], "kind": k or "change", "source": "change", "id": c["id"], "port": c.get("port"),
                   "severity": c.get("severity") or "", "detail": c.get("detail") or "", "scan_id": c.get("scan_id"),
                   "acknowledged": bool(c.get("acknowledged"))})
    has_new_host = any(k == "new_host" for k, _ in have)
    if h.get("first_seen") and not has_new_host:
        ev.append({"at": h["first_seen"], "kind": "new_host", "source": "observed", "port": None, "severity": "",
                   "detail": f"First seen{(' as ' + h['hostname']) if h.get('hostname') else ''}"})
    for p in ports:
        label = f"{p['port']}/{p.get('proto') or 'tcp'}"
        svc = " ".join(x for x in (p.get("service"), p.get("product"), p.get("version")) if x)
        if p.get("first_seen") and ("new_port", p["port"]) not in have and ("port_open", p["port"]) not in have:
            ev.append({"at": p["first_seen"], "kind": "new_port", "source": "observed", "port": p["port"], "severity": "",
                       "detail": f"{label} {svc}".strip(), "state": p.get("state")})
        if p.get("state") == "closed" and p.get("last_seen") and ("port_closed", p["port"]) not in have and ("closed_port", p["port"]) not in have:
            ev.append({"at": p["last_seen"], "kind": "port_closed", "source": "observed", "port": p["port"], "severity": "",
                       "detail": f"{label} last answered here"})
    vkeys = {(k, port) for k, port in have if k in ("new_vuln", "vuln", "vuln_confirmed")}
    for v in vulns:
        if v.get("first_seen") and ("new_vuln", v.get("port")) not in vkeys:
            ev.append({"at": v["first_seen"], "kind": "new_vuln", "source": "observed", "port": v.get("port"),
                       "severity": v.get("severity") or "", "detail": f"{v.get('vuln_id') or ''} {v.get('name') or ''}".strip(),
                       "vuln": v.get("id")})
        if v.get("status") == "fixed" and v.get("last_seen"):
            ev.append({"at": v["last_seen"], "kind": "vuln_fixed", "source": "observed", "port": v.get("port"),
                       "severity": v.get("severity") or "", "detail": f"{v.get('vuln_id') or ''} last seen before it was marked fixed".strip(),
                       "vuln": v.get("id")})
    for w in web:
        if w.get("first_seen"):
            ev.append({"at": w["first_seen"], "kind": "web_new", "source": "observed", "port": w["port"], "severity": "",
                       "detail": f"{w.get('scheme') or 'http'}://{ip}:{w['port']} {('· ' + w['title']) if w.get('title') else ''}".strip()})
    for c in certs:
        exp = c.get("expires")
        if exp and c.get("days") is not None:
            ev.append({"at": exp, "kind": "cert_expiring", "source": "observed", "port": c["port"],
                       "severity": "high" if c["days"] < 7 else "medium" if c["days"] < 30 else "",
                       "detail": f"{c.get('cn')} {'expired' if c['days'] < 0 else 'expires'} ({c.get('issuer')})",
                       "future": c["days"] >= 0})
    for s in scans:
        at = s.get("finished_at") or s.get("started_at")
        if at:
            ev.append({"at": at, "kind": "scan", "source": "scan", "scan_id": s["id"], "port": None, "severity": "",
                       "detail": f"{(s.get('kind') or 'scan').title()} scan #{s['id']} {s.get('status') or ''}".strip(),
                       "tool": s.get("tool") or ""})
    ev.sort(key=lambda e: _ts(e["at"]), reverse=True)
    return ev[:_HISTORY_MAX]


def _commands(ip, hostnames):
    keys = [ip, *_supernets(ip)[:-1], *[n["name"] for n in hostnames[:10]]]
    marks = ",".join("?" * len(keys))
    rows = db.rows(f"""SELECT id, scan_id, job_id, ip, phase, tool, substr(command, 1, 600) command, exit_code, duration_ms,
                              bytes_out, timed_out, cancelled, created_at
                         FROM scan_artifacts WHERE ip IN ({marks}) ORDER BY id DESC LIMIT ?""", (*keys, _COMMANDS_MAX))
    total = db.one(f"SELECT COUNT(*) n FROM scan_artifacts WHERE ip IN ({marks})", tuple(keys))["n"]
    for r in rows:
        r["scope"] = "host" if r["ip"] == ip or r["ip"] in {n["name"] for n in hostnames} else "range"
    scans = {}
    for r in rows:
        if r.get("scan_id") is not None:
            scans.setdefault(r["scan_id"], 0)
            scans[r["scan_id"]] += 1
    return {"total": total, "rows": rows, "scans": [{"scan_id": k, "count": v} for k, v in sorted(scans.items(), reverse=True)]}


def _scans_for(ip, h, ports, vulns, web, commands_scan_ids):
    ids = {h.get("last_scan_id")}
    for coll in (ports, vulns, web):
        ids.update(r.get("last_scan_id") for r in coll)
    ids.update(commands_scan_ids)
    ids = sorted({int(i) for i in ids if i is not None and str(i).lstrip("-").isdigit()}, reverse=True)[:40]
    if not ids:
        return []
    return db.rows(f"SELECT id, kind, status, tool, started_at, finished_at FROM scans WHERE id IN ({','.join('?' * len(ids))}) ORDER BY id DESC", tuple(ids))


@router.get("/api/easm/host/{ip}/detail")
def host_detail_extra(ip: str, evidence: str = "active"):
    """Asset page extras. counts.vulns_open / by_severity / kev count the open findings of ?evidence=active (default)
    | passive | all (easm/vulnview.py); vulns_open_active / vulns_open_all are always given. History lists every
    finding except retired version-only CVEs."""
    from . import vulnview
    kind = vulnview.kind({"evidence": evidence})
    h = db.one("SELECT ip, ip_num, target_id, hostname, asn, asn_holder, org, first_seen, last_seen, last_scan_id FROM hosts WHERE ip=?", (ip,))
    if not h:
        raise HTTPException(404, "Unknown host")
    ports = db.rows("SELECT port, proto, service, product, version, state, tls, risk, first_seen, last_seen, last_scan_id FROM ports WHERE ip=? ORDER BY port", (ip,))
    vulns = db.rows(f"""SELECT id, port, vuln_id, name, severity, status, kev, first_seen, last_seen, last_scan_id, source, confidence
                       FROM vulns WHERE ip=? AND vuln_id NOT LIKE 'telco-exposure-%' AND status<>'{vulnview.RETIRED}'""", (ip,))
    web = db.rows("SELECT port, scheme, title, tls, first_seen, last_seen, last_scan_id FROM web WHERE ip=? ORDER BY port", (ip,))
    certs = _certificates(ip, ports, web)
    related = _related(ip, h, certs)
    hostnames = _hostnames(ip, h, certs)
    commands = _commands(ip, hostnames)
    scans = _scans_for(ip, h, ports, vulns, web, [s["scan_id"] for s in commands["scans"]])
    history = _history(ip, h, ports, vulns, web, certs, scans)
    open_all = [v for v in vulns if vulnview.is_open(v)]
    open_act = [v for v in open_all if vulnview.is_active(v)]
    open_v = {"active": open_act, "all": open_all, "passive": [v for v in open_all if not vulnview.is_active(v)]}[kind]
    counts = {
        "services": sum(1 for p in ports if p.get("state") == "open"),
        "ports": len(ports),
        "vulns": len(vulns),
        "vulns_open": len(open_v), "vulns_open_active": len(open_act), "vulns_open_all": len(open_all),
        "evidence_kind": kind,
        "by_severity": {s: sum(1 for v in open_v if v.get("severity") == s) for s in _SEV_ORDER},
        "kev": sum(1 for v in open_v if v.get("kev")),
        "certificates": len(certs),
        "web": len(web),
        "history": len(history),
        "related": sum(g["count"] for g in related["certificate"]) + related["subnet"]["count"]
                   + related["asn"]["count"] + related["seed"]["count"],
        "commands": commands["total"],
    }
    for c in certs:
        c.pop("issuer_raw", None)
    return {"ip": ip, "hostnames": hostnames, "certificates": certs, "related": related, "history": history,
            "commands": commands, "scans": scans, "counts": counts}
