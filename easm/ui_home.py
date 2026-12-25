"""Overview "home" API: the Coverage grid, the security-program rings and the emergent-threats banner, in one call.

GET /api/easm/overview/home — read-only. Every figure comes from state the console already keeps:

  coverage   the scan pipeline's tools and sources grouped by what they cover (port discovery, service verification,
             web & TLS, vulnerability checks, passive intel, OSINT, screenshots, deep scan engines, alert delivery,
             remote scanners). Each tool carries one status — ready / fallback / not_set_up / off / needs_key / error /
             offline — taken from the same resolver as the Scan Policies page (server._policy_tool_status), the
             settings switches (<tool>_enabled), the alert-channel state (notify.channel_state) and the registered
             scanners (remote.list_nodes). Tools the pipeline no longer uses ("Removed") are left out.
  program    three ratios with the counts behind them: live hosts proved by an active engine, HTTPS endpoints whose
             certificate is valid (not expired, not self-signed), findings triaged (in progress, risk accepted or false
             positive, or with an owner).
  emergent   open known-exploited (CISA KEV) findings first seen since the latest scans started, grouped by CVE.

Every count is returned with the deep link (#route?filter) of the list that shows exactly those rows.
"""
import math
from datetime import datetime, timezone

from fastapi import APIRouter, Request

from . import db, notify, remote, ui_certweb, ui_exposure, vulnview

router = APIRouter()

_NOT_TELCO = "vuln_id NOT LIKE 'telco-exposure-%'"


def _fk(kind):
    """Not a telecom roll-up row, not a retired version-only row, and of the ?evidence= kind (easm/vulnview.py)."""
    return f"{_NOT_TELCO} AND status<>'{vulnview.RETIRED}' AND {vulnview.evidence_sql(kind, '')}"

# (key, title, icon, one line, [(tool key, label), ...]) — tool keys are server._policy_tool_status keys
CATEGORIES = [
    ("discovery", "Port discovery", "crosshair-simple", "Find open ports across every seed range",
     [("masscan", "masscan"), ("naabu", "naabu"), ("mapcidr", "mapcidr")]),
    ("verify", "Service verification", "seal-check", "Confirm each port and name its service from the banner",
     [("nmap", "nmap (service / version)"), ("dnsx", "dnsx"), ("dig", "dig")]),
    ("web", "Web & TLS", "browsers", "Fingerprint web apps, certificates and TLS settings",
     [("httpx", "httpx"), ("curl", "curl"), ("whatweb", "WhatWeb"), ("wafw00f", "wafw00f"), ("tlsx", "tlsx"),
      ("openssl", "OpenSSL"), ("sslscan", "sslscan"), ("testssl", "testssl.sh"), ("katana", "katana"),
      ("hakrawler", "hakrawler"), ("gospider", "gospider"), ("xnlinkfinder", "xnLinkFinder")]),
    # the version-to-CVE matcher is retired (a version is not a finding, easm/vulnview.py): it is no tool to count here
    ("vulns", "Vulnerability checks", "shield-warning", "Template, web-server and web-app checks",
     [("nuclei", "nuclei"), ("nikto", "nikto"), ("zap", "OWASP ZAP baseline")]),
    ("passive", "Passive intel", "binoculars", "What internet databases already know about your addresses",
     [("internetdb", "InternetDB"), ("crtsh", "crt.sh"), ("rdap", "RDAP / WHOIS"), ("takeover", "Takeover check"),
      ("virustotal", "VirusTotal"), ("alienvault", "AlienVault OTX"), ("abuseipdb", "AbuseIPDB"), ("leakix", "LeakIX"),
      ("urlhaus", "URLhaus")]),
    ("osint", "OSINT", "globe-hemisphere-west", "Sub-domains and names from public sources",
     [("subfinder", "subfinder"), ("assetfinder", "assetfinder"), ("findomain", "Findomain"), ("gau", "gau"),
      ("hackertarget", "HackerTarget"), ("wayback", "Wayback Machine"), ("certspotter", "Cert Spotter"),
      ("anubis", "Anubis"), ("rapiddns", "RapidDNS"), ("urlscan", "urlscan.io"), ("securitytrails", "SecurityTrails"),
      ("chaos", "Chaos")]),
    ("shots", "Screenshots", "camera", "A picture of every web service",
     [("chromium", "Chromium (headless)")]),
    ("deep", "Deep scan engines", "stack", "Authenticated-grade scans for the deep-scan option",
     [("nessus", "Nessus"), ("openvas", "OpenVAS")]),
    ("alerts", "Alert delivery", "bell-ringing", "Where new findings and changes are sent",
     [("webhook", "Webhook"), ("teams", "Microsoft Teams"), ("splunk", "Splunk HEC"), ("jira", "Jira"),
      ("servicenow", "ServiceNow")]),
    ("scanners", "Remote scanners", "hard-drives", "Machines that run scans for this console", []),
]

# the settings switch of a tool, when it is not simply "<key>_enabled"
_SWITCH = {"chromium": "screenshot_enabled", "hackertarget": "osint_hackertarget", "wayback": "osint_wayback",
           "certspotter": "osint_certspotter", "anubis": "osint_anubis", "rapiddns": "osint_rapiddns",
           "nessus": None, "openvas": None, "curl": None, "openssl": None, "dig": None, "assetfinder": None,
           "hakrawler": None, "internetdb": None, "crtsh": None, "rdap": None, "virustotal": None,
           "alienvault": None, "abuseipdb": None, "leakix": None, "urlhaus": None, "urlscan": None,
           "securitytrails": None, "chaos": None, "masscan": None, "naabu": None, "xnlinkfinder": "xnlinkfinder_enabled"}

CHIP = {"ready": "Ready", "fallback": "Fallback", "not_set_up": "Not set up", "off": "Off", "needs_key": "Needs key",
        "error": "Error", "offline": "Offline"}
_COUNTS_READY = ("ready", "fallback")


def _int(v):
    return int(v or 0)


def _q(route, **kw):
    qs = "&".join(f"{k}={v}" for k, v in kw.items() if v not in (None, ""))
    return f"#{route}" + (f"?{qs}" if qs else "")


def _server():
    from . import server   # late import: server includes this router
    return server


def _status(key, st, s):
    """One chip status for a _policy_tool_status entry, or None when the pipeline no longer uses the tool."""
    if st is None:
        return None, ""
    label, note = st.get("label") or "", st.get("note") or ""
    if label == "Removed":
        return None, ""
    sw = _SWITCH.get(key, f"{key}_enabled")
    if sw and str(s.get(sw, "1")) == "0":
        return "off", "switched off in Settings"
    state = st.get("state")
    if label == "Test failed":
        return "error", note
    if label == "Needs API key":
        return "needs_key", note
    if label in ("Scanner offline", "Waiting for a scanner"):
        return "offline", note
    if state == "ok":
        return ("fallback" if "runs instead" in note else "ready"), note
    if state == "fail":
        return "not_set_up", note
    return "offline", note


def _item(key, label, status, note, href):
    return {"key": key, "label": label, "status": status, "chip": CHIP[status], "note": note, "href": href}


def _alert_items(s):
    out = []
    for name, label in (("webhook", "Webhook"), ("teams", "Microsoft Teams"), ("splunk", "Splunk HEC")):
        st = notify.channel_state(s, name)
        status = {"ready": "ready", "off": "off"}.get(st, "not_set_up")
        out.append(_item(name, label, status, "" if status == "ready" else
                         ("configured, switched off" if status == "off" else "no URL set on Connectors"), "#connectors"))
    for name, label in (("jira", "Jira"), ("servicenow", "ServiceNow")):
        url = str(s.get(f"{name}_url") or "").strip()
        on = str(s.get(f"{name}_enabled") or "0") == "1"
        status = "ready" if url and on else ("off" if url else "not_set_up")
        out.append(_item(name, label, status, "" if status == "ready" else
                         ("configured, switched off" if status == "off" else "ticketing not configured"), "#connectors"))
    return out


def _scanner_items(remote_only):
    out = []
    if not remote_only:
        out.append(_item("local", "This console", "ready", "scans run on this server", "#scanners"))
    for n in remote.list_nodes():
        out.append(_item(f"node-{n.get('id')}", str(n.get("name") or "scanner"), "ready" if n.get("online") else "offline",
                         "" if n.get("online") else "registered, not connected now", "#scanners"))
    if len(out) == (0 if remote_only else 1):
        out.append(_item("add", "Remote scanner", "not_set_up", "run scans from a machine you control", "#scanners"))
    return out


def coverage():
    srv = _server()
    s = db.get_settings()
    ts = srv._policy_tool_status(s)
    remote_only = bool((ts.get("_runner") or {}).get("remote_only"))
    cats = []
    for key, title, icon, desc, tools in CATEGORIES:
        if key == "alerts":
            items = _alert_items(s)
        elif key == "scanners":
            items = _scanner_items(remote_only)
        else:
            items = []
            for tkey, label in tools:
                status, note = _status(tkey, ts.get(tkey), s)
                if status:
                    items.append(_item(tkey, label, status, note, "#connectors"))
        ready = sum(1 for i in items if i["status"] in _COUNTS_READY)
        missing = [i["label"] for i in items if i["status"] not in _COUNTS_READY]
        cats.append({"key": key, "title": title, "icon": icon, "desc": desc, "items": items, "ready": ready,
                     "total": len(items), "missing": missing,
                     "href": "#scanners" if key == "scanners" else "#connectors"})
    return {"categories": cats, "ready": sum(1 for c in cats if c["ready"]), "total": len(cats),
            "tools_ready": sum(c["ready"] for c in cats), "tools_total": sum(c["total"] for c in cats),
            "remote_only": remote_only}


def _pct(n, d):
    return round(100 * n / d) if d else None


def program(c, kind=vulnview.DEFAULT_KIND):
    srv = _server()
    up = _int(c.execute("SELECT COUNT(*) FROM hosts WHERE up=1").fetchone()[0])
    ev = srv._evidence_rollup().get("hosts") or {}
    active = min(up, _int(ev.get("active")))
    certs, _g, _i = ui_certweb._load_certs()
    expired = sum(1 for x in certs if x["bucket"] == "expired")
    selfs = sum(1 for x in certs if x["self_signed"] and x["bucket"] != "expired")
    valid = len(certs) - expired - selfs
    has_wf = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding_workflow'").fetchone()
    wf = ("OR id IN (SELECT vid FROM finding_workflow WHERE COALESCE(assignee,'')<>'' OR resolution IN "
          "('accepted_risk','false_positive'))") if has_wf else ""
    # unresolved = open / in progress / accepted; retired rows (version-only CVE guesses) and fixed ones are not
    # findings any more — counting them made "671 untriaged" next to a list of 495 open findings
    f = c.execute(f"""SELECT COUNT(*), SUM(CASE WHEN status IN ('accepted','in-progress') {wf} THEN 1 ELSE 0 END),
                             SUM(status='open')
                      FROM vulns WHERE status IN ('open','in-progress','accepted') AND {_fk(kind)}""").fetchone()
    ftot, ftri = _int(f[0]), _int(f[1])
    return {
        # the ring counts hosts, so its links open host lists (they opened service lists: 16 hosts → 113 services)
        "hosts_verified": {"pct": _pct(active, up), "n": active, "of": up, "rest": up - active,
                           "href": _q("qips", verified=1), "rest_href": _q("qips", verified=0),
                           "title": "Live hosts verified by an active scan",
                           "detail": f"{active:,} of {up:,} live hosts have a port an engine we ran measured"},
        "certs_valid": {"pct": _pct(valid, len(certs)), "n": valid, "of": len(certs), "expired": expired,
                        "self_signed": selfs, "href": "#certificates",
                        "expired_href": _q("certificates", bucket="expired"),
                        # self-signed and not expired (expired ones are counted, and linked, as expired)
                        "self_href": _q("certificates", self_signed=1, bucket="d7|d30|d90|later|unknown"),
                        "title": "HTTPS with a valid certificate",
                        "detail": f"{valid:,} of {len(certs):,} TLS endpoints · {expired:,} expired · {selfs:,} self-signed"},
        "findings_triaged": {"pct": _pct(ftri, ftot), "n": ftri, "of": ftot, "untriaged": ftot - ftri,
                             "href": _q("vulns", status="in-progress|accepted", evidence=kind),
                             "rest_href": _q("vulns", status="open", evidence=kind),
                             "title": "Findings triaged",
                             "detail": f"{ftri:,} of {ftot:,} unresolved findings are owned, in progress or accepted"},
    }


def emergent(c, kind=vulnview.DEFAULT_KIND):
    """Open KEV findings first seen since the latest scans started (the scans the Overview's 'since last scan' uses)."""
    ids = ui_exposure._latest_scans(c, None)
    out = {"n": 0, "findings": 0, "hosts": 0, "items": [], "since": None, "href": ""}
    if not ids:
        return out
    qm = ",".join("?" * len(ids))
    cut = c.execute(f"SELECT MIN(started_at) FROM scans WHERE id IN ({qm})", ids).fetchone()[0]
    # with no earlier scan there is nothing to be "new since": every finding is from the first scan
    if not cut or not c.execute(f"SELECT 1 FROM scans WHERE {ui_exposure._ENDED} AND id NOT IN ({qm}) LIMIT 1",
                                ids).fetchone():
        return out
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(str(cut).replace("Z", "+00:00"))).total_seconds()
    except ValueError:
        age = 86400
    days = max(1, math.ceil(age / 86400))
    # the list links filter on whole days (?first_days=N, the newest N days, which take in the whole scan window): each CVE
    # row opens its own new KEV findings, not every KEV finding of that CVE (it used to open 53 rows for a "6 hosts" row)
    rows = [dict(r) for r in c.execute(
        f"""SELECT vuln_id, MAX(name) name,
                   CASE MIN(CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END)
                        WHEN 0 THEN 'critical' WHEN 1 THEN 'high' WHEN 2 THEN 'medium' WHEN 3 THEN 'low' ELSE 'info' END severity, COUNT(*) n, COUNT(DISTINCT ip) hosts,
                   MIN(first_seen) first_seen, MAX(epss) epss
            FROM vulns WHERE {vulnview.open_sql('')} AND kev=1 AND first_seen>=? AND {_fk(kind)}
            GROUP BY vuln_id ORDER BY hosts DESC, n DESC, vuln_id LIMIT 50""", (cut,))]
    tot = c.execute(f"""SELECT COUNT(*), COUNT(DISTINCT ip), COUNT(DISTINCT vuln_id) FROM vulns
                        WHERE {vulnview.open_sql('')} AND kev=1 AND first_seen>=? AND {_fk(kind)}""", (cut,)).fetchone()
    for r in rows:
        r["href"] = _q("vulns", cve_id=r["vuln_id"], kev=1, evidence=kind, first_days=days) if str(r["vuln_id"]).upper().startswith("CVE-") \
            else _q("vulns", q=r["vuln_id"], kev=1, evidence=kind, first_days=days)
    out.update(n=_int(tot[2]), findings=_int(tot[0]), hosts=_int(tot[1]), items=rows[:6], since=cut, days=days,
               href=_q("vulns", kev=1, evidence=kind, first_days=days))
    return out


def build(kind=vulnview.DEFAULT_KIND):
    c = db.get_conn()
    return {"generated_at": db.iso(), "coverage": coverage(), "program": program(c, kind), "emergent": emergent(c, kind),
            "evidence_kind": kind, "findings_totals": vulnview.totals("v.vuln_id NOT LIKE 'telco-exposure-%'")}


@router.get("/api/easm/overview/home")
def overview_home(request: Request):
    """?evidence=active (default) | passive | all: which findings the triage and emergent-threat numbers count."""
    return build(vulnview.kind(dict(request.query_params)))
