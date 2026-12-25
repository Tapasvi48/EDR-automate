"""Asset side panel and relationship graph (read-only).

GET /api/easm/host/{ip}/sources
    The asset as each engine reported it, for the slide-over panel: one entry per source (scan engine, passive
    database, registry lookup, attribution, the seed) with the properties that source holds about this address and
    when it last said so, plus a "general" list of correlated properties where every value names the sources that
    reported it (value, source, time). Sources come from the stored rows themselves: ports.source, web.source,
    vulns.source, threat_intel, hosts.whois, the attribution columns, sub-domain sources and the scan artifacts
    (exact commands) that targeted the address.

GET /api/easm/graph/{ip}?depth=1|2
    The asset's neighbourhood as typed nodes and labelled edges: open services, certificates, host names, the ASN,
    the netblock, the seed and open findings (depth 1); depth 2 adds the other hosts that share a certificate, a host
    name or the /24, so a certificate deployed on several machines shows up as a hub. Capped so the canvas stays
    readable on a large surface. (GET /api/easm/graph without an address is the org-wide discovery map in server.py.)

Nothing here writes to the database. Every query is indexed on ip (or on a small IN list), so a call costs the same on
a 2,000-host surface as on a 20-host one."""
import ipaddress
import json

from fastapi import APIRouter, HTTPException, Query, Request

from . import db, evidence, vulnview
from .ui_assetpage import _supernets
from .ui_certweb import cert_from

router = APIRouter()

# source id -> (label, kind, what it does). kind: active (we sent packets), discovery (bare SYN-ACK), passive
# (third-party database), registry (RIR / BGP), derived (computed by the console), operator (typed by a person).
SOURCES = {
    "masscan": ("Masscan", "discovery", "Port discovery: a SYN-ACK on the port, nothing more"),
    "naabu": ("Naabu", "discovery", "Port discovery"),
    "nmap": ("Nmap", "active", "Service, version and OS detection, NSE scripts"),
    "curl": ("curl", "active", "HTTP request: status, title, server header, redirects"),
    "httpx": ("httpx", "active", "HTTP probe"),
    "whatweb": ("WhatWeb", "active", "Web technology fingerprint"),
    "openssl": ("OpenSSL", "active", "TLS handshake and certificate"),
    "tlsx": ("tlsx", "active", "TLS handshake and certificate"),
    "sslscan": ("sslscan", "active", "TLS protocol and cipher checks"),
    "testssl": ("testssl.sh", "active", "TLS protocol and cipher checks"),
    "nuclei": ("Nuclei", "active", "Template checks (callbacks disabled)"),
    "zap": ("OWASP ZAP", "active", "Web application baseline scan"),
    "nikto": ("Nikto", "active", "Web server checks"),
    "hakrawler": ("hakrawler", "active", "Web crawl"),
    "katana": ("Katana", "active", "Web crawl"),
    "chromium": ("Chromium", "active", "Page screenshot"),
    "snapshot": ("Page snapshot", "active", "Saved copy of the page"),
    "dig": ("dig", "active", "DNS lookups (reverse and forward)"),
    "nessus": ("Tenable Nessus", "active", "Authenticated vulnerability scan"),
    "openvas": ("OpenVAS", "active", "Authenticated vulnerability scan"),
    "internetdb": ("Shodan InternetDB", "passive", "Third-party port and CVE database"),
    "shodan": ("Shodan", "passive", "Third-party port database"),
    "censys": ("Censys", "passive", "Third-party host database"),
    "virustotal": ("VirusTotal", "passive", "Reputation verdicts"),
    "abuseipdb": ("AbuseIPDB", "passive", "Abuse reports"),
    "findomain": ("Findomain", "passive", "Sub-domain enumeration"),
    "assetfinder": ("assetfinder", "passive", "Sub-domain enumeration"),
    "subfinder": ("Subfinder", "passive", "Sub-domain enumeration"),
    "crtsh": ("crt.sh", "passive", "Certificate transparency"),
    "rdap": ("RDAP / whois", "registry", "Registry record for the address block"),
    "bgp": ("BGP routing", "registry", "Announced prefix and origin AS"),
    "identity": ("ASN / owner lookup", "registry", "Who holds the address (stored identity)"),
    "attribution": ("Attribution", "derived", "Why the asset belongs to the organisation"),
    "seed": ("Seed", "operator", "The discovery seed this address came from"),
}
_KIND_ORDER = {"active": 0, "discovery": 1, "passive": 2, "registry": 3, "derived": 4, "operator": 5}
_TLS_TOOLS = ("openssl", "sslscan", "tlsx", "testssl")
_WEB_TOOLS = ("curl", "httpx", "whatweb")
_SEV = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _jload(raw, default=None):
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def _engine(tok):
    """Engine id for a source token: the transport / script suffix is not a second engine ("nmap-udp",
    "nmap-vulners" are Nmap), but an unknown hyphenated token keeps its full name."""
    t = str(tok or "").strip().lower()
    if t in ("crt.sh",):
        return "crtsh"
    base = t.split("-", 1)[0]
    return base if base in SOURCES or base in evidence.ACTIVE or base in evidence.PASSIVE else t


def _meta(sid):
    if sid in SOURCES:
        lab, kind, what = SOURCES[sid]
    else:
        kind = "active" if sid in evidence.ACTIVE else "passive" if sid in evidence.PASSIVE else "derived"
        lab, what = sid, ""
    return lab, kind, what


def _later(a, b):
    return a if str(a or "") >= str(b or "") else b


def _earlier(a, b):
    if not a:
        return b
    if not b:
        return a
    return a if str(a) <= str(b) else b


class _Collector:
    """Per-source property lists plus the correlated (general) view, built in one pass over the stored rows."""

    def __init__(self):
        self.src = {}       # sid -> {"props": {key: prop}, "first": iso, "last": iso}
        self.gen = {}       # key -> {"label", "info", "values": [..], "sources": [{source, value, at}]}
        self.gen_order = []

    def _s(self, sid):
        return self.src.setdefault(sid, {"props": {}, "order": [], "first": None, "last": None})

    def touch(self, sid, first=None, last=None):
        s = self._s(sid)
        s["first"] = _earlier(s["first"], first or last)
        s["last"] = _later(s["last"], last or first)

    def put(self, sid, key, label, value, at=None, info="", general=True, first=None):
        """Record that source `sid` reports `value` for property `key` (a list property gains the value)."""
        if value is None or value == "" or value == []:
            return
        self.touch(sid, first, at)
        s = self._s(sid)
        p = s["props"].get(key)
        vals = value if isinstance(value, list) else [value]
        vals = [str(v) for v in vals if v is not None and str(v).strip()]
        if not vals:
            return
        if p is None:
            p = s["props"][key] = {"key": key, "label": label, "info": info, "values": [], "at": at}
            s["order"].append(key)
        for v in vals:
            if v not in p["values"]:
                p["values"].append(v)
        p["at"] = _later(p["at"], at)
        if general:
            g = self.gen.get(key)
            if g is None:
                g = self.gen[key] = {"key": key, "label": label, "info": info, "values": [], "sources": []}
                self.gen_order.append(key)
            for v in vals:
                if v not in g["values"]:
                    g["values"].append(v)
                hit = next((x for x in g["sources"] if x["source"] == sid and x["value"] == v), None)
                if hit:
                    hit["at"] = _later(hit["at"], at)
                else:
                    g["sources"].append({"source": sid, "value": v, "at": at})

    def general_only(self, key, label, value, info=""):
        """A correlated property no engine owns (risk, first / last seen): shown in General without source icons."""
        if value is None or value == "":
            return
        if key not in self.gen:
            self.gen[key] = {"key": key, "label": label, "info": info, "values": [str(value)], "sources": []}
            self.gen_order.append(key)


def _port_label(p):
    return f"{p['port']}/{p.get('proto') or 'tcp'}"


def _svc_text(p):
    prod = " ".join(x for x in (p.get("product"), p.get("version")) if x)
    svc = p.get("service") or ""
    return f"{_port_label(p)} {svc}{(' · ' + prod) if prod else ''}".strip()


def _host_names(ip, h):
    """[(name, source_id, first, last)] — the host row, sub-domains that resolve here, DNS records."""
    out = []
    if h.get("hostname"):
        out.append((h["hostname"].strip().rstrip(".").lower(), None, h.get("first_seen"), h.get("last_seen")))
    for r in db.rows("SELECT host, ips, source, first_seen, last_seen FROM subdomains WHERE ips LIKE ? LIMIT 200", (f"%{ip}%",)):
        ips = _jload(r.get("ips"), None)
        lst = ips if isinstance(ips, list) else str(r.get("ips") or "").replace(";", ",").split(",")
        if ip in [str(x).strip() for x in lst]:
            for tok in evidence.tokens(r.get("source")) or ["passive"]:
                out.append((r["host"].lower(), _engine(tok), r.get("first_seen"), r.get("last_seen")))
    for r in db.rows("SELECT host, first_seen, last_seen FROM dns_records WHERE value=? AND type IN ('A','AAAA') LIMIT 50", (ip,)):
        out.append((r["host"].lower(), "dig", r.get("first_seen"), r.get("last_seen")))
    return out


def _artifact_keys(ip, h):
    names = [h["hostname"]] if h.get("hostname") else []
    return [ip, *_supernets(ip)[:-1], *names]


def _commands_by_tool(ip, h):
    keys = _artifact_keys(ip, h)
    marks = ",".join("?" * len(keys))
    rows = db.rows(f"""SELECT tool, COUNT(*) n, MAX(created_at) last_at, MIN(created_at) first_at,
                              SUM(CASE WHEN ip=? THEN 1 ELSE 0 END) host_n, MAX(id) last_id
                         FROM scan_artifacts WHERE ip IN ({marks}) GROUP BY tool""", (ip, *keys))
    ids = [r["last_id"] for r in rows if r.get("last_id")]
    last = {}
    if ids:
        for r in db.rows(f"SELECT id, exit_code, timed_out, substr(command, 1, 300) command, scan_id FROM scan_artifacts WHERE id IN ({','.join('?' * len(ids))})", tuple(ids)):
            last[r["id"]] = r
    out = {}
    for r in rows:
        sid = _engine(r["tool"])
        lr = last.get(r["last_id"], {})
        cur = out.get(sid)
        if cur and str(cur["last_at"] or "") >= str(r["last_at"] or ""):
            cur["count"] += r["n"]
            cur["host_count"] += r["host_n"] or 0
            continue
        out[sid] = {"count": r["n"] + (cur["count"] if cur else 0), "host_count": (r["host_n"] or 0) + (cur["host_count"] if cur else 0),
                    "first_at": r["first_at"], "last_at": r["last_at"], "exit_code": lr.get("exit_code"),
                    "timed_out": bool(lr.get("timed_out")), "command": lr.get("command") or "", "scan_id": lr.get("scan_id")}
    return out


def _load(ip, kind="all"):
    h = db.one("SELECT * FROM hosts WHERE ip=?", (ip,))
    if not h:
        raise HTTPException(404, "Unknown host")
    ports = db.rows("""SELECT port, proto, service, product, version, extrainfo, state, tls, risk, source, first_seen, last_seen
                         FROM ports WHERE ip=? ORDER BY port""", (ip,))
    web = db.rows("""SELECT port, scheme, url, status, title, server, tech, missing_headers, tls_grade, cdn, waf, source,
                            first_seen, last_seen FROM web WHERE ip=? ORDER BY port""", (ip,))
    # the findings of ?evidence= (easm/vulnview.py; the graph's default is active, like every findings view)
    vulns = db.rows(f"""SELECT id, port, vuln_id, name, severity, status, source, kev, first_seen, last_seen FROM vulns
                        WHERE ip=? AND vuln_id NOT LIKE 'telco-exposure-%' AND {vulnview.evidence_sql(kind, '')}""", (ip,))
    return h, ports, web, vulns


@router.get("/api/easm/host/{ip}/sources")
def host_sources(ip: str):
    h, ports, web, vulns = _load(ip)
    col = _Collector()
    hf, hl = h.get("first_seen"), h.get("last_seen")
    cmds = _commands_by_tool(ip, h)

    col.general_only("ip", "IP Address", ip, "The address itself — the key every source is correlated on.")
    # ---- ports: every engine on the port's source string reported the port; service fields come from nmap
    for p in ports:
        toks = [_engine(t) for t in evidence.tokens(p.get("source"))] or ["unknown"]
        lab = _port_label(p)
        st = p.get("state") or "open"
        for sid in dict.fromkeys(toks):
            if st == "open":
                col.put(sid, "open_ports", "Open ports", lab, p.get("last_seen"), "Ports this source saw answering.", first=p.get("first_seen"))
            elif st in ("claimed", "unverified"):
                col.put(sid, f"{st}_ports", f"{st.title()} ports", lab, p.get("last_seen"),
                        "Reported but not confirmed by a service-level engine; not counted as open.", first=p.get("first_seen"))
            else:
                col.put(sid, "closed_ports", "Closed / filtered ports", lab, p.get("last_seen"), "", general=False, first=p.get("first_seen"))
        svc_src = [s for s in toks if s == "nmap"] or [s for s in toks if s not in ("masscan", "naabu")]
        if st == "open" and (p.get("service") or p.get("product")):
            for sid in svc_src:
                col.put(sid, "services", "Services", _svc_text(p), p.get("last_seen"),
                        "Service name and product / version from the service banner.", first=p.get("first_seen"))
                if p.get("product"):
                    col.put(sid, "products", "Products", " ".join(x for x in (p.get("product"), p.get("version")) if x), p.get("last_seen"),
                            "Software identified on the open ports.")
        # TLS certificate on the port: credited to the TLS engines that looked at it (the web row's openssl, or an
        # sslscan / openssl command on this host), else to the port's own engines (nmap ssl-cert)
        c = cert_from(p.get("tls"), ip, p["port"])
        if c:
            w = next((x for x in web if x["port"] == p["port"]), None)
            tls_src = [_engine(t) for t in evidence.tokens((w or {}).get("source")) if _engine(t) in _TLS_TOOLS]
            tls_src += [t for t in _TLS_TOOLS if t in cmds and t not in tls_src]
            for sid in (tls_src or svc_src or toks):
                col.put(sid, "certificates", "Certificates", f"{c['cn']} · :{p['port']}", p.get("last_seen"),
                        "Certificate subject served on the port.", first=p.get("first_seen"))
                col.put(sid, "cert_issuers", "Certificate issuer", c["issuer"], p.get("last_seen"), "")
                if c.get("expires"):
                    col.put(sid, "cert_expiry", "Certificate expiry", f"{str(c['expires'])[:10]} · :{p['port']}", p.get("last_seen"),
                            "Not-after date of the certificate.")
                if c.get("serial") and c["serial"] != "—":
                    col.put(sid, "cert_serials", "Certificate serial", c["serial"], p.get("last_seen"),
                            "Serial number — the same serial on another host links the two.", general=False)
                if c.get("protocols"):
                    col.put(sid, "tls_protocols", "TLS protocols", c["protocols"], p.get("last_seen"), "", general=False)
    # ---- web services
    for w in web:
        toks = [_engine(t) for t in evidence.tokens(w.get("source"))] or ["unknown"]
        url = w.get("url") or f"{w.get('scheme') or 'http'}://{ip}:{w['port']}/"
        for sid in dict.fromkeys(toks):
            if sid in ("curl", "httpx") or not any(t in _WEB_TOOLS for t in toks):
                col.put(sid, "web_urls", "Web services", f"{url}{(' · ' + str(w['status'])) if w.get('status') else ''}", w.get("last_seen"),
                        "HTTP(S) endpoints and the status they answered with.", first=w.get("first_seen"))
                col.put(sid, "web_titles", "Page titles", w.get("title"), w.get("last_seen"), "")
                col.put(sid, "web_servers", "Server header", w.get("server"), w.get("last_seen"), "")
                miss = _jload(w.get("missing_headers"), []) or []
                if miss:
                    col.put(sid, "missing_headers", "Missing security headers", [f":{w['port']} {m}" for m in miss], w.get("last_seen"), "", general=False)
            if sid in ("whatweb", "httpx") or (sid == toks[0] and "whatweb" not in toks):
                tech = _jload(w.get("tech"), []) or []
                if isinstance(tech, list) and tech:
                    col.put(sid, "technologies", "Technologies", [str(t) for t in tech], w.get("last_seen"),
                            "Frameworks, servers and libraries fingerprinted on the web services.")
            if sid in _TLS_TOOLS and w.get("tls_grade"):
                col.put(sid, "tls_grade", "TLS grade", f":{w['port']} {w['tls_grade']}", w.get("last_seen"), "Grade of the TLS configuration.")
            if w.get("cdn"):
                col.put(sid, "cdn", "CDN", w["cdn"], w.get("last_seen"), "")
            if w.get("waf"):
                col.put(sid, "waf", "WAF", w["waf"], w.get("last_seen"), "")
    # ---- findings
    for v in vulns:
        if v.get("status") not in (None, "", "open", "in-progress"):
            continue
        for sid in dict.fromkeys(_engine(t) for t in (evidence.tokens(v.get("source")) or ["unknown"])):
            col.put(sid, "findings", "Open findings", f"{v.get('vuln_id') or ''} · {v.get('severity') or 'info'}{(' · :' + str(v['port'])) if v.get('port') else ''}",
                    v.get("last_seen"), "Findings this source reported that are still open.", first=v.get("first_seen"))
    # ---- host-level facts
    names = _host_names(ip, h)
    for name, sid, f, l in names:
        if sid is None:
            sid = "dig" if "dig" in cmds else "nmap" if any("nmap" in evidence.tokens(p.get("source")) for p in ports) else "identity"
        col.put(sid, "hostnames", "Hostnames", name, l, "Names that resolve to, or were reported for, this address.", first=f)
    if h.get("os_guess"):
        sid = _engine(h.get("os_source") or "") if h.get("os_source") and _engine(h["os_source"]) in SOURCES else "nmap"
        col.put(sid, "os", "Operating system", h["os_guess"], hl, "Operating system fingerprint.")
    whois = _jload(h.get("whois"), {}) or {}
    rdap, route = whois.get("rdap") or {}, whois.get("routing") or {}
    at = h.get("identity_at") or hl
    if route:
        col.put("bgp", "asn", "ASN", " ".join(x for x in (route.get("origin"), route.get("holder")) if x), at, "Autonomous system that announces the address.")
        col.put("bgp", "prefix", "Announced prefix", route.get("prefix"), at, "BGP prefix the address is routed in.")
        if route.get("announced") is not None:
            col.put("bgp", "announced", "Announced in BGP", "True" if route.get("announced") else "False", at, "", general=False)
    if rdap:
        col.put("rdap", "netname", "Network", rdap.get("name"), at, "Network name in the registry record.")
        col.put("rdap", "cidr", "Registered block", rdap.get("cidr") or rdap.get("range"), at, "Address block of the registry record.")
        col.put("rdap", "org", "Organization", rdap.get("org"), at, "Holder of the address block.")
        col.put("rdap", "country", "Country", rdap.get("country"), at, "")
        col.put("rdap", "registry", "Registry", rdap.get("registry"), at, "", general=False)
        col.put("rdap", "abuse", "Abuse contact", rdap.get("abuse_email") or rdap.get("abuse"), at, "", general=False)
        col.put("rdap", "registered", "Registered", rdap.get("registered"), at, "", general=False)
    if not route and h.get("asn"):
        col.put("identity", "asn", "ASN", " ".join(x for x in (h.get("asn"), h.get("asn_holder")) if x), at, "Autonomous system that announces the address.")
    if not rdap:
        col.put("identity", "netname", "Network", h.get("netname"), at, "Network name in the registry record.")
        col.put("identity", "org", "Organization", h.get("org"), at, "Holder of the address block.")
        col.put("identity", "country", "Country", h.get("country"), at, "")
    if h.get("cdn"):
        col.put("identity", "cdn", "CDN", h["cdn"], hl, "")
    # ---- attribution
    reasons = _jload(h.get("attr_reasons"), []) or []
    if h.get("attr_confidence") or h.get("attr_score") is not None or reasons:
        col.put("attribution", "attribution", "Attribution", f"{(h.get('attr_confidence') or h.get('attribution') or 'unverified')}"
                f"{(' · score ' + str(h['attr_score'])) if h.get('attr_score') is not None else ''}", hl,
                "How sure the console is that the asset belongs to the organisation.")
        col.put("attribution", "attr_reasons", "Evidence", [str(r.get("detail") or r.get("label") or "") for r in reasons if isinstance(r, dict)][:12], hl, "", general=False)
        if h.get("attr_flag"):
            col.put("attribution", "attr_flag", "Flag", h["attr_flag"], hl, "", general=False)
    elif h.get("attribution"):
        col.put("attribution", "attribution", "Attribution", h["attribution"], hl, "How sure the console is that the asset belongs to the organisation.")
    # ---- threat intel
    for src, rec in (db.intel_for([ip]).get(ip) or {}).items():
        sid = _engine(src)
        t = rec.get("fetched_at")
        if "malicious" in rec or "reputation" in rec:
            col.put(sid, "reputation", "Reputation", f"{rec.get('malicious', 0)} malicious · {rec.get('suspicious', 0)} suspicious · score {rec.get('reputation', 0)}",
                    t, "Verdicts from reputation services.")
        else:
            col.put(sid, "reputation", "Reputation", "checked", t, "Verdicts from reputation services.")
        for k in ("as_owner", "country", "network"):
            if rec.get(k):
                col.put(sid, f"vt_{k}", k.replace("_", " ").title(), rec[k], t, "", general=False)
    # ---- seed (operator)
    seed = None
    if h.get("target_id"):
        seed = db.one("SELECT id, label, value, kind, owner, lob, created_at FROM targets WHERE id=?", (h["target_id"],))
    if seed:
        col.put("seed", "seed", "Seed", f"{seed.get('label') or ''} {seed.get('value') or ''}".strip(), seed.get("created_at") or hf,
                "The discovery seed this address was found under.")
        col.put("seed", "owner", "Owner", h.get("owner") or seed.get("owner"), seed.get("created_at") or hf, "Owner set on the asset or its seed.")
        col.put("seed", "lob", "Line of business", h.get("lob") or seed.get("lob"), seed.get("created_at") or hf, "")
    elif h.get("owner"):
        col.put("seed", "owner", "Owner", h["owner"], hf, "Owner set on the asset.")
    tags = [t.strip() for t in str(h.get("tags") or "").split(",") if t.strip()]
    if tags:
        col.put("seed", "tags", "Tags", tags, hl, "Tags set on the asset.")
    # ---- engines that ran against the address but left no row behind (a screenshot, a DNS lookup, a crawl)
    for sid, c in cmds.items():
        col.touch(sid, c["first_at"], c["last_at"])
    col.general_only("risk", "Risk score", h.get("risk") if h.get("risk") is not None else None, "0–100: severity of the open findings and risky services.")
    col.general_only("first_seen", "First seen", hf, "When a scan first saw the address.")
    col.general_only("last_seen", "Last seen", hl, "When a scan last saw the address.")

    # ---- shape the answer
    sources = []
    for sid, s in col.src.items():
        lab, kind, what = _meta(sid)
        props = [s["props"][k] for k in s["order"]]
        sources.append({"id": sid, "label": lab, "kind": kind, "role": what, "first_seen": s["first"], "last_seen": s["last"],
                        "properties": props, "property_count": len(props), "commands": cmds.get(sid)})
    sources.sort(key=lambda x: (_KIND_ORDER.get(x["kind"], 9), -x["property_count"], x["label"].casefold()))
    gen_rank = ["ip", "hostnames", "open_ports", "services", "os", "asn", "prefix", "netname", "cidr", "org", "country",
                "web_urls", "web_titles", "web_servers", "technologies", "certificates", "cert_issuers", "cert_expiry",
                "tls_grade", "cdn", "waf", "findings", "unverified_ports", "claimed_ports", "reputation", "attribution",
                "seed", "owner", "lob", "tags", "risk", "first_seen", "last_seen"]
    general = sorted((col.gen[k] for k in col.gen_order), key=lambda g: gen_rank.index(g["key"]) if g["key"] in gen_rank else 99)
    for g in general:
        g["source_ids"] = list(dict.fromkeys(x["source"] for x in g["sources"]))
    # correlation keys: what links this record across sources (p-019 style)
    corr = [{"key": "ip", "property": "IP Address", "values": [ip], "sources": [s["id"] for s in sources if s["kind"] in ("active", "discovery", "passive")]}]
    hn = col.gen.get("hostnames")
    if hn:
        corr.append({"key": "hostname", "property": "Hostname", "values": hn["values"][:10], "sources": hn["source_ids"] if "source_ids" in hn else []})
    ser = sorted({c["serial"] for c in (cert_from(p.get("tls"), ip, p["port"]) for p in ports) if c and c.get("serial") not in (None, "", "—")})
    if ser:
        corr.append({"key": "cert_serial", "property": "Certificate serial", "values": ser[:10], "sources": [s for s in _TLS_TOOLS if s in col.src]})
    if seed:
        corr.append({"key": "seed", "property": "Seed", "values": [seed.get("value") or ""], "sources": ["seed"]})
    filled = sum(1 for k in gen_rank[:25] if k in col.gen)
    return {"ip": ip, "hostname": h.get("hostname") or "", "risk": h.get("risk") or 0, "general": general, "sources": sources,
            "correlation": corr, "coverage": {"sources": len(sources), "properties": len(general), "completeness": round(100 * filled / 25)}}


# ---------------------------------------------------------------- relationship graph
_GRAPH_MAX = 160
_HOP2_SAMPLE = 6


def _host_node(r, hop):
    return {"id": f"ip:{r['ip']}", "type": "ip", "label": r["ip"], "sub": r.get("hostname") or "", "risk": r.get("risk") or 0,
            "hop": hop, "data": {"ip": r["ip"], "hostname": r.get("hostname") or "", "open_ports": r.get("open_ports") or 0}}


@router.get("/api/easm/graph/{ip}")
def asset_graph(request: Request, ip: str, depth: int = Query(1, ge=1, le=2)):
    h, ports, web, vulns = _load(ip, vulnview.kind(dict(request.query_params)))
    nodes, edges, seen_e = {}, [], set()
    truncated = {"value": False}

    def node(n):
        if n["id"] in nodes:
            return True
        if len(nodes) >= _GRAPH_MAX:
            truncated["value"] = True
            return False
        nodes[n["id"]] = n
        return True

    def edge(a, b, label):
        k = (a, b, label)
        if a in nodes and b in nodes and k not in seen_e:
            seen_e.add(k)
            edges.append({"source": a, "target": b, "label": label})

    center = f"ip:{ip}"
    node({"id": center, "type": "ip", "label": ip, "sub": h.get("hostname") or "", "risk": h.get("risk") or 0, "hop": 0, "center": True,
          "data": {"ip": ip, "hostname": h.get("hostname") or "", "os": h.get("os_guess") or "", "open_ports": h.get("open_ports") or 0,
                   "first_seen": h.get("first_seen"), "last_seen": h.get("last_seen")}})
    # services
    open_p = [p for p in ports if p.get("state") == "open"]
    for p in open_p:
        sid = f"svc:{ip}:{p['port']}/{p.get('proto') or 'tcp'}"
        prod = " ".join(x for x in (p.get("product"), p.get("version")) if x)
        if node({"id": sid, "type": "service", "label": f"{p['port']}/{p.get('proto') or 'tcp'} {p.get('service') or ''}".strip(), "sub": prod,
                 "risk": p.get("risk") or 0, "hop": 1,
                 "data": {"port": p["port"], "proto": p.get("proto") or "tcp", "service": p.get("service") or "", "product": prod,
                          "source": p.get("source") or "", "first_seen": p.get("first_seen"), "last_seen": p.get("last_seen")}}):
            edge(center, sid, "EXPOSES")
    # certificates (by serial; a cert without one is keyed by host:port)
    certs, real_serials = {}, []
    for p in ports:
        c = cert_from(p.get("tls"), ip, p["port"])
        if not c:
            continue
        key = c["serial"] if c.get("serial") not in (None, "", "—") else f"{ip}:{p['port']}"
        cid = f"cert:{key}"
        if cid not in nodes:
            node({"id": cid, "type": "certificate", "label": c["cn"].replace("CN=", ""), "sub": c["issuer"], "hop": 1,
                  "risk": 80 if (c.get("days") is not None and c["days"] < 0) or c.get("self_signed") else 40 if c.get("days") is not None and c["days"] < 30 else 0,
                  "data": {"serial": c.get("serial"), "issuer": c["issuer"], "expires": c.get("expires"), "days": c.get("days"),
                           "self_signed": c.get("self_signed"), "protocols": c.get("protocols"), "sans": c.get("sans")}})
        certs.setdefault(key, []).append(p["port"])
        if key == c.get("serial") and key not in real_serials:
            real_serials.append(key)
        svc = f"svc:{ip}:{p['port']}/{p.get('proto') or 'tcp'}"
        edge(svc if svc in nodes else center, cid, "PRESENTS")
    # host names
    names = {}
    for name, sid, f, l in _host_names(ip, h):
        names.setdefault(name, set()).add(sid or "reverse DNS")
    for name, srcs in list(names.items())[:20]:
        nid = f"dns:{name}"
        if node({"id": nid, "type": "hostname", "label": name, "sub": ", ".join(sorted(srcs)), "hop": 1, "risk": 0,
                 "data": {"name": name, "sources": sorted(s for s in srcs if s)}}):
            edge(nid, center, "RESOLVES_TO")
    # ASN and netblock
    if h.get("asn"):
        aid = f"asn:{h['asn']}"
        n_asn = db.one("SELECT COUNT(*) n FROM hosts WHERE asn=?", (h["asn"],))["n"]
        if node({"id": aid, "type": "asn", "label": h["asn"], "sub": h.get("asn_holder") or h.get("org") or "", "hop": 1, "risk": 0,
                 "data": {"asn": h["asn"], "holder": h.get("asn_holder") or "", "hosts": n_asn}}):
            edge(center, aid, "ROUTED_BY")
    net = None
    try:
        a = ipaddress.ip_address(ip)
        net = ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False)
    except ValueError:
        a = None
    nb_hosts = []
    if net is not None:
        nid = f"net:{net}"
        if a.version == 4 and h.get("ip_num") is not None:
            lo, hi = int(net.network_address), int(net.broadcast_address)
            n_net = db.one("SELECT COUNT(*) n FROM hosts WHERE ip_num BETWEEN ? AND ?", (lo, hi))["n"]
            if depth >= 2:
                nb_hosts = db.rows("""SELECT ip, hostname, risk, open_ports FROM hosts WHERE ip_num BETWEEN ? AND ? AND ip<>?
                                      ORDER BY risk DESC, ip_num LIMIT ?""", (lo, hi, ip, _HOP2_SAMPLE))
        else:
            n_net = 1
        whois = _jload(h.get("whois"), {}) or {}
        if node({"id": nid, "type": "netblock", "label": str(net), "sub": h.get("netname") or (whois.get("rdap") or {}).get("name") or "", "hop": 1, "risk": 0,
                 "data": {"cidr": str(net), "hosts": n_net, "netname": h.get("netname") or ""}}):
            edge(center, nid, "IN")
        if h.get("asn") and f"asn:{h['asn']}" in nodes:
            edge(nid, f"asn:{h['asn']}", "ANNOUNCED_BY")
    # seed
    if h.get("target_id"):
        t = db.one("SELECT id, label, value, kind FROM targets WHERE id=?", (h["target_id"],))
        if t:
            sid = f"seed:{t['id']}"
            n_seed = db.one("SELECT COUNT(*) n FROM hosts WHERE target_id=?", (t["id"],))["n"]
            if node({"id": sid, "type": "seed", "label": t.get("label") or t.get("value") or f"Seed {t['id']}", "sub": t.get("value") or "", "hop": 1,
                     "risk": 0, "data": {"id": t["id"], "value": t.get("value") or "", "kind": t.get("kind") or "", "hosts": n_seed}}):
                edge(sid, center, "DISCOVERED")
    # open findings (riskiest first), hung off the service they were found on
    open_v = sorted([v for v in vulns if v.get("status") in ("open", "in-progress", None, "")],
                    key=lambda v: (-_SEV.get(v.get("severity") or "info", 1), -(v.get("kev") or 0)))
    for v in open_v[:14]:
        fid = f"vuln:{v['id']}"
        if not node({"id": fid, "type": "finding", "label": v.get("vuln_id") or v.get("name") or "Finding", "sub": v.get("name") or "", "hop": 2 if v.get("port") else 1,
                     "risk": {5: 95, 4: 75, 3: 50, 2: 25}.get(_SEV.get(v.get("severity") or "info", 1), 5),
                     "data": {"id": v["id"], "severity": v.get("severity") or "info", "name": v.get("name") or "", "port": v.get("port"),
                              "kev": bool(v.get("kev")), "source": v.get("source") or ""}}):
            break
        svc = next((f"svc:{ip}:{p['port']}/{p.get('proto') or 'tcp'}" for p in open_p if p["port"] == v.get("port")), None)
        edge(svc if svc and svc in nodes else center, fid, "AFFECTED_BY")
    # web technologies are folded into their service node's data (a node per library would bury the graph)
    for w in web:
        sid = next((f"svc:{ip}:{p['port']}/{p.get('proto') or 'tcp'}" for p in open_p if p["port"] == w["port"]), None)
        if sid and sid in nodes:
            nodes[sid]["data"].update(url=w.get("url"), title=w.get("title") or "", status=w.get("status"),
                                      tech=_jload(w.get("tech"), []) or [])
    if depth >= 2:
        # other hosts serving the same certificate
        serials = real_serials
        if serials:
            marks = ",".join("?" * len(serials))
            hits = db.rows(f"""SELECT DISTINCT x.ip, x.serial, h.hostname, h.risk, h.open_ports FROM (
                                 SELECT ip, json_extract(tls, '$.serial') serial FROM ports
                                  WHERE tls IS NOT NULL AND tls<>'' AND json_valid(tls) AND ip<>?) x
                               JOIN hosts h ON h.ip=x.ip WHERE x.serial IN ({marks})
                               ORDER BY h.risk DESC LIMIT 60""", (ip, *serials))
            per = {}
            for r in hits:
                if per.get(r["serial"], 0) >= _HOP2_SAMPLE:
                    continue
                per[r["serial"]] = per.get(r["serial"], 0) + 1
                if node(_host_node(r, 2)):
                    edge(f"ip:{r['ip']}", f"cert:{r['serial']}", "PRESENTS")
        # other addresses the same names resolve to
        for name in list(names)[:10]:
            for r in db.rows("SELECT ips FROM subdomains WHERE host=? LIMIT 5", (name,)):
                lst = _jload(r.get("ips"), []) or []
                others = [str(x).strip() for x in lst if str(x).strip() and str(x).strip() != ip][:_HOP2_SAMPLE] if isinstance(lst, list) else []
                if others:
                    marks = ",".join("?" * len(others))
                    for hr in db.rows(f"SELECT ip, hostname, risk, open_ports FROM hosts WHERE ip IN ({marks})", tuple(others)):
                        if node(_host_node(hr, 2)):
                            edge(f"dns:{name}", f"ip:{hr['ip']}", "RESOLVES_TO")
        # neighbours in the /24
        for r in nb_hosts:
            if node(_host_node(r, 2)):
                edge(f"ip:{r['ip']}", f"net:{net}", "IN")
    counts = {}
    for n in nodes.values():
        counts[n["type"]] = counts.get(n["type"], 0) + 1
    return {"ip": ip, "depth": depth, "nodes": list(nodes.values()), "edges": edges, "counts": counts,
            "truncated": truncated["value"], "limit": _GRAPH_MAX}


@router.get("/api/easm/graph-pick")
def graph_pick(q: str = "", limit: int = Query(10, ge=1, le=50)):
    """Addresses to centre the relationship graph on: the riskiest live hosts, or those matching an IP / host-name
    fragment."""
    q = str(q or "").strip()[:100]
    if q:
        rows = db.rows("""SELECT ip, hostname, risk, open_ports FROM hosts WHERE ip LIKE ? OR hostname LIKE ?
                          ORDER BY risk DESC, ip_num LIMIT ?""", (f"{q}%", f"%{q}%", limit))
    else:
        rows = db.rows("SELECT ip, hostname, risk, open_ports FROM hosts WHERE up=1 ORDER BY risk DESC, open_ports DESC, ip_num LIMIT ?", (limit,))
    return {"hosts": rows}
