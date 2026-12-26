"""Attribution engine v1: propose assets that probably belong to the same organisation as a seed.

It pivots on what a seed's own data already holds:
  * certificate SANs and subject organisation (ports.tls -> "sans" / "org")
  * WHOIS / RDAP registrant organisation and e-mail (domain RDAP; cache-only unless the caller allows lookups)
  * shared, self-managed name servers and mail exchangers (dns_records NS / MX)
  * reverse DNS (hosts.hostname, the PTR name the scanner recorded)
  * the favicon hash of the seed's web services (web.favicon_hash)
  * plus DNS resolution (the seed's own sub-domains resolving to addresses no seed covers) and e-mail domains
    harvested for the seed, as supporting pivots.

Every candidate gets a 0-100 confidence score (a noisy-OR over the strongest reason of each pivot type) and the list of
reasons behind it. Candidates go to a review queue (attribution_candidates). Nothing is ever added as a seed or
scanned automatically: accepting a candidate as owned creates a seed only when the caller passes create_seed=True,
and that seed is created with no repeat schedule, so the scheduler never picks it up on its own.

Lookups: with lookup=False (the default) the engine sends no network traffic at all — it reads the database and the
intel cache. lookup=True additionally asks the RDAP registry (rdap.org) for registrant data and resolves PTR names
for candidate addresses; both are passive lookups that never touch the candidate's own infrastructure.
"""
import ipaddress
import json
import re
import socket

from . import db

SCHEMA = """
CREATE TABLE IF NOT EXISTS attribution_candidates (
  id INTEGER PRIMARY KEY AUTOINCREMENT, seed_id INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  score INTEGER DEFAULT 0, confidence TEXT DEFAULT 'low', reasons TEXT DEFAULT '[]', status TEXT DEFAULT 'pending',
  first_seen TEXT, last_seen TEXT, reviewed_at TEXT, reviewed_by TEXT, note TEXT DEFAULT '', created_target_id INTEGER,
  UNIQUE(seed_id, kind, value));
CREATE INDEX IF NOT EXISTS ix_attr_cand_status ON attribution_candidates(status, score);
"""
STATUSES = ("pending", "owned", "third-party", "out-of-scope")

# pivot type -> base weight (probability-like, combined by noisy-OR across pivot types)
WEIGHTS = {
    "cert_san": 0.55, "cert_san_shared": 0.15, "cert_org": 0.6, "rdap_org": 0.7, "rdap_email": 0.8,
    "rdap_email_domain": 0.5, "ns": 0.5, "ns_self": 0.35, "mx": 0.45, "mx_self": 0.3, "rdns": 0.75,
    "rdns_seed_ip": 0.4, "favicon": 0.5, "favicon_cdn": 0.25, "dns_resolution": 0.6, "dns_resolution_cdn": 0.15,
    "email_domain": 0.35,
    "brand": 0.15,
}
PIVOT_LABEL = {
    "cert_san": "Certificate SAN", "cert_san_shared": "Certificate SAN (shared cert)", "cert_org": "Certificate organisation",
    "rdap_org": "RDAP registrant organisation", "rdap_email": "RDAP registrant e-mail",
    "rdap_email_domain": "RDAP registrant e-mail domain", "ns": "Shared name server", "ns_self": "Name-server domain",
    "mx": "Shared mail exchanger", "mx_self": "Mail-exchanger domain", "rdns": "Reverse DNS", "rdns_seed_ip": "Reverse DNS of a seed IP",
    "favicon": "Favicon hash", "favicon_cdn": "Favicon hash (CDN edge)", "dns_resolution": "DNS resolution",
    "dns_resolution_cdn": "DNS resolution (via CDN / hosting CNAME)",
    "email_domain": "Harvested e-mail domain", "brand": "Brand name",
}

# two-label public suffixes common enough to matter; a full PSL is not shipped with the image
_SUFFIX2 = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "com.au", "net.au", "org.au", "edu.au",
    "gov.au", "co.in", "net.in", "org.in", "gov.in", "ac.in", "firm.in", "gen.in", "ind.in", "co.jp", "ne.jp", "or.jp",
    "ac.jp", "co.nz", "org.nz", "net.nz", "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "com.mx", "co.za",
    "org.za", "com.sg", "com.tr", "co.kr", "or.kr", "com.hk", "com.tw", "com.my", "co.id", "com.ar", "com.co", "com.pe",
    "com.ph", "com.pk", "com.sa", "com.eg", "com.ng", "co.ke", "co.il", "com.ua", "com.vn", "co.th", "com.bd", "com.np",
    "com.lk", "com.qa", "com.kw", "com.om", "com.bh", "co.ae", "net.ae", "org.ae", "gov.ae",
}
# shared infrastructure: a shared NS/MX/cert org at one of these says nothing about ownership
_PROVIDERS = {
    "cloudflare.com", "cloudflare.net", "awsdns-cn.com", "amazonaws.com", "amazon.com", "azure-dns.com", "azure-dns.net",
    "azure-dns.org", "azure-dns.info", "googledomains.com", "google.com", "googlemail.com", "outlook.com", "office365.com",
    "microsoft.com", "domaincontrol.com", "secureserver.net", "nsone.net", "akam.net", "akamai.net", "akamaiedge.net",
    "ultradns.com", "ultradns.net", "ultradns.org", "ultradns.biz", "ultradns.info", "dynect.net", "registrar-servers.com",
    "name-services.com", "hostgator.com", "bluehost.com", "zoho.com", "zoho.in", "zoho.eu", "mimecast.com", "pphosted.com",
    "messagelabs.com", "wixdns.net", "squarespacedns.com", "digitalocean.com", "linode.com", "he.net", "gandi.net",
    "ovh.net", "hetzner.com", "fastly.net", "edgekey.net", "edgesuite.net", "cloudfront.net", "azureedge.net",
    "dnsmadeeasy.com", "dnsimple.com", "easydns.com", "worldnic.com", "register.com", "namecheaphosting.com",
    "protonmail.ch", "yandex.net", "mailgun.org", "sendgrid.net", "amazonses.com", "googlehosted.com", "netlify.com",
    "vercel-dns.com", "github.io", "herokudns.com", "incapdns.net", "sucuri.net", "stackpathdns.com", "rackspace.com",
    "godaddy.com", "network-solutions.com", "networksolutions.com", "ns.cloudflare.com", "dns.com", "hichina.com",
    "alidns.com", "dnspod.net", "dnsv1.com", "1and1.com", "ionos.com", "ui-dns.com", "ui-dns.de", "ui-dns.org", "ui-dns.biz",
}
_PROVIDER_RE = re.compile(r"(^|\.)awsdns-\d+\.(com|net|org|co\.uk)$")
_CDN_ORGS = ("cloudflare", "akamai", "fastly", "amazon", "google", "microsoft", "let's encrypt", "digicert", "sectigo",
             "globalsign", "godaddy", "incapsula", "imperva", "zscaler")
_FREEMAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com", "icloud.com", "proton.me",
             "protonmail.com", "yandex.com", "mail.com", "gmx.com", "rediffmail.com", "msn.com", "example.com"}
_REDACTED = re.compile(r"redacted|privacy|private|withheld|not disclosed|data protected|contact privacy|whoisguard|"
                       r"domains by proxy|perfect privacy|gdpr", re.I)
_FAVICON_MAX_IPS = 25          # a hash shared by more addresses than this is a framework default, not a fingerprint
_SHARED_CERT_DOMAINS = 25      # a certificate naming more registrable domains than this is a shared / CDN cert
_ready = set()


def ensure():
    if db.DB_PATH in _ready:
        return
    db.get_conn().executescript(SCHEMA)
    db.get_conn().commit()
    _ready.add(db.DB_PATH)


# ------------------------------------------------------------------ name helpers
def is_ip(v):
    try:
        ipaddress.ip_address(str(v or "").strip())
        return True
    except ValueError:
        return False


def clean_host(v):
    h = str(v or "").strip().lower().rstrip(".")
    h = re.sub(r"^\*\.", "", h)
    h = re.sub(r"^https?://", "", h).split("/")[0].split(":")[0]
    return h if re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", h) else ""


def registrable(host):
    """example.co.uk for a.b.example.co.uk — the registered domain (approximate PSL; IPs and junk give "")."""
    h = clean_host(host)
    if not h or is_ip(h):
        return ""
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _SUFFIX2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else ""


def is_provider(domain):
    d = registrable(domain) or str(domain or "").lower()
    return d in _PROVIDERS or bool(_PROVIDER_RE.search(str(domain or "").lower()))


def norm_org(org):
    o = re.sub(r"[^a-z0-9 ]+", " ", str(org or "").lower())
    o = re.sub(r"\b(inc|incorporated|ltd|limited|llc|plc|corp|corporation|co|company|gmbh|ag|sa|pvt|private|bv|nv)\b", " ", o)
    return re.sub(r"\s+", " ", o).strip()


def _generic_org(n):
    return not n or len(n) < 3 or any(x in n for x in _CDN_ORGS)


def _mx_host(value):
    """'10 mx1.example.com.' -> 'mx1.example.com'."""
    parts = str(value or "").strip().split()
    return clean_host(parts[-1] if parts else "")


def split_ips(v):
    """subdomains.ips is stored comma-separated by the scanner (older rows may hold a JSON list)."""
    v = str(v or "").strip()
    if v.startswith("["):
        lst = _json(v, [])
        return [str(x).strip() for x in lst] if isinstance(lst, list) else []
    return [x.strip() for x in v.split(",") if x.strip()]


def _json(v, default):
    try:
        return json.loads(v) if isinstance(v, str) and v else (v if v is not None else default)
    except ValueError:
        return default


# ------------------------------------------------------------------ RDAP registrant (cache-first)
def _rdap_fetch(domain):
    """Registrant organisation + e-mail for a domain from RDAP. Returns ({org, email}, err). Network call."""
    from . import intel
    data, err = intel._get(f"https://rdap.org/domain/{domain}", timeout=12, retries=1)
    if err or not isinstance(data, dict):
        return None, err or "no RDAP data"
    out = {"org": "", "email": ""}

    def walk(entities):
        for e in entities or []:
            if "registrant" in (e.get("roles") or []):
                arr = (e.get("vcardArray") or [None, []])[1]
                for v in arr:
                    if isinstance(v, list) and len(v) >= 4:
                        key, val = v[0], v[3]
                        val = val if isinstance(val, str) else " ".join(str(x) for x in val if x) if isinstance(val, list) else ""
                        if key == "org" and val and not out["org"]:
                            out["org"] = val
                        elif key == "fn" and val and not out["org"]:
                            out["org"] = val
                        elif key == "email" and val and not out["email"]:
                            out["email"] = val.lower()
            walk(e.get("entities"))
    walk(data.get("entities"))
    if _REDACTED.search(out["org"]):
        out["org"] = ""
    if _REDACTED.search(out["email"]):
        out["email"] = ""
    return out, None


def _rdap_registrant(domain, lookup=False):
    """{org, email} for a domain: from the intel cache, or (lookup=True) from RDAP. {} when unknown."""
    from . import cache
    d = registrable(domain)
    if not d:
        return {}
    hit = cache.peek("rdap-registrant", d)
    if hit is None and lookup:
        hit = cache.cached_call("rdap-registrant", d, 86400, lambda: _rdap_fetch(d))
    if isinstance(hit, (list, tuple)) and hit and isinstance(hit[0], dict):
        return hit[0]
    return hit if isinstance(hit, dict) else {}


def _ptr(ip):
    try:
        return clean_host(socket.gethostbyaddr(ip)[0])
    except (OSError, socket.herror, UnicodeError):
        return ""


# ------------------------------------------------------------------ scope coverage
class _Scope:
    """Every address and name any seed already covers, so the engine never proposes what is already in scope."""

    def __init__(self):
        self.nets, self.ranges, self.ips, self.hosts = [], [], set(), set()
        for t in db.rows("SELECT value FROM targets"):
            kind, data, _ = db.parse_scope(t["value"])
            if kind == "cidr":
                self.nets.append(data)
            elif kind == "range":
                self.ranges.append((int(data[0]), int(data[1])))
            elif kind == "ip":
                self.ips.add(data[0])
            elif kind == "host":
                self.hosts.add(data[0].lower())
        self.ips |= {r["ip"] for r in db.rows("SELECT ip FROM hosts")}

    def covers_ip(self, ip):
        if ip in self.ips:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(a in n for n in self.nets if n.version == a.version) or any(lo <= int(a) <= hi for lo, hi in self.ranges)

    def covers_domain(self, dom):
        return dom in self.hosts


# ------------------------------------------------------------------ seed context
def seed_context(seed_id, lookup=False):
    t = db.one("SELECT * FROM targets WHERE id=?", (seed_id,))
    if not t:
        return None
    ctx = {"target": t, "domains": set(), "ips": set(), "certs": [], "orgs": {}, "emails": set(), "ns": set(),
           "mx": set(), "favicons": set(), "brand": ""}
    if t["kind"] == "host":
        r = registrable(t["value"])
        if r:
            ctx["domains"].add(r)
    ctx["ips"] |= {r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE target_id=?", (seed_id,))}
    kind, data, n = db.parse_scope(t["value"])
    if kind == "ip":
        ctx["ips"].add(data[0])
    elif kind == "cidr" and n <= 4096:
        ctx["ips"] |= {str(x) for x in data}
    for s in db.rows("SELECT host, ips FROM subdomains WHERE target_id=?", (seed_id,)):
        for ip in split_ips(s["ips"]):
            if is_ip(ip):
                ctx["ips"].add(str(ip))
    # certificates served on the seed's addresses
    ipl = sorted(ctx["ips"])
    for i in range(0, len(ipl), 500):
        chunk = ipl[i:i + 500]
        q = ",".join("?" * len(chunk))
        for p in db.rows(f"SELECT ip, port, tls FROM ports WHERE ip IN ({q}) AND tls IS NOT NULL AND tls!=''", chunk):
            tls = _json(p["tls"], {}) or {}
            if isinstance(tls, dict):
                ctx["certs"].append({"ip": p["ip"], "port": p["port"], "subject": tls.get("subject") or "",
                                     "sans": tls.get("sans") or [], "org": tls.get("org") or ""})
        for w in db.rows(f"SELECT favicon_hash FROM web WHERE ip IN ({q}) AND favicon_hash IS NOT NULL AND favicon_hash!=0", chunk):
            ctx["favicons"].add(int(w["favicon_hash"]))
    for c in ctx["certs"]:
        n_ = norm_org(c["org"])
        if not _generic_org(n_):
            ctx["orgs"][n_] = f"certificate on {c['ip']}:{c['port']}"
    # RDAP registrant of the seed's registered domain(s)
    ctx["registrant"] = {}
    for d in sorted(ctx["domains"]):
        reg = _rdap_registrant(d, lookup)
        if reg:
            ctx["registrant"] = reg
            n_ = norm_org(reg.get("org"))
            if not _generic_org(n_):
                ctx["orgs"].setdefault(n_, f"RDAP registrant of {d}")
            if reg.get("email"):
                ctx["emails"].add(reg["email"].lower())
            break
    # NS / MX of the seed's own names
    for r in db.rows("SELECT host, type, value FROM dns_records WHERE target_id=? AND type IN ('NS','MX')", (seed_id,)):
        host = clean_host(r["value"]) if r["type"] == "NS" else _mx_host(r["value"])
        if host and registrable(r["host"]) in ctx["domains"]:
            ctx["ns" if r["type"] == "NS" else "mx"].add(host)
    for r in db.rows("SELECT value FROM identities WHERE target_id=?", (seed_id,)):
        if "@" in str(r["value"]):
            ctx["emails"].add(str(r["value"]).lower())
    if ctx["domains"]:
        label = sorted(ctx["domains"])[0].split(".")[0]
        ctx["brand"] = label if len(label) >= 4 else ""
    return ctx


# ------------------------------------------------------------------ candidate generation
class _Cands:
    def __init__(self):
        self.items = {}

    def add(self, kind, value, pivot, detail):
        key = (kind, value)
        c = self.items.setdefault(key, {"kind": kind, "value": value, "reasons": []})
        if len([r for r in c["reasons"] if r["pivot"] == pivot]) < 6 and not any(r["detail"] == detail for r in c["reasons"]):
            c["reasons"].append({"pivot": pivot, "label": PIVOT_LABEL.get(pivot, pivot), "weight": WEIGHTS.get(pivot, 0.1),
                                 "detail": detail[:300]})


def score(reasons):
    """Noisy-OR over the strongest reason of each pivot type -> 0..100."""
    best = {}
    for r in reasons:
        best[r["pivot"]] = max(best.get(r["pivot"], 0), float(r.get("weight") or 0))
    p = 1.0
    for w in best.values():
        p *= 1 - min(max(w, 0), 0.99)
    return int(round((1 - p) * 100))


def confidence(n):
    return "high" if n >= 75 else "medium" if n >= 45 else "low"


def propose(seed_id, lookup=False):
    """Candidate list for one seed: [{kind, value, score, confidence, reasons}], best first. Read-only."""
    ctx = seed_context(seed_id, lookup)
    if ctx is None:
        return []
    scope = _Scope()
    C = _Cands()
    seed_doms, seed_ips = ctx["domains"], ctx["ips"]

    def dom_ok(d):
        return d and d not in seed_doms and not is_provider(d) and d not in _FREEMAIL and not scope.covers_domain(d)

    def ip_ok(ip):
        return ip and is_ip(ip) and ip not in seed_ips and not scope.covers_ip(ip)

    # 1. certificate SANs on the seed's own services
    for c in ctx["certs"]:
        names = [clean_host(x) for x in (c["sans"] or []) + [c["subject"]]]
        regs = {registrable(x) for x in names if x}
        regs.discard("")
        shared = len(regs) > _SHARED_CERT_DOMAINS
        for d in sorted(regs):
            if dom_ok(d):
                C.add("domain", d, "cert_san_shared" if shared else "cert_san",
                      f"Named in the certificate served on {c['ip']}:{c['port']} (subject {c['subject'] or '—'}"
                      f"{f', {len(regs)} domains on one cert' if shared else ''})")

    # 2. certificate subject organisation shared with other certificates in the inventory
    if ctx["orgs"]:
        for p in db.rows("SELECT p.ip, p.port, p.tls, h.hostname FROM ports p LEFT JOIN hosts h ON h.ip=p.ip "
                         "WHERE p.tls LIKE '%\"org\"%'"):
            if p["ip"] in seed_ips:
                continue
            tls = _json(p["tls"], {}) or {}
            n_ = norm_org(tls.get("org"))
            if n_ not in ctx["orgs"]:
                continue
            why = f"Certificate on {p['ip']}:{p['port']} is issued to “{tls.get('org')}”, the same organisation as the seed's {ctx['orgs'][n_]}"
            if ip_ok(p["ip"]):
                C.add("ip", p["ip"], "cert_org", why)
            for x in (tls.get("sans") or []) + [tls.get("subject") or ""]:
                d = registrable(x)
                if dom_ok(d):
                    C.add("domain", d, "cert_org", why)

    # 3. favicon hash
    for fh in sorted(ctx["favicons"]):
        rows = db.rows("SELECT w.ip, w.port, w.url, h.hostname, h.cdn FROM web w LEFT JOIN hosts h ON h.ip=w.ip WHERE w.favicon_hash=?", (fh,))
        if len({r["ip"] for r in rows}) > _FAVICON_MAX_IPS:
            continue
        for r in rows:
            if r["ip"] in seed_ips:
                continue
            pivot = "favicon_cdn" if r["cdn"] else "favicon"
            why = f"{r['url'] or r['ip'] + ':' + str(r['port'])} serves the same favicon (mmh3 {fh}) as the seed"
            if ip_ok(r["ip"]):
                C.add("ip", r["ip"], pivot, why)
            for name in (r["hostname"], (r["url"] or "").split("//")[-1]):
                d = registrable(name)
                if dom_ok(d):
                    C.add("domain", d, pivot, why)

    # 4. shared self-managed name servers / mail exchangers
    for typ, vals, pivot, self_pivot in (("NS", ctx["ns"], "ns", "ns_self"), ("MX", ctx["mx"], "mx", "mx_self")):
        own = {v for v in vals if not is_provider(v)}
        for v in sorted(own):
            d = registrable(v)
            if dom_ok(d):
                C.add("domain", d, self_pivot, f"The seed's {typ} record points at {v}, a server under {d} (self-managed, not a hosting provider)")
        if not own:
            continue
        for r in db.rows("SELECT DISTINCT host, value FROM dns_records WHERE type=?", (typ,)):
            v = clean_host(r["value"]) if typ == "NS" else _mx_host(r["value"])
            if v not in own:
                continue
            d = registrable(r["host"])
            if dom_ok(d):
                C.add("domain", d, pivot, f"{r['host']} uses the same {typ} server {v} as the seed")

    # 5. reverse DNS
    if seed_doms:
        for h in db.rows("SELECT ip, hostname FROM hosts WHERE COALESCE(hostname,'')!=''"):
            if registrable(h["hostname"]) in seed_doms and ip_ok(h["ip"]):
                C.add("ip", h["ip"], "rdns", f"PTR {h['hostname']} is under the seed domain")
    for h in db.rows("SELECT ip, hostname FROM hosts WHERE target_id=? AND COALESCE(hostname,'')!=''", (seed_id,)):
        d = registrable(h["hostname"])
        if dom_ok(d) and not (h["ip"].replace(".", "-") in h["hostname"] or h["ip"].replace(".", "") in h["hostname"]):
            C.add("domain", d, "rdns_seed_ip", f"Seed address {h['ip']} reverse-resolves to {h['hostname']}")

    # 6. DNS resolution: the seed's own names pointing at addresses no seed covers
    #    A name that CNAMEs to a CDN / hosting provider resolves to shared edge addresses: weak evidence only.
    via = {}
    for r in db.rows("SELECT host, value FROM dns_records WHERE target_id=? AND type='CNAME'", (seed_id,)):
        if is_provider(clean_host(r["value"])):
            via[r["host"]] = clean_host(r["value"])
    for r in db.rows("SELECT host, value FROM dns_records WHERE target_id=? AND type IN ('A','AAAA')", (seed_id,)):
        if registrable(r["host"]) in seed_doms and ip_ok(r["value"]):
            if r["host"] in via:
                C.add("ip", r["value"], "dns_resolution_cdn",
                      f"{r['host']} resolves to {r['value']} through {via[r['host']]} (a shared CDN / hosting edge)")
            else:
                C.add("ip", r["value"], "dns_resolution", f"{r['host']} resolves to {r['value']}, which no seed covers")

    # 7. e-mail domains (RDAP registrant e-mail + harvested addresses)
    reg_email = (ctx.get("registrant") or {}).get("email", "")
    for em in sorted(ctx["emails"]):
        d = registrable(em.split("@")[-1])
        if dom_ok(d):
            pivot = "rdap_email_domain" if em == reg_email else "email_domain"
            C.add("domain", d, pivot, f"{'Registrant e-mail' if em == reg_email else 'Harvested e-mail'} {em} is on {d}")

    # 8. RDAP registrant of every candidate domain against the seed's (cache-only unless lookup=True)
    seed_reg = ctx.get("registrant") or {}
    seed_org = norm_org(seed_reg.get("org"))
    for (kind, value) in list(C.items):
        if kind != "domain" or not seed_reg:
            continue
        reg = _rdap_registrant(value, lookup)
        if not reg:
            continue
        if seed_reg.get("email") and reg.get("email") == seed_reg.get("email"):
            C.add(kind, value, "rdap_email", f"Same RDAP registrant e-mail as the seed ({reg['email']})")
        if seed_org and not _generic_org(seed_org) and norm_org(reg.get("org")) == seed_org:
            C.add(kind, value, "rdap_org", f"Same RDAP registrant organisation as the seed (“{reg.get('org')}”)")

    # 9. reverse DNS for candidate addresses (lookup=True only)
    if lookup and seed_doms:
        for (kind, value) in [k for k in C.items if k[0] == "ip"][:50]:
            name = _ptr(value)
            if name and registrable(name) in seed_doms:
                C.add(kind, value, "rdns", f"PTR {name} is under the seed domain")

    # supporting reason: the brand label appears in the candidate name
    if ctx["brand"]:
        for (kind, value) in C.items:
            if kind == "domain" and ctx["brand"] in value.split(".")[0]:
                C.add(kind, value, "brand", f"Name contains the seed's brand label “{ctx['brand']}”")

    out = []
    for c in C.items.values():
        if all(r["pivot"] == "brand" for r in c["reasons"]):
            continue
        c["reasons"].sort(key=lambda r: -r["weight"])
        c["score"] = score(c["reasons"])
        c["confidence"] = confidence(c["score"])
        out.append(c)
    out.sort(key=lambda c: (-c["score"], c["kind"], c["value"]))
    return out


def run(seed_id, lookup=False):
    """Propose candidates for a seed and upsert them into the review queue. A candidate already reviewed keeps its
    decision; only its evidence is refreshed. Returns {seed_id, proposed, new, updated}."""
    ensure()
    if not db.one("SELECT 1 FROM targets WHERE id=?", (seed_id,)):
        raise ValueError("No such seed")
    cands = propose(seed_id, lookup)
    c = db.get_conn()
    t = db.iso()
    new = upd = 0
    for x in cands:
        cur = c.execute("""UPDATE attribution_candidates SET score=?, confidence=?, reasons=?, last_seen=?
                           WHERE seed_id=? AND kind=? AND value=?""",
                        (x["score"], x["confidence"], json.dumps(x["reasons"]), t, seed_id, x["kind"], x["value"]))
        if cur.rowcount:
            upd += 1
        else:
            c.execute("""INSERT INTO attribution_candidates(seed_id, kind, value, score, confidence, reasons, status, first_seen, last_seen)
                         VALUES (?,?,?,?,?,?, 'pending', ?, ?)""",
                      (seed_id, x["kind"], x["value"], x["score"], x["confidence"], json.dumps(x["reasons"]), t, t))
            new += 1
    c.commit()
    return {"seed_id": seed_id, "proposed": len(cands), "new": new, "updated": upd}


def queue(status="pending", seed_id=None, kind=None, min_score=0, limit=500):
    ensure()
    w, p = ["1=1"], []
    if status and status != "all":
        w.append("a.status=?"); p.append(status)
    if seed_id:
        w.append("a.seed_id=?"); p.append(int(seed_id))
    if kind:
        w.append("a.kind=?"); p.append(kind)
    if min_score:
        w.append("a.score>=?"); p.append(int(min_score))
    rows = db.rows(f"""SELECT a.*, t.value seed_value, t.label seed_label FROM attribution_candidates a
                       LEFT JOIN targets t ON t.id=a.seed_id WHERE {' AND '.join(w)}
                       ORDER BY a.score DESC, a.id LIMIT ?""", p + [int(limit)])
    for r in rows:
        r["reasons"] = _json(r["reasons"], [])
    counts = {r["status"]: r["n"] for r in db.rows("SELECT status, COUNT(*) n FROM attribution_candidates GROUP BY status")}
    return {"rows": rows, "total": len(rows), "counts": counts}


def _reason_filter(vals):
    from . import table_query as tq
    real = [v for v in vals if v != tq.EMPTY]
    parts = ["a.reasons LIKE ? ESCAPE '\\'" for _ in real]
    prm = [tq.like(f'"pivot": "{v}"') for v in real]
    if tq.EMPTY in vals:
        parts.append("COALESCE(a.reasons,'[]') IN ('[]','')")
    return " OR ".join(f"({x})" for x in parts) or "1=1", prm


def _reason_values(where, prm, vsearch, limit):
    from . import table_query as tq
    cnt, none = {}, 0
    for r in db.rows(f"SELECT a.reasons FROM attribution_candidates a LEFT JOIN targets t ON t.id=a.seed_id WHERE {where}", prm):
        pivots = {x.get("pivot") for x in _json(r["reasons"], []) if isinstance(x, dict) and x.get("pivot")}
        if not pivots:
            none += 1
        for k in pivots:
            cnt[k] = cnt.get(k, 0) + 1
    s = (vsearch or "").lower()
    out = [{"value": k, "n": n, "label": PIVOT_LABEL.get(k, k)} for k, n in sorted(cnt.items(), key=lambda x: (-x[1], x[0]))
           if not s or s in k.lower() or s in PIVOT_LABEL.get(k, k).lower()]
    if none and not s:
        out.append({"value": tq.EMPTY, "n": none})
    return out[:limit]


def table_cols():
    """Columns of the Attribution review table (static/integrations.js on static/etable.js)."""
    from . import table_query as tq
    return {
        "value": tq.Col("a.value"),
        "kind": tq.Col("a.kind", legacy="kind"),
        "seed": tq.Col("COALESCE(t.value, '#' || a.seed_id)", legacy="seed_id"),
        "score": tq.Col("a.score", legacy="min_score"),
        "confidence": tq.Col("a.confidence", sort="a.score"),
        "reasons": tq.Col("a.reasons", sortable=False, filter_fn=_reason_filter, values_fn=_reason_values),
        "status": tq.Col("a.status", legacy="status"),
        "first_seen": tq.Col("a.first_seen"),
        "last_seen": tq.Col("a.last_seen"),
        "reviewed_by": tq.Col("a.reviewed_by"),
    }


def table(p, status="pending", seed_id=None, kind=None, min_score=0):
    """queue() as a console table: {rows, total, page, size, counts} or the values answer for values=<col>.
    Raises ValueError for values= naming an unknown column."""
    from . import table_query as tq
    ensure()
    cols = table_cols()
    w = tq.Where()
    sts = [x for x in tq.multi(status) if x != "all"]     # one status (the tabs) or several (a|b)
    if sts:
        w.add("status", f"a.status IN ({','.join('?' * len(sts))})", sts)
    if seed_id:
        w.add("seed_id", "a.seed_id=?", [int(seed_id)])
    kinds = tq.multi(kind)
    if kinds:
        w.add("kind", f"a.kind IN ({','.join('?' * len(kinds))})", kinds)
    if min_score:
        w.add("min_score", "a.score>=?", [int(min_score)])
    tq.apply(w, cols, p)
    frm = "FROM attribution_candidates a LEFT JOIN targets t ON t.id=a.seed_id"
    if p.get("values"):
        return tq.values(cols, p, frm, w)
    out = tq.run(cols, p, frm, w, "a.*, t.value seed_value, t.label seed_label", "a.score DESC, a.id")
    for r in out["rows"]:
        r["reasons"] = _json(r["reasons"], [])
    out["counts"] = {r["status"]: r["n"] for r in db.rows("SELECT status, COUNT(*) n FROM attribution_candidates GROUP BY status")}
    return out


def review(cid, status, create_seed=False, reviewer="aether.admin", note=""):
    """Record a decision. Only status='owned' with create_seed=True adds a seed — authorised, enabled, but with no
    repeat schedule and no scan started, so it is scanned only when someone starts a scan. Returns the row + target id."""
    ensure()
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    row = db.one("SELECT * FROM attribution_candidates WHERE id=?", (cid,))
    if not row:
        raise LookupError("No such candidate")
    if create_seed and status != "owned":
        raise ValueError("A seed can only be created from a candidate accepted as owned")
    c = db.get_conn()
    target_id = row.get("created_target_id")
    if create_seed and not target_id:
        kind, _, _ = db.parse_scope(row["value"])
        if kind not in ("ip", "host"):
            raise ValueError("Candidate value is not a valid IP or host name")
        existing = db.one("SELECT id FROM targets WHERE value=?", (row["value"],))
        if existing:
            target_id = existing["id"]
        else:
            seed = db.one("SELECT value, owner, lob FROM targets WHERE id=?", (row["seed_id"],)) or {}
            cur = c.execute("""INSERT INTO targets(label, kind, value, owner, tags, lob, authorized, enabled, schedule_minutes, max_ips,
                               profile, note, created_at, surface, created_by)
                               VALUES (?,?,?,?,?,?,1,1,0,1024,'standard',?,?,'external',?)""",
                            (row["value"], kind, row["value"], seed.get("owner") or "", "attribution", seed.get("lob") or "",
                             f"Accepted from attribution review (candidate #{cid}, score {row['score']}, related to seed {seed.get('value', '')}). "
                             "No repeat schedule: start a scan when ready.", db.iso(), reviewer))
            target_id = cur.lastrowid
    c.execute("""UPDATE attribution_candidates SET status=?, reviewed_at=?, reviewed_by=?, note=?, created_target_id=COALESCE(?, created_target_id)
                 WHERE id=?""", (status, db.iso(), reviewer, str(note or "")[:1000], target_id, cid))
    c.commit()
    out = db.one("SELECT * FROM attribution_candidates WHERE id=?", (cid,))
    out["reasons"] = _json(out["reasons"], [])
    return {"candidate": out, "target_id": target_id, "seed_created": bool(create_seed and target_id)}


# ------------------------------------------------------------------ HTTP routes
def _router():
    from fastapi import APIRouter, Body, HTTPException, Request

    r = APIRouter()

    @r.get("/api/easm/attribution/candidates")
    def list_candidates(request: Request, status: str = "pending", seed_id: int = 0, kind: str = "", min_score: int = 0):
        """The review queue, best score first, with a count per status. Pages (page / size; without them the first
        500), and answers the console table's column filters, sort and value lists (values=<col>), see
        easm/table_query.py."""
        p = dict(request.query_params)
        if not any(k in p for k in ("page", "size", "sort", "values")) and not any(k.startswith(("f_", "q_", "min_", "max_", "from_", "to_")) for k in p):
            return queue(status, seed_id or None, kind or None, min_score)
        try:
            return table(p, status, seed_id or None, kind or None, min_score)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @r.post("/api/easm/attribution/run")
    def run_engine(data: dict = Body(default={})):
        """Propose candidates for one seed (seed_id) or every enabled seed. lookup=true allows passive RDAP / PTR
        lookups; otherwise only stored data and the intel cache are read."""
        lookup = str(data.get("lookup", "")).lower() in ("1", "true", "yes", "on")
        ids = [int(data["seed_id"])] if data.get("seed_id") else [t["id"] for t in db.rows("SELECT id FROM targets WHERE enabled=1")]
        results = []
        for sid in ids[:200]:
            try:
                results.append(run(sid, lookup))
            except ValueError as e:
                raise HTTPException(404, str(e))
        return {"ok": True, "seeds": len(results), "results": results,
                "proposed": sum(x["proposed"] for x in results), "new": sum(x["new"] for x in results)}

    @r.post("/api/easm/attribution/candidates/{cid}")
    def review_candidate(cid: int, request: Request, data: dict = Body(default={})):
        status = str(data.get("status") or "").strip().lower()
        create = data.get("create_seed") is True
        if create and data.get("confirm") is not True:
            raise HTTPException(400, "Creating a seed needs explicit confirmation (confirm: true)")
        try:
            try:
                from . import auth
                reviewer = auth.actor_name(request)
            except ImportError:
                reviewer = "aether.admin"
            return {"ok": True, **review(cid, status, create, reviewer, data.get("note") or "")}
        except LookupError as e:
            raise HTTPException(404, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))

    return r


router = _router()


# ------------------------------------------------------------------ why an inventory asset belongs to the organisation
# Attribution v1 above proposes NEW assets. This part explains the ones already in the inventory, the way Rapid7 /
# Censys show "why is this mine": each discovered host gets the reasons it is attributed to the organisation, a 0-100
# score (the same noisy-OR) and a flag when it is most likely someone else's shared infrastructure.
ASSET_WEIGHTS = {
    "seed_ip": 0.9, "seed_domain": 0.8, "seed_domain_cdn": 0.3, "cert_san": 0.7, "cert_org": 0.6, "rdap_org": 0.7,
    "rdns": 0.6, "asn_owned": 0.75,
}
ASSET_LABEL = {
    "seed_ip": "Inside a seed range", "seed_domain": "Named by a seed domain", "seed_domain_cdn": "Seed domain on a CDN edge",
    "cert_san": "Certificate names an owned domain", "cert_org": "Certificate issued to the organisation",
    "rdap_org": "RDAP network owner is the organisation", "rdns": "Reverse DNS under an owned domain",
    "asn_owned": "Announced by an owned ASN",
}
FLAGS = ("cdn", "shared-hosting", "cloud")
# hosting / cloud networks: an address there is rented. It can be the organisation's own instance (a seed or an owned
# name says so), but a network owner of "Amazon" says nothing about who rents it.
_CLOUD_ORGS = ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "digital ocean", "ovh", "hetzner",
               "linode", "akamai", "oracle", "alibaba", "tencent", "vultr", "choopa", "contabo", "godaddy", "hostinger",
               "ionos", "1&1", "scaleway", "online s.a.s", "leaseweb", "rackspace", "softlayer", "ibm cloud",
               "cloudflare", "fastly", "hostgator", "bluehost", "namecheap", "a2 hosting", "dreamhost", "liquid web",
               "kamatera", "upcloud", "huawei cloud", "yandex cloud", "netlify", "vercel", "heroku", "github")
_SHARED_SAN_DOMAINS = 5   # a certificate naming this many foreign registrable domains serves many tenants


def _split_setting(v):
    return [x.strip() for x in re.split(r"[,\n;]+", str(v or "")) if x.strip()]


def org_context(s=None):
    """What the organisation owns, from the seeds and the org_* settings: owned registrable domains, ASNs, org names
    (normalised), seed networks / IPs. Read from the database only."""
    s = s or db.get_settings()
    ctx = {"domains": set(), "asns": set(), "orgs": {}, "nets": [], "ranges": [], "ips": {}, "seed_hosts": {}}
    for t in db.rows("SELECT id, label, value, note, kind FROM targets"):
        kind, data, _ = db.parse_scope(t["value"])
        label = f"{t['label'] or t['value']}"
        if kind == "cidr":
            ctx["nets"].append((data, t["id"], t["value"]))
        elif kind == "range":
            ctx["ranges"].append((int(data[0]), int(data[1]), t["id"], t["value"]))
        elif kind == "ip":
            ctx["ips"][data[0]] = (t["id"], t["value"])
        elif kind == "host":
            ctx["seed_hosts"][data[0].lower()] = t["id"]
            d = registrable(data[0])
            if d:
                ctx["domains"].add(d)
        m = re.search(r"\bAS(\d{1,10})\b", f"{label} {t['note'] or ''}")
        if m and ("expanded from" in str(t["note"] or "").lower() or str(t["label"] or "").upper().startswith("AS")):
            ctx["asns"].add(m.group(1))
    for d in _split_setting(s.get("org_domains")):
        r = registrable(d)
        if r:
            ctx["domains"].add(r)
    for a in _split_setting(s.get("org_asns")):
        m = re.fullmatch(r"(?i)(?:as)?\s*(\d{1,10})", a)
        if m:
            ctx["asns"].add(m.group(1))
    for o in _split_setting(s.get("org_names")):
        n = norm_org(o)
        if n and len(n) >= 3:
            ctx["orgs"][n] = o
    for d in sorted(ctx["domains"]):   # the seed domains' RDAP registrant, when a lookup already cached it
        reg = _rdap_registrant(d, lookup=False)
        n = norm_org((reg or {}).get("org"))
        if n and not _generic_org(n):
            ctx["orgs"].setdefault(n, (reg or {}).get("org"))
    return ctx


def _org_match(text, orgs):
    """The configured organisation name that `text` (an RDAP org / netname / certificate O=) names, or ""."""
    n = norm_org(text)
    if not n or not orgs:
        return ""
    for key, orig in orgs.items():
        if key == n or re.search(r"(^|\s)" + re.escape(key) + r"(\s|$)", n):
            return orig
    return ""


def _owned(name, domains):
    d = registrable(name)
    return d if d and d in domains else ""


def _in_seed(ip, ctx):
    if ip in ctx["ips"]:
        return ctx["ips"][ip][1]
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    for net, _tid, val in ctx["nets"]:
        if net.version == a.version and a in net:
            return val
    for lo, hi, _tid, val in ctx["ranges"]:
        if lo <= int(a) <= hi:
            return val
    return ""


def explain_host(host, ctx, certs=(), names=(), cdn=""):
    """Why one inventory host belongs to the organisation.

    host: hosts row (ip, hostname, asn, asn_holder, netname, org, cdn); ctx: org_context(); certs: the port tls
    records ({subject, sans, org}) seen on the host; names: DNS names of seed domains that resolve to it.
    -> {score, confidence, flag, reasons: [{pivot, label, weight, detail}]}."""
    ip = host.get("ip") or ""
    reasons = []

    def add(pivot, detail):
        if not any(r["pivot"] == pivot and r["detail"] == detail for r in reasons) and \
                sum(1 for r in reasons if r["pivot"] == pivot) < 4:
            reasons.append({"pivot": pivot, "label": ASSET_LABEL[pivot], "weight": ASSET_WEIGHTS[pivot], "detail": detail[:300]})

    cdn = str(cdn or host.get("cdn") or "").strip()
    seed = _in_seed(ip, ctx)
    if seed:
        add("seed_ip", f"{ip} is inside seed {seed}")
    for n in names or ():
        d = _owned(n, ctx["domains"])
        if d:
            if cdn:
                add("seed_domain_cdn", f"{n} resolves here, but {ip} is a {cdn} edge shared with other customers")
            else:
                add("seed_domain", f"{n} (under the owned domain {d}) resolves to {ip}")
    foreign = set()
    for c in certs or ():
        sans = [clean_host(x) for x in list(c.get("sans") or []) + [c.get("subject") or ""]]
        owned = sorted({x for x in sans if x and _owned(x, ctx["domains"])})
        for x in owned[:2]:
            add("cert_san", f"The certificate on port {c.get('port')} names {x}")
        foreign |= {registrable(x) for x in sans if x and registrable(x) and not _owned(x, ctx["domains"])}
        o = _org_match(c.get("org"), ctx["orgs"])
        if o:
            add("cert_org", f"The certificate on port {c.get('port')} is issued to “{c.get('org')}” ({o})")
    hn = clean_host(host.get("hostname"))
    if hn and hn in ctx["seed_hosts"]:
        if cdn:
            add("seed_domain_cdn", f"Seed {hn} resolves here, but {ip} is a {cdn} edge shared with other customers")
        else:
            add("seed_domain", f"Scanned as the seed host {hn}")
    elif hn and _owned(hn, ctx["domains"]):
        add("rdns", f"{ip} has the host name {hn} (reverse DNS), under the owned domain {registrable(hn)}")
    for field in ("org", "netname", "asn_holder"):
        o = _org_match(host.get(field), ctx["orgs"])
        if o:
            add("rdap_org", f"RDAP / routing {field.replace('_', ' ')} is “{host.get(field)}” ({o})")
            break
    asn = re.sub(r"(?i)^as", "", str(host.get("asn") or "").strip())
    if asn and asn in ctx["asns"]:
        add("asn_owned", f"Announced by AS{asn}, an ASN of the organisation")
    # third-party infrastructure
    holder = " ".join(str(host.get(k) or "") for k in ("asn_holder", "org", "netname")).lower()
    own_net = any(r["pivot"] in ("rdap_org", "asn_owned") for r in reasons)
    flag = ""
    if cdn:
        flag = "cdn"
    elif len(foreign) >= _SHARED_SAN_DOMAINS or (hn and is_provider(hn) and not _owned(hn, ctx["domains"])):
        flag = "shared-hosting"
    elif not own_net and any(x in holder for x in _CLOUD_ORGS):
        flag = "cloud"
    reasons.sort(key=lambda r: -r["weight"])
    sc = score(reasons)
    return {"score": sc, "confidence": confidence(sc) if reasons else "none", "flag": flag, "reasons": reasons}


FLAG_TEXT = {"cdn": "a CDN edge (shared with other customers)", "shared-hosting": "shared hosting (many tenants)",
             "cloud": "a cloud / hosting provider network (rented)", "": "organisation infrastructure"}


def refresh_hosts(ips=None, scan_id=None, s=None, record_changes=True):
    """Re-explain the attribution of `ips` (or every host) and store hosts.attr_*; an asset whose attribution level
    or third-party flag changed gets one `attribution_changed` change row (not on its first assessment).
    -> {"assessed": n, "changed": n}."""
    from . import cdnranges
    ctx = org_context(s)
    c = db.get_conn()
    if ips is not None:
        ips = sorted({str(x) for x in ips if x})
        if not ips:
            return {"assessed": 0, "changed": 0}
    names = {}
    for r in db.rows("SELECT host, value FROM dns_records WHERE type IN ('A','AAAA')"):
        names.setdefault(str(r["value"]), set()).add(str(r["host"]))
    for r in db.rows("SELECT host, ips FROM subdomains"):
        for ip in split_ips(r["ips"]):
            names.setdefault(ip, set()).add(str(r["host"]))
    assessed = changed = 0
    chunks = [ips[i:i + 500] for i in range(0, len(ips), 500)] if ips is not None else [None]
    for ch in chunks:
        in_ch = f" AND ip IN ({','.join('?' * len(ch))})" if ch is not None else ""
        prm = list(ch or [])
        certs = {}
        for p in db.rows(f"SELECT ip, port, tls FROM ports WHERE state='open' AND tls IS NOT NULL AND tls<>''{in_ch}", prm):
            t = _json(p["tls"], {}) or {}
            if isinstance(t, dict):
                certs.setdefault(p["ip"], []).append({"port": p["port"], "subject": t.get("subject") or "",
                                                      "sans": t.get("sans") or [], "org": t.get("org") or ""})
        where = f" WHERE 1=1{in_ch}"
        for h in db.rows(f"SELECT ip, hostname, asn, asn_holder, netname, org, cdn, attr_confidence, attr_flag FROM hosts{where}", prm):
            try:
                prov = h["cdn"] or cdnranges.provider_of(h["ip"]) or ""
            except Exception:  # noqa: BLE001 - a broken range file must not stop attribution
                prov = h["cdn"] or ""
            ex = explain_host(h, ctx, certs.get(h["ip"], ()), sorted(names.get(h["ip"], ())), prov)
            assessed += 1
            prev = (h["attr_confidence"], h["attr_flag"] or "")
            c.execute("UPDATE hosts SET attr_score=?, attr_confidence=?, attr_reasons=?, attr_flag=? WHERE ip=?",
                      (ex["score"], ex["confidence"], json.dumps(ex["reasons"]), ex["flag"], h["ip"]))
            if record_changes and prev[0] is not None and prev != (ex["confidence"], ex["flag"]):
                changed += 1
                why = ex["reasons"][0]["detail"] if ex["reasons"] else "no ownership evidence left"
                detail = (f"Attribution {prev[0]} -> {ex['confidence']}" if prev[0] != ex["confidence"] else "Attribution") + \
                         (f"; now {FLAG_TEXT[ex['flag']]}" if prev[1] != ex["flag"] else "") + f" ({why})"
                c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES (?,?,?,?,?,?,?)",
                          (db.iso(), h["ip"], None, "attribution_changed",
                           "medium" if ex["flag"] or ex["confidence"] in ("low", "none") else "info", detail[:500], scan_id))
    c.commit()
    return {"assessed": assessed, "changed": changed}
