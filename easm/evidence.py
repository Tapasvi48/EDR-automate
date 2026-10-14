"""Evidence classification: active scanning is truth, passive intelligence is an unverified delta.

Every port, finding and web record stores the engines that observed it (`source`, "+"-joined).
This module turns that string into an evidence class so the UI can never present a third-party
database's claim about our perimeter as something we actually measured."""
import re

# Engines that send packets to the target and observe the answer themselves.
ACTIVE = {
    "nmap", "masscan", "naabu", "discovery", "active", "httpx", "tlsx", "sslscan", "testssl",
    "nuclei", "nikto", "nessus", "openvas", "greenbone", "osp", "sn1per", "katana", "gau",
    "whatweb", "wafw00f", "cdncheck", "telecom",
}

# Third-party intelligence about the target, gathered without touching it.
PASSIVE = {
    "shodan", "censys", "internetdb", "crtsh", "crt.sh", "alienvault", "otx", "virustotal",
    "urlscan", "securitytrails", "chaos", "subfinder", "amass", "passive", "anubis",
    "certspotter", "hackertarget", "wayback", "riddler", "threatcrowd", "dnsdumpster",
}

# Not evidence about this asset: fabricated demo rows, or a bare record with no engine recorded.
UNVERIFIED = {"simulated", "demo", "scanner", "unknown", ""}


def tokens(source):
    """Engine tokens in a `source` string, de-duplicated, in first-seen order."""
    out = []
    for part in re.split(r"[+,]", str(source or "")):
        t = part.strip().lower()
        if t and t not in out:
            out.append(t)
    return out


def classify(source):
    """active | passive | unverified — a port seen by both is active (we measured it)."""
    ts = tokens(source)
    if any(t in ACTIVE for t in ts):
        return "active"
    if any(t in PASSIVE for t in ts):
        return "passive"
    return "unverified"


def clause(col, kind):
    """SQL predicate that filters a `source` column by evidence class.
    active  -> at least one engine we ran ourselves
    passive -> only third-party intel (never confirmed by an active engine)
    unverified -> no known engine recorded at all."""
    a = sorted(ACTIVE)
    p = sorted(PASSIVE)
    expr = "replace(replace(COALESCE(%s,''),',','+'),'/tcp','+tcp')" % col
    hits_active = " OR ".join(f"instr('+'||{expr}||'+','+'||?||'+')>0" for _ in a)
    hits_passive = " OR ".join(f"instr('+'||{expr}||'+','+'||?||'+')>0" for _ in p)
    if kind == "active":
        return f"({hits_active})", a
    if kind == "passive":
        return f"NOT ({hits_active}) AND ({hits_passive})", a + p
    return f"NOT ({hits_active}) AND NOT ({hits_passive})", a + p


def summary(rows):
    """{active, passive, unverified} counts across a page of already-selected records."""
    c = {"active": 0, "passive": 0, "unverified": 0}
    for r in rows:
        c[classify(r.get("source"))] += 1
    return c
