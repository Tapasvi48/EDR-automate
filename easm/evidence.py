"""Evidence classification: active scanning is truth, passive intelligence is an unverified delta.

Every port, finding and web record stores the engines that observed it (`source`, "+"-joined).
This module turns that string into an evidence class so the UI can never present a third-party
database's claim about our perimeter as something we actually measured."""
import re

# Engines that send packets to the target and observe the answer themselves.
ACTIVE = {
    "nmap", "masscan", "naabu", "discovery", "active", "httpx", "tlsx", "sslscan", "testssl",
    "nuclei", "nikto", "nessus", "openvas", "greenbone", "osp", "sn1per", "katana",
    "whatweb", "wafw00f", "cdncheck", "telecom",
}

# Third-party intelligence about the target, gathered without touching it.
PASSIVE = {
    "shodan", "censys", "internetdb", "crtsh", "crt.sh", "alienvault", "otx", "virustotal",
    "urlscan", "securitytrails", "chaos", "subfinder", "amass", "passive", "anubis",
    "certspotter", "hackertarget", "wayback", "riddler", "threatcrowd", "dnsdumpster",
    "rapiddns", "gau",
}

# Not evidence about this asset: fabricated demo rows, or a bare record with no engine recorded.
UNVERIFIED = {"simulated", "demo", "scanner", "unknown", ""}


# A token is what a tool self-reports: letters, digits, dot, dash, underscore. Anything else is a malformed row.
_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


def tokens(source):
    """Engine tokens in a `source` string, de-duplicated, in first-seen order. Malformed fragments are dropped rather
    than kept, so one bad write cannot poison a row forever. A DB row dict is read as its `source` column."""
    if isinstance(source, dict):
        source = source.get("source")
    out = []
    for part in re.split(r"[+,]", str(source or "")):
        t = part.strip().lower()
        if t and _TOKEN_RE.match(t) and t not in out:
            out.append(t)
    return out


def merge(*sources):
    """Union of several `source` strings as one de-duplicated token list.

    Every scan that touches a port appends its engine to that port's source. Appending raw turns one port into
    `internetdb+internetdb+masscan+naabu+internetdb+masscan+naabu+nmap…` — unbounded growth for a row that is read
    on every page load, and the SQL-level `instr` guard cannot see it because it compares whole strings, not tokens."""
    return "+".join(_union(*sources))


def _union(*sources):
    out = []
    for s in sources:
        for t in tokens(s):
            if t not in out:
                out.append(t)
    return out


def classify(source):
    """active | passive | unverified — a port seen by both is active (we measured it).

    A token can carry the transport it was found with ("nmap-udp"); the engine is the part before the dash, so a UDP
    port we scanned ourselves is not filed as unverified evidence."""
    known = ACTIVE | PASSIVE
    ts = [(t.split("-", 1)[0] if t.split("-", 1)[0] in known else t) for t in tokens(source)]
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
    # the transport suffix ("nmap-udp") is not part of the engine name — dropping it keeps the SQL filter agreeing
    # with classify(), otherwise a UDP port we scanned ourselves shows in neither active nor passive.
    expr = ("replace(replace(replace(replace(COALESCE(%s,''),',','+'),'/tcp','+tcp'),'-udp',''),'-tcp','')" % col)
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
