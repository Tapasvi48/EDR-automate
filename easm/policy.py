"""Scan policies: which pipeline steps a SCHEDULED scan of a seed runs, per cadence.

A seed's own repeat interval (`targets.schedule_minutes`) still decides WHEN it is scanned. The policy decides WHAT
that scan runs, picked by the tier the seed is in at that moment — the same tiers the pipeline already keeps:

  first    the seed has no completed full scan yet
  monthly  its full 1-65535 sweep is due (`targets.last_full_sweep_at` older than Settings → full_sweep_days)
  weekly   no weekly-or-heavier scan of it in WEEK_DAYS (a manual full scan counts: it ran every step)
  daily    anything else — the light pass

Manual scans do not use a policy: they keep running every step Settings switches on.

A policy can only switch steps OFF relative to Settings: a tool that Settings turns off (or that is not installed)
stays off whatever the policy says, so BBOT stays off while `bbot_enabled` is "0". The policy is applied by handing
the pipeline a settings dict with the step toggles narrowed (`effective_settings`), so the pipeline's own rules —
which engines "ran" and may therefore close their findings, the deep-pass fingerprint, the sweep stamps — follow
the policy without a second copy of that logic.
"""
import json
from datetime import timedelta

from . import db

CADENCES = ("daily", "weekly", "monthly", "first")
CADENCE_LABEL = {"daily": "Every day (light)", "weekly": "Every week", "monthly": "Every month (full)",
                 "first": "A seed's first scan"}
CADENCE_LEAD = {"daily": "Every day", "weekly": "Every week", "monthly": "Every month", "first": "On a seed's first scan"}
WEEK_DAYS = 7

WEB_TOOLS = ("httpx", "tlsx", "sslscan", "testssl", "nikto", "whatweb", "wafw00f")
PORT_CHOICES = ("off", "top", "full")
DEEP_CHOICES = ("off", "due", "on")

# step key → how the UI shows it. `type`: bool | ports | tools | deep
STEPS = [
    {"key": "passive", "label": "Passive sources", "type": "bool",
     "what": "Internet databases (InternetDB, crt.sh, …), sub-domain and DNS recon, takeover check. No packets to the target."},
    {"key": "ports", "label": "Fast port discovery", "type": "ports",
     "what": "naabu / masscan sweep: the top ports (plus every port already known open) or all 65,535."},
    {"key": "verify", "label": "Nmap verification", "type": "bool",
     "what": "nmap -sV on the ports the sweep found and the ports already known open — confirms, versions and closes."},
    {"key": "udp", "label": "UDP", "type": "bool", "what": "nmap UDP probe of the major UDP services (DNS, SNMP, IKE, SIP, …)."},
    {"key": "katana", "label": "Katana crawl", "type": "bool", "what": "Crawls each web service for extra pages to test."},
    {"key": "nuclei", "label": "Nuclei", "type": "bool", "what": "Non-intrusive nuclei templates on web and network services."},
    {"key": "web", "label": "Web / TLS", "type": "tools", "tools": list(WEB_TOOLS),
     "what": "httpx fingerprint, TLS audit (tlsx, sslscan, testssl), nikto safe checks, whatweb, wafw00f."},
    {"key": "mirror", "label": "Site mirror & screenshots", "type": "bool",
     "what": "Landing-page snapshot, HTML mirror of each site and page screenshots."},
    {"key": "identity", "label": "Identity", "type": "bool", "what": "ASN / whois owner for hosts that lack it (cached a day)."},
    {"key": "bbot", "label": "BBOT", "type": "bool",
     "what": "Optional BBOT recon pass. Also needs Settings → BBOT on; active modules follow Settings."},
    {"key": "deep", "label": "Deep scan (Nessus / OpenVAS)", "type": "deep",
     "what": "off · when due (Settings: first-scan / every-14-days deep toggles) · on every run of this cadence."},
]
STEP_KEYS = tuple(st["key"] for st in STEPS)
BOOL_STEPS = tuple(st["key"] for st in STEPS if st["type"] == "bool")
# steps that work on what nmap verified: without verification there is nothing for them to run on
NEEDS_VERIFY = ("udp", "katana", "nuclei", "web", "mirror")

_ALL = {"passive": True, "ports": "top", "verify": True, "udp": True, "katana": True, "nuclei": True,
        "web": list(WEB_TOOLS), "mirror": True, "identity": True, "bbot": False, "deep": "off"}
DEFAULTS = {
    # light: what changed on the known surface — new ports in the top set, known ports re-verified, web fingerprints
    "daily": {**_ALL, "udp": False, "katana": False, "nuclei": False, "web": ["httpx", "tlsx"], "mirror": False},
    "weekly": {**_ALL, "deep": "due"},
    "monthly": {**_ALL, "ports": "full", "deep": "due"},
    # everything except BBOT and the deep scan
    "first": {**_ALL, "ports": "full"},
}
DEFAULT_NOTES = {
    "daily": "Light: passive sources, a top-port sweep (plus every port already known open), nmap re-verification "
             "and httpx / tlsx on the known web services. New and closed ports show up within a day.",
    "weekly": "Adds UDP, the katana crawl, nuclei, the full web / TLS set and the site mirror with screenshots. "
              "A deep scan runs when Settings says one is due.",
    "monthly": "The full 65,535-port sweep plus everything weekly. Picked when the seed's last full sweep is older "
               "than Settings → full sweep days.",
    "first": "Everything except BBOT and the deep scan, with a full 65,535-port sweep, so the baseline is complete.",
}

SCHEMA = """CREATE TABLE IF NOT EXISTS scan_policies (
  cadence TEXT PRIMARY KEY, steps TEXT NOT NULL, updated_at TEXT, updated_by TEXT);"""


def init_schema(c):
    """Create the policy table and the scans.policy column (which cadence a scheduled scan ran)."""
    c.executescript(SCHEMA)
    if "policy" not in {r[1] for r in c.execute("PRAGMA table_info(scans)")}:
        c.execute("ALTER TABLE scans ADD COLUMN policy TEXT")


def _copy(p):
    return json.loads(json.dumps(p))


def validate(pol):
    """(clean policy, [errors]). Every step key must be present with the right type; unknown keys are refused."""
    errs = []
    if not isinstance(pol, dict):
        return None, ["policy must be an object"]
    unknown = sorted(set(pol) - set(STEP_KEYS))
    if unknown:
        errs.append(f"unknown step: {unknown[0]}")
    missing = [k for k in STEP_KEYS if k not in pol]
    if missing:
        errs.append(f"missing step: {missing[0]}")
    if errs:
        return None, errs
    out = {}
    for k in BOOL_STEPS:
        if not isinstance(pol[k], bool):
            errs.append(f"{k} must be true or false")
        out[k] = pol[k]
    if pol["ports"] not in PORT_CHOICES:
        errs.append("ports must be one of " + ", ".join(PORT_CHOICES))
    out["ports"] = pol["ports"]
    if pol["deep"] not in DEEP_CHOICES:
        errs.append("deep must be one of " + ", ".join(DEEP_CHOICES))
    out["deep"] = pol["deep"]
    web = pol["web"]
    if not isinstance(web, list) or any(not isinstance(t, str) or t not in WEB_TOOLS for t in web):
        errs.append("web must be a list of: " + ", ".join(WEB_TOOLS))
        web = []
    out["web"] = [t for t in WEB_TOOLS if t in web]   # canonical order, no duplicates
    if errs:
        return None, errs
    if out["verify"] and out["ports"] == "off":
        errs.append("nmap verification needs a port sweep (top or full) to verify")
    if not out["verify"]:
        on = [k for k in NEEDS_VERIFY if (out[k] if k != "web" else out["web"])]
        if on:
            errs.append(f"{_label(on[0])} needs nmap verification switched on")
    if not (out["passive"] or out["ports"] != "off" or out["verify"]):
        errs.append("a policy must run at least passive sources or a port sweep")
    return (None, errs) if errs else (out, [])


def _label(key):
    return next((st["label"] for st in STEPS if st["key"] == key), key)


def get_all():
    """{cadence: policy}: the stored policy over the default (a step added later gets its default)."""
    out = {k: _copy(v) for k, v in DEFAULTS.items()}
    for r in db.rows("SELECT cadence, steps FROM scan_policies"):
        if r["cadence"] not in out:
            continue
        try:
            stored = json.loads(r["steps"] or "{}")
        except ValueError:
            continue
        merged, errs = validate({**out[r["cadence"]], **{k: v for k, v in stored.items() if k in STEP_KEYS}})
        if not errs:
            out[r["cadence"]] = merged
    return out


def get(cadence):
    return get_all().get(cadence) or _copy(DEFAULTS["daily"])


def save(updates, who=""):
    """Validate and store {cadence: partial-or-whole policy}. Returns (all policies, {cadence: [errors]}).
    Nothing is written unless every cadence in the request is valid."""
    if not isinstance(updates, dict) or not updates:
        return None, {"_": ["send {cadence: {step: value}} for at least one cadence"]}
    current = get_all()
    clean, errors = {}, {}
    for cad, pol in updates.items():
        if cad not in CADENCES:
            errors[str(cad)[:40]] = [f"unknown cadence (use {', '.join(CADENCES)})"]
            continue
        if not isinstance(pol, dict):
            errors[cad] = ["policy must be an object"]
            continue
        bad = sorted(set(pol) - set(STEP_KEYS))
        if bad:
            errors[cad] = [f"unknown step: {bad[0]}"]
            continue
        ok, errs = validate({**current[cad], **pol})
        if errs:
            errors[cad] = errs
        else:
            clean[cad] = ok
    if errors:
        return None, errors
    c = db.get_conn()
    for cad, pol in clean.items():
        c.execute("""INSERT INTO scan_policies(cadence, steps, updated_at, updated_by) VALUES (?,?,?,?)
                     ON CONFLICT(cadence) DO UPDATE SET steps=excluded.steps, updated_at=excluded.updated_at,
                     updated_by=excluded.updated_by""", (cad, json.dumps(pol), db.iso(), str(who or "")[:80]))
    c.commit()
    return get_all(), {}


def meta():
    """{cadence: {updated_at, updated_by}} for the cadences an operator has edited."""
    return {r["cadence"]: {"updated_at": r["updated_at"], "updated_by": r["updated_by"]}
            for r in db.rows("SELECT cadence, updated_at, updated_by FROM scan_policies")}


# ------------------------------------------------------------------ which cadence a due seed runs
def cadence_for(target, s=None, now=None):
    """The cadence a scheduled scan of this seed runs now (see the module docstring)."""
    from . import scanner   # lazy: scanner imports this module inside the worker
    s = s or db.get_settings()
    now = now or db.now()
    tid = target["id"]
    if not db.one("SELECT 1 FROM scans WHERE target_id=? AND kind='full' AND status='ok' LIMIT 1", (tid,)):
        return "first"
    row = db.one("SELECT last_full_sweep_at FROM targets WHERE id=?", (tid,)) or {}
    if not scanner._fresh(row.get("last_full_sweep_at"), s):
        return "monthly"
    # an hour of slack: a seed on a 7-day repeat starts a little under 7 days after the last run's start time
    since = db.iso(now - timedelta(days=WEEK_DAYS) + timedelta(hours=1))
    heavy = db.one("""SELECT 1 FROM scans WHERE target_id=? AND status='ok' AND started_at>=?
                      AND (COALESCE(policy,'') IN ('weekly','monthly','first')
                           OR (COALESCE(policy,'')='' AND kind='full' AND COALESCE(asset_ips,'[]') IN ('','[]')))
                      LIMIT 1""", (tid, since))
    return "daily" if heavy else "weekly"


# ------------------------------------------------------------------ applying a policy to one scan
def effective_settings(s, pol):
    """Settings narrowed to the policy. A step runs only when the policy AND Settings both switch it on."""
    e = dict(s)

    def gate(flag, key, default="1"):
        e[key] = "1" if flag and str(s.get(key, default)) == "1" else "0"
    gate(pol["passive"], "passive_enabled")
    gate(pol["ports"] != "off", "fast_enabled")
    gate(pol["verify"], "active_enabled")
    gate(pol["udp"], "udp_enabled")
    gate(pol["katana"], "katana_enabled")
    gate(pol["nuclei"], "nuclei_enabled")
    web = set(pol["web"])
    gate(bool(web), "enrich_enabled")
    for t in WEB_TOOLS:
        gate(t in web, f"{t}_enabled")
    for key in ("mirror_enabled", "snapshot_enabled", "screenshot_enabled"):
        gate(pol["mirror"], key)
    gate(pol["bbot"], "bbot_enabled", default="0")
    e["policy_sweep"] = pol["ports"]
    e["policy_deep"] = pol["deep"]
    e["policy_identity"] = "1" if pol["identity"] else "0"
    return e


def summary(cadence, pol, s=None):
    """One plain-language sentence: "Every day: passive sources, a top-1000 port sweep, …"."""
    s = s or {}
    top = s.get("warm_top_ports") or "1000"
    parts = []
    if pol["passive"]:
        parts.append("passive sources")
    if pol["ports"] == "top":
        parts.append(f"a top-{top} port sweep (plus known ports)")
    elif pol["ports"] == "full":
        parts.append("a full 65,535-port sweep")
    if pol["verify"]:
        parts.append("nmap verification of known and new ports")
    for k, name in (("udp", "UDP"), ("katana", "katana crawl"), ("nuclei", "nuclei")):
        if pol[k]:
            parts.append(name)
    if pol["web"]:
        parts.append("the full web / TLS set" if len(pol["web"]) == len(WEB_TOOLS)
                     else "web / TLS (" + ", ".join(pol["web"]) + ")")
    if pol["mirror"]:
        parts.append("site mirror and screenshots")
    if pol["identity"]:
        parts.append("identity")
    if pol["bbot"]:
        parts.append("BBOT")
    if pol["deep"] == "on":
        parts.append("a deep scan")
    elif pol["deep"] == "due":
        parts.append("a deep scan when one is due")
    body = ", ".join(parts[:-1]) + (" and " if len(parts) > 1 else "") + parts[-1] if parts else "nothing"
    return f"{CADENCE_LEAD[cadence]}: {body}."


def overview(s=None):
    """What GET /api/easm/policies returns."""
    s = s or db.get_settings()
    pols = get_all()
    seeds = []
    for t in db.rows("SELECT id, value, label, schedule_minutes FROM targets WHERE enabled=1 AND schedule_minutes>0 ORDER BY id LIMIT 200"):
        seeds.append({"id": t["id"], "value": t["value"], "label": t["label"], "schedule_minutes": t["schedule_minutes"],
                      "next_cadence": cadence_for(t, s)})
    return {
        "cadences": [{"key": k, "label": CADENCE_LABEL[k], "note": DEFAULT_NOTES[k]} for k in CADENCES],
        "steps": STEPS, "policies": pols, "defaults": {k: _copy(v) for k, v in DEFAULTS.items()},
        "summaries": {k: summary(k, pols[k], s) for k in CADENCES},
        "meta": meta(), "seeds": seeds, "week_days": WEEK_DAYS,
        "settings": {k: s.get(k) for k in ("full_sweep_days", "warm_top_ports", "bbot_enabled", "bbot_active",
                                           "auto_scan_minutes", "first_scan_deep", "deep_scan_biweekly", "deep_scan_engine")},
    }
