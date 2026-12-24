"""Scan policies: exactly which tools a scan runs. Two policies:

  ondemand  every scan started with "Scan now" (a seed, all seeds, or the Scan Console) and a newly added seed
  weekly    the recurring scan: every enabled seed is scanned again 7 days after its last scan, when the weekly
            schedule is switched on (`weekly_scan_enabled`); a seed with its own repeat interval keeps that interval

Each policy names its tools step by step (passive sources, discovery engine and sweep depth, nmap verification, UDP,
katana, nuclei, the web / TLS tools, mirror, identity, BBOT, deep scan), so an operator can make a fast on-demand
pass and a thorough weekly one.

The policy is the single authority on which tools run (Settings no longer carries per-tool switches); a tool still has
to be installed, and a keyed source still needs its key. BBOT is off in both default policies. The policy is applied by handing
the pipeline a settings dict with the step toggles narrowed (`effective_settings`), so the pipeline's own rules —
which engines "ran" and may therefore close their findings, the deep-pass fingerprint, the sweep stamps — follow
the policy without a second copy of that logic.
"""
import json

from . import db

CADENCES = ("ondemand", "weekly")
CADENCE_LABEL = {"ondemand": "On-demand scan", "weekly": "Weekly scan"}
CADENCE_LEAD = {"ondemand": "Scan now", "weekly": "Every week"}
WEEK_DAYS = 7

PASSIVE_TOOLS = ("internetdb", "crtsh", "reputation", "subfinder", "dnsx", "takeover", "osint")
# "subfinder" runs ProjectDiscovery subfinder with assetfinder beside it; "dnsx" runs dnsx (dig when dnsx is missing).
PASSIVE_LABEL = {"internetdb": "InternetDB", "crtsh": "crt.sh", "reputation": "Reputation feeds", "subfinder": "subfinder + assetfinder",
                 "dnsx": "dnsx", "takeover": "Takeover check", "osint": "OSINT sources"}
REPUTATION_TOKENS = ("alienvault", "virustotal", "abuseipdb", "leakix", "urlhaus")
REPUTATION_LABEL = {"virustotal": "VirusTotal", "alienvault": "AlienVault OTX", "abuseipdb": "AbuseIPDB", "leakix": "LeakIX",
                    "urlhaus": "URLhaus"}
# which keyless / keyed sub-domain sources "OSINT sources" runs, and the setting (switch or API key) each one reads
OSINT_SOURCES = ("hackertarget", "wayback", "certspotter", "anubis", "rapiddns", "alienvault", "gau", "findomain", "urlscan",
                 "securitytrails")
# sources added after policies were first stored: a stored list that is exactly one of the lists a profile shipped
# before (never edited) gains them, so a saved Standard / Complete policy still reads as that profile
NEW_OSINT_SOURCES = ("findomain",)
OSINT_LABEL = {"hackertarget": "HackerTarget", "wayback": "Wayback Machine", "certspotter": "Cert Spotter", "anubis": "Anubis",
               "rapiddns": "RapidDNS", "alienvault": "OTX passive DNS", "gau": "gau URL archives", "findomain": "findomain",
               "urlscan": "urlscan.io",
               "securitytrails": "SecurityTrails"}
OSINT_SWITCH = {"hackertarget": "osint_hackertarget", "wayback": "osint_wayback", "certspotter": "osint_certspotter",
                "anubis": "osint_anubis", "rapiddns": "osint_rapiddns", "alienvault": "osint_alienvault", "gau": "gau_enabled",
                "findomain": "findomain_enabled"}
OSINT_KEYED = {"urlscan": "urlscan_key", "securitytrails": "securitytrails_key"}
# naabu (ProjectDiscovery) was swapped for the standard tools: masscan sweeps, nmap verifies (and sweeps when masscan
# is missing). A stored or posted policy that still names naabu has it dropped quietly.
ENGINES = ("masscan", "nmap")   # nmap: fast SYN sweep by nmap itself (no masscan needed, slower on large ranges)
NMAP_MODES = ("fast", "standard", "thorough")
NMAP_MODE_LABEL = {"fast": "Fast", "standard": "Standard", "thorough": "Thorough"}
REMOVED_TOKENS = {"naabu", "chaos"}   # naabu: masscan + nmap are the port engines · chaos: ProjectDiscovery's cloud dataset
WEB_TOOLS = ("httpx", "tlsx", "sslscan", "testssl", "nikto", "zap", "whatweb", "wafw00f")
# httpx and tlsx are ProjectDiscovery's (Dec 24 rule: the fast stack is back); curl + whatweb and openssl stand in for a
# missing binary
WEB_LABEL = {"httpx": "httpx", "tlsx": "tlsx", "sslscan": "sslscan", "testssl": "testssl", "nikto": "nikto",
             "zap": "OWASP ZAP baseline", "whatweb": "whatweb (deeper)", "wafw00f": "wafw00f"}
# whatweb is off by default: httpx -td already identifies the technology stack (Wappalyzer fingerprints) from the same
# response, and whatweb added up to 40 s per host for the same answer. It stays selectable per policy.
# zap (OWASP ZAP passive baseline: a one-minute spider + passive rules per web service, up to zap_timeout each) is in
# the Complete profile only: it is a JVM per web service and the slowest web tool.
DEFAULT_WEB_TOOLS = [t for t in WEB_TOOLS if t != "whatweb"]
PORT_CHOICES = ("off", "top", "auto", "full")
DEEP_CHOICES = ("off", "due", "on")

# step key → how the UI shows it. `type`: bool | ports | tools | deep
STEPS = [
    {"key": "engines", "label": "Port discovery", "type": "tools", "tools": list(ENGINES),
     "what": "The first active step: which tool finds the open TCP ports. masscan is the fastest raw SYN sweep (best for "
             "ranges); nmap alone sweeps with -sS -n at a high packet rate (fine for single hosts and small ranges, and used "
             "automatically when masscan is not installed). Every port either finds goes to nmap for service versions and "
             "vulnerability scripts."},
    {"key": "ports", "label": "Port sweep", "type": "ports",
     "what": "Top ports (plus every port already known open), an automatic choice (top ports, with a full 65,535 sweep "
             "when the seed is due for one), or all 65,535 — one pass over every address of a range up to 256 addresses; on a larger range only on hosts that answer a top port or that an earlier scan or Shodan already knows."},
    {"key": "passive", "label": "Passive recon", "type": "tools", "tools": list(PASSIVE_TOOLS), "tool_labels": PASSIVE_LABEL,
     "what": "No packets to the target: Shodan InternetDB, crt.sh, reputation feeds, subfinder + assetfinder sub-domains, dnsx records, "
             "takeover check and the keyless OSINT sources."},
    {"key": "reputation_feeds", "label": "Reputation feeds", "type": "tools", "tools": list(REPUTATION_TOKENS),
     "tool_labels": REPUTATION_LABEL, "sub_of": "passive",
     "what": "Which reputation databases the 'Reputation feeds' source asks about each address."},
    {"key": "osint_sources", "label": "OSINT sources", "type": "tools", "tools": list(OSINT_SOURCES),
     "tool_labels": OSINT_LABEL, "sub_of": "passive",
     "what": "Which sub-domain databases the 'OSINT sources' source queries for domain seeds."},
    {"key": "verify", "label": "Nmap verification", "type": "bool",
     "what": "nmap -sV on the ports the sweep found, the ports passive sources claim and the ports already known open — "
             "confirms, versions and closes; safe NSE scripts add version-matched CVEs with CVSS (vulners), Heartbleed "
             "and SMBv1."},
    {"key": "nmap_mode", "label": "Nmap mode", "type": "choice",
     "choices": NMAP_MODE_LABEL,
     "what": "How hard nmap verifies the open ports. Fast: light version probes and the vulnerability scripts only, no OS "
             "guess (quickest). Standard: light version probes, safe default scripts, vulnerability scripts and one OS "
             "guess. Thorough: full version probes and longer script time (slowest, most detail)."},
    {"key": "udp", "label": "UDP", "type": "bool", "what": "nmap UDP probe of the major UDP services (DNS, SNMP, IKE, SIP, …)."},
    {"key": "katana", "label": "katana crawl", "type": "bool", "what": "Crawls each web service for extra same-site pages (katana; hakrawler when katana is missing)."},
    {"key": "nuclei", "label": "Nuclei", "type": "bool",
     "what": "Non-intrusive nuclei templates on every web and network service the scan verified. No callbacks: -ni (no "
             "interactsh), -duc, the oast / interactsh tags excluded, and every template that names interactsh or an OAST "
             "host deleted from the image."},
    {"key": "web", "label": "Web / TLS", "type": "tools", "tools": list(WEB_TOOLS), "tool_labels": WEB_LABEL,
     "what": "httpx fingerprint (curl + whatweb when httpx is missing), TLS audit (tlsx, sslscan, testssl), nikto safe checks, OWASP ZAP passive "
             "baseline (spider + passive rules, no active scan; Complete profile), wafw00f."},
    {"key": "screenshots", "label": "Landing-page screenshots", "type": "bool",
     "what": "One screenshot and one HTML snapshot of each web service's home page."},
    {"key": "mirror", "label": "Site mirror & page screenshots", "type": "bool",
     "what": "Follows each site's own links (up to mirror_pages_per_host pages), keeps their HTML and screenshots the "
             "crawled pages. Slow: off in the Standard profile."},
    {"key": "identity", "label": "Identity", "type": "bool", "what": "ASN / whois owner for hosts that lack it (cached a day)."},
    {"key": "bbot", "label": "BBOT (removed)", "type": "bool", "removed": True,
     "what": "Not used: BBOT has an interactsh (OAST) module."},
    {"key": "deep", "label": "Deep scan (Nessus / OpenVAS)", "type": "deep",
     "what": "off · when due (Settings: first-scan / every-14-days deep toggles) · on every run of this policy."},
]
STEP_KEYS = tuple(st["key"] for st in STEPS)
BOOL_STEPS = tuple(st["key"] for st in STEPS if st["type"] == "bool")
TOOL_STEPS = {"passive": PASSIVE_TOOLS, "engines": ENGINES, "web": WEB_TOOLS,
              "reputation_feeds": REPUTATION_TOKENS, "osint_sources": OSINT_SOURCES}
# steps that work on what nmap verified: without verification there is nothing for them to run on
NEEDS_VERIFY = ("udp", "katana", "web", "screenshots", "mirror")
REMOVED_STEPS = tuple(st["key"] for st in STEPS if st.get("removed"))

# Scan profiles: a whole policy in one click (Scan Policies → Profile). Both policies start on Standard.
# Fastest first. A profile added later (fast, medium) only adds an entry: a stored policy and a seed or scan that
# names basic / standard / complete reads exactly as before.
PROFILE_ORDER = ("fast", "basic", "medium", "standard", "complete")
PROFILE_LABEL = {"fast": "Fast", "basic": "Basic", "medium": "Medium", "standard": "Standard", "complete": "Complete"}
PROFILE_NOTE = {
    "fast": "Quickest, a few seconds a host (2,000 addresses well under an hour on one laptop): masscan on the top 100 + "
            "major ports and the ports InternetDB already knows, nmap fast mode (light versions + the safe vulnerability "
            "scripts) on what is open, version-to-CVE matching, the web title / technology / headers and the TLS "
            "certificate, and the owner lookup. Tight per-tool limits and more hosts at once. No sub-domain search, UDP, "
            "crawl, screenshots, sslscan / testssl, nikto or ZAP.",
    "basic": "Fastest, for 1,000-2,000 addresses a day: top 1,000 + major ports (no full sweep), nmap fast mode (light "
             "versions + the safe vulnerability scripts), version-to-CVE matching, httpx and the tlsx TLS "
             "certificate on web ports, InternetDB and the owner lookup. No UDP, crawl, sslscan / testssl, nikto, "
             "screenshots, reputation feeds or OSINT archives.",
    "standard": "Fast and enough for a normal external scan: every passive source except the slow URL archives, the top "
                "1,000 ports plus the major ports and every port seen open before (a full 65,535 sweep for new hosts and "
                "every full_sweep_days), nmap verification, UDP, a short katana crawl, nuclei templates, httpx / tlsx / sslscan, testssl on each host's first TLS port, "
                "version-to-CVE matching and landing-page screenshots. No nikto, OWASP ZAP, deeper whatweb, wafw00f, site mirror or deep scan.",
    "complete": "Everything: all 65,535 ports on every scan, nuclei templates, every web / TLS tool (testssl, nikto, the OWASP ZAP passive baseline, wafw00f), the site "
                "mirror with page screenshots, and a deep scan when one is due. Several times slower than Standard.",
    "medium": "Between Fast and Standard: top 1,000 + major ports (no full sweep), nmap standard mode (safe default and "
              "vulnerability scripts, one OS guess), the top 20 UDP services, nuclei (no OAST / interactsh), sslscan, "
              "landing-page screenshots, crt.sh + sub-domains + takeover check, and the owner lookup. No crawl, testssl, "
              "nikto, ZAP, reputation feeds, OSINT archives or deep scan.",
}
FAST_OSINT = [x for x in OSINT_SOURCES if x not in ("wayback", "gau")]   # the URL archives take minutes per domain
STANDARD_WEB_TOOLS = ["httpx", "tlsx", "sslscan", "testssl"]   # testssl: first TLS port per host, within testssl_timeout
PROFILES = {
    # Basic: for 1,000-2,000 addresses a day. Top + major ports only (no full sweep), nmap in fast mode (light
    # versions, the safe vulnerability scripts, no OS guess), CVE match by version, httpx and tlsx on web
    # / TLS ports (no nuclei: the slowest step per host), InternetDB + owner lookup, sub-domains + DNS for domain seeds. No UDP, crawl, sslscan / testssl,
    # screenshots, reputation feeds or slow OSINT archives.
    "basic": {"passive": ["internetdb", "subfinder", "dnsx"], "ports": "top", "engines": ["masscan"], "verify": True,
              "nmap_mode": "fast", "udp": False, "katana": False, "nuclei": False, "web": ["httpx", "tlsx"],
              "screenshots": False, "mirror": False, "identity": True, "bbot": False, "deep": "off",
              "reputation_feeds": [], "osint_sources": []},
    "standard": {"passive": list(PASSIVE_TOOLS), "ports": "auto", "engines": ["masscan"], "verify": True, "nmap_mode": "standard", "udp": True,
                 "katana": True, "nuclei": True, "web": list(STANDARD_WEB_TOOLS), "screenshots": True, "mirror": False,
                 "identity": True, "bbot": False, "deep": "off", "reputation_feeds": list(REPUTATION_TOKENS),
                 "osint_sources": list(FAST_OSINT)},
    "complete": {"passive": list(PASSIVE_TOOLS), "ports": "full", "engines": ["masscan"], "verify": True, "nmap_mode": "thorough", "udp": True,
                 "katana": True, "nuclei": True, "web": list(DEFAULT_WEB_TOOLS), "screenshots": True, "mirror": True,
                 "identity": True, "bbot": False, "deep": "due", "reputation_feeds": list(REPUTATION_TOKENS),
                 "osint_sources": list(OSINT_SOURCES)},
    # Fast: a few seconds per host. InternetDB is the only passive source (its ports go to nmap with the sweep's), the
    # sweep is the top ports (100 by PROFILE_TUNING) + major + known open, nmap fast mode, curl + whatweb and openssl.
    # TODO(merge): "httpx" / "tlsx" are the web tokens on this branch (they run curl + whatweb / openssl); when the
    # ProjectDiscovery httpx / tlsx come back the tokens stay the same, so nothing here needs to change.
    "fast": {"passive": ["internetdb"], "ports": "top", "engines": ["masscan"], "verify": True, "nmap_mode": "fast",
             "udp": False, "katana": False, "nuclei": False, "web": ["httpx", "tlsx"], "screenshots": False,
             "mirror": False, "identity": True, "bbot": False, "deep": "off", "reputation_feeds": [], "osint_sources": []},
    # Medium: Fast plus nmap standard mode, the top 20 UDP ports (PROFILE_TUNING), nuclei, sslscan and screenshots.
    # nuclei is on only where the step is offered (it is a removed step on a branch without the OAST-free nuclei):
    # a profile must stay in canonical form, and validate() forces a removed step off.
    "medium": {"passive": ["internetdb", "crtsh", "subfinder", "dnsx", "takeover"], "ports": "top", "engines": ["masscan"],
               "verify": True, "nmap_mode": "standard", "udp": True, "katana": False, "nuclei": "nuclei" not in REMOVED_STEPS,
               "web": ["httpx", "tlsx", "sslscan"], "screenshots": True, "mirror": False, "identity": True, "bbot": False,
               "deep": "off", "reputation_feeds": [], "osint_sources": []},
}
PROFILES = {k: PROFILES[k] for k in PROFILE_ORDER}   # the order the console lists them in
# The UDP ports Medium probes (when Settings → udp_major_ports is empty): the 20 UDP services most often exposed,
# telecom GTP and SIP included.
MEDIUM_UDP_PORTS = (53, 67, 69, 111, 123, 137, 161, 162, 500, 514, 520, 623, 1434, 1900, 2123, 2152, 4500, 5060, 5353, 11211)
# Settings a profile tightens when a scan runs it (effective_settings). A limit ("*_timeout", warm_top_ports) is only
# ever lowered and a worker count ("*_workers") only ever raised, so an operator's own tighter limit or larger pool
# stands; any other key is filled in only where Settings leaves it empty. basic / standard / complete change nothing.
PROFILE_TUNING = {
    "fast": {"warm_top_ports": 100, "host_timeout": 90, "nmap_script_timeout": 15, "curl_timeout": 5,
             "openssl_timeout": 8, "whatweb_timeout": 20, "dig_timeout": 30, "screenshot_timeout": 15,
             "verify_workers": 32, "identity_workers": 16, "enrich_workers": 8, "passive_workers": 8},
    "medium": {"host_timeout": 240, "nmap_script_timeout": 25, "sslscan_timeout": 45, "screenshot_timeout": 20,
               "udp_host_timeout": 90, "nuclei_web_timeout": 180, "nuclei_net_timeout": 90,
               "verify_workers": 24, "identity_workers": 12, "enrich_workers": 6,
               "udp_major_ports": ",".join(str(p) for p in MEDIUM_UDP_PORTS)},
}
# The policies this version used to ship as the default for both cadences (now the Complete profile). A stored policy
# that is still exactly this was never customised: it moves to Standard once (see `get_all`).
_OLD_DEFAULT = {**{k: v for k, v in PROFILES["complete"].items() if k not in ("screenshots", "nmap_mode")}, "nuclei": True,
                "osint_sources": [t for t in OSINT_SOURCES if t not in NEW_OSINT_SOURCES],
                "web": [t for t in DEFAULT_WEB_TOOLS if t != "zap"]}   # as shipped then (before findomain / ZAP)
# The Complete profile as it was before ZAP joined it: a policy saved as exactly that reads as today's Complete, so
# choosing "Complete" keeps meaning every web tool.
_COMPLETE_BEFORE_ZAP = {**PROFILES["complete"], "web": [t for t in PROFILES["complete"]["web"] if t != "zap"]}

# Standard / Complete as saved while nuclei was removed (Dec 23-24: the step was forced off): such a policy reads as
# today's profile, nuclei included. A custom policy keeps what it says.
_PROFILES_NO_NUCLEI = {name: {**PROFILES[name], "nuclei": False} for name in ("standard", "complete")}

DEFAULTS = {"ondemand": json.loads(json.dumps(PROFILES["standard"])), "weekly": json.loads(json.dumps(PROFILES["standard"]))}
DEFAULT_NOTES = {
    "ondemand": "Every Scan now and every new seed. Starts on the Standard profile: " + PROFILE_NOTE["standard"],
    "weekly": "The weekly re-check, measured against the same coverage every week. Starts on the Standard profile.",
}


def profile_of(pol):
    """The profile a policy matches exactly ("fast" … "complete"), or "custom"."""
    for name, prof in PROFILES.items():
        if all(pol.get(k) == v for k, v in prof.items()):
            return name
    return "custom"


def check_profile(name):
    """A profile chosen for one run (Scan now / Run now / re-run): the profile key, or None for "the policy's own
    steps" (missing, empty, "policy" or "default"). An unknown name raises ValueError with a message for the API."""
    if name is None:
        return None
    key = str(name).strip().lower()
    if key in ("", "policy", "default", "none"):
        return None
    if key not in PROFILES and key not in custom_profiles():
        raise ValueError("profile must be one of: " + ", ".join([*PROFILE_ORDER, *custom_profiles()])
                         + " (or leave it out for the policy)")
    return key


def for_run(cadence, profile=None):
    """The steps one run takes: the chosen profile's when the run names one (built-in or saved on Scan Policies), else
    the stored policy of its cadence."""
    if profile in PROFILES:
        return _copy(PROFILES[profile])
    cp = custom_profiles().get(profile) if profile else None
    if cp:
        return _copy(cp["steps"])
    pol = get(cadence or "ondemand")
    cp = assigned_profile(cadence or "ondemand", pol)
    if cp:   # the policy was switched to a saved profile: its rates go with it (effective_settings reads _profile)
        pol["_profile"] = cp["key"]
    return pol


# ------------------------------------------------------------------ saved profiles (Scan Policies → profile builder)
# A saved profile is a base profile (fast … complete) with its own step toggles and, optionally, its own packet rates
# and sweep size. Its key (a lower-case slug, never a built-in key) is what a run, a seed or the Scan Console names.
# Its steps are read over its base profile, so a step added to the pipeline later gets the base profile's choice.
CUSTOM_SCHEMA = """CREATE TABLE IF NOT EXISTS scan_profiles_custom (
  key TEXT PRIMARY KEY, label TEXT NOT NULL, base TEXT NOT NULL, steps TEXT NOT NULL, tuning TEXT NOT NULL DEFAULT '{}',
  created_at TEXT, updated_at TEXT, updated_by TEXT);"""
# settings a saved profile may set for its own runs (exact values, unlike PROFILE_TUNING's lower-only limits):
# key → (min, max). fast_rate = discovery packets/sec, rate_limit = nmap --min-rate, verify_workers = nmaps at once
CUSTOM_TUNING = {"fast_rate": (10, 100000), "rate_limit": (10, 100000), "warm_top_ports": (10, 65535),
                 "verify_workers": (1, 64)}


def custom_profiles():
    """{key: {key, label, base, steps, tuning}} of the saved profiles, by label. A row whose steps no longer validate
    is left out (a run naming it then falls back to its policy, never to a half-read profile)."""
    try:
        rows = db.rows("SELECT key, label, base, steps, tuning FROM scan_profiles_custom ORDER BY label COLLATE NOCASE")
    except Exception:  # noqa: BLE001 - an older database without the table: no saved profiles
        return {}
    out = {}
    for r in rows:
        try:
            steps, tuning = json.loads(r["steps"] or "{}"), json.loads(r["tuning"] or "{}")
        except ValueError:
            continue
        base = r["base"] if r["base"] in PROFILES else "standard"
        clean, errs = validate({**PROFILES[base], **_migrate(steps if isinstance(steps, dict) else {})})
        if errs:
            continue
        tune = {k: str(v) for k, v in (tuning if isinstance(tuning, dict) else {}).items()
                if k in CUSTOM_TUNING and str(v).strip()}
        out[r["key"]] = {"key": r["key"], "label": r["label"], "base": base, "steps": clean, "tuning": tune}
    return out


def is_profile(name):
    """True for a built-in profile key or a saved profile's key."""
    return bool(name) and (name in PROFILES or name in custom_profiles())


def assigned_profile(cadence, pol=None):
    """The saved profile a policy was switched to on Scan Policies (setting policy_profile_<cadence>), while the stored
    policy still has exactly its steps; else None."""
    key = (db.get_settings().get(f"policy_profile_{cadence}") or "").strip()
    cp = custom_profiles().get(key) if key else None
    if not cp:
        return None
    pol = get(cadence) if pol is None else pol
    return cp if all(pol.get(k) == v for k, v in cp["steps"].items()) else None


def custom_for_policy(pol):
    """The saved profile whose steps are exactly this policy (a cadence switched to it on Scan Policies), or None."""
    for cp in custom_profiles().values():
        if all(pol.get(k) == v for k, v in cp["steps"].items()):
            return cp
    return None


SCHEMA = """CREATE TABLE IF NOT EXISTS scan_policies (
  cadence TEXT PRIMARY KEY, steps TEXT NOT NULL, updated_at TEXT, updated_by TEXT);"""


def init_schema(c):
    """Create the policy table, the scans.policy column (which policy a scan ran) and scans.scan_profile (the profile
    a run was started with — empty when it ran its policy as stored), plus remote_jobs.profile for a queued scan."""
    c.executescript(SCHEMA + CUSTOM_SCHEMA)
    tcols = {r[1] for r in c.execute("PRAGMA table_info(targets)")}
    if tcols and "scan_profile" not in tcols:   # the profile a seed's scans use ("" = its policy)
        c.execute("ALTER TABLE targets ADD COLUMN scan_profile TEXT NOT NULL DEFAULT ''")
    cols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
    if "policy" not in cols:
        c.execute("ALTER TABLE scans ADD COLUMN policy TEXT")
    if "scan_profile" not in cols:
        c.execute("ALTER TABLE scans ADD COLUMN scan_profile TEXT")
    rcols = {r[1] for r in c.execute("PRAGMA table_info(remote_jobs)")}
    if rcols and "profile" not in rcols:
        c.execute("ALTER TABLE remote_jobs ADD COLUMN profile TEXT")


def _copy(p):
    return json.loads(json.dumps(p))


def _label(key):
    return next((st["label"] for st in STEPS if st["key"] == key), key)


def validate(pol):
    """(clean policy, [errors]). Every step key must be present with the right type; unknown keys are refused."""
    if not isinstance(pol, dict):
        return None, ["policy must be an object"]
    # the per-source choices came later: a policy (or API caller) without them runs every source, as before
    pol = {**{k: list(TOOL_STEPS[k]) for k in ("reputation_feeds", "osint_sources")}, "nmap_mode": "standard", **pol}
    if "screenshots" not in pol and "mirror" in pol:   # added later: a policy without it keeps what `mirror` did
        pol["screenshots"] = pol["mirror"]
    unknown = sorted(set(pol) - set(STEP_KEYS))
    missing = [k for k in STEP_KEYS if k not in pol]
    if unknown or missing:
        return None, [f"unknown step: {unknown[0]}" if unknown else f"missing step: {missing[0]}"]
    errs, out = [], {}
    for k in BOOL_STEPS:
        if not isinstance(pol[k], bool):
            errs.append(f"{k} must be true or false")
        out[k] = pol[k]
    for k in REMOVED_STEPS:   # a removed engine switched on in a stored or posted policy is ignored, not an error
        out[k] = False
    if pol["ports"] not in PORT_CHOICES:
        errs.append("ports must be one of " + ", ".join(PORT_CHOICES))
    # top: the top ports + the major ports + every port seen open before · auto: the same, plus a full 65,535 sweep
    # for a host seen for the first time and every full_sweep_days (the Standard profile) · full: all 65,535 ports of
    # the live hosts on every scan (the Complete profile) · off: passive only.
    out["ports"] = pol["ports"]
    if pol["nmap_mode"] not in NMAP_MODES:
        errs.append("nmap_mode must be one of " + ", ".join(NMAP_MODES))
    out["nmap_mode"] = pol["nmap_mode"]
    if pol["deep"] not in DEEP_CHOICES:
        errs.append("deep must be one of " + ", ".join(DEEP_CHOICES))
    out["deep"] = pol["deep"]
    for k, allowed in TOOL_STEPS.items():
        v = pol[k]
        if isinstance(v, list):   # a removed tool (naabu) in a stored or posted policy is dropped, not an error
            v = [t for t in v if t not in REMOVED_TOKENS]
        if not isinstance(v, list) or any(not isinstance(t, str) or t not in allowed for t in v):
            errs.append(f"{k} must be a list of: " + ", ".join(allowed))
            v = []
        out[k] = [t for t in allowed if t in v]   # canonical order, no duplicates
    if errs:
        return None, errs
    if out["ports"] != "off" and not out["engines"]:
        errs.append("a port sweep needs a discovery engine (masscan or nmap)")
    if out["verify"] and out["ports"] == "off":
        errs.append("nmap verification needs a port sweep (off is not a sweep)")
    if not out["verify"]:
        on = [k for k in NEEDS_VERIFY if out[k]]
        if on:
            errs.append(f"{_label(on[0])} needs nmap verification switched on")
    if not (out["passive"] or out["ports"] != "off"):
        errs.append("a policy must run passive recon or a port sweep")
    return (None, errs) if errs else (out, [])


def _migrate(stored):
    """Policies saved by the older 4-cadence model kept `passive` as a bool and had no `engines` step."""
    st = {k: v for k, v in stored.items() if k in STEP_KEYS}
    for k in ("reputation_feeds", "osint_sources"):   # added later: a policy saved before them runs every source
        st.setdefault(k, list(TOOL_STEPS[k]))
    osl = st.get("osint_sources")
    if isinstance(osl, list):
        old_full = [t for t in OSINT_SOURCES if t not in NEW_OSINT_SOURCES]
        old_fast = [t for t in FAST_OSINT if t not in NEW_OSINT_SOURCES]
        if [t for t in OSINT_SOURCES if t in osl] in (old_full, old_fast) and not set(NEW_OSINT_SOURCES) & set(osl):
            st["osint_sources"] = [t for t in OSINT_SOURCES if t in osl or t in NEW_OSINT_SOURCES]
    if isinstance(st.get("passive"), bool):
        st["passive"] = list(PASSIVE_TOOLS) if st["passive"] else []
    if "screenshots" not in st and "mirror" in st:
        st["screenshots"] = st["mirror"]
    return st


def get_all():
    """{policy: steps}: the stored policy over the default (a step added later gets its default)."""
    out = {k: _copy(v) for k, v in DEFAULTS.items()}
    for r in db.rows("SELECT cadence, steps FROM scan_policies"):
        if r["cadence"] not in out:
            continue   # daily / monthly / first from the older model are no longer used
        try:
            stored = json.loads(r["steps"] or "{}")
        except ValueError:
            continue
        if all(stored.get(k) == v for k, v in _OLD_DEFAULT.items()) and "screenshots" not in stored:
            continue   # the old all-tools default, saved untouched: it reads as today's default (Standard)
        merged, errs = validate({**out[r["cadence"]], **_migrate(stored)})
        if not errs and all(merged.get(k) == v for k, v in _COMPLETE_BEFORE_ZAP.items()):
            merged = _copy(PROFILES["complete"])
        if not errs:
            for name, prof in _PROFILES_NO_NUCLEI.items():
                if all(merged.get(k) == v for k, v in prof.items()):
                    merged = _copy(PROFILES[name])
                    break
        if not errs:
            out[r["cadence"]] = merged
    return out


def get(cadence):
    return get_all().get(cadence) or _copy(DEFAULTS["ondemand"])


def save(updates, who=""):
    """Validate and store {policy: partial-or-whole steps}. Returns (all policies, {policy: [errors]}).
    Nothing is written unless every policy in the request is valid."""
    if not isinstance(updates, dict) or not updates:
        return None, {"_": ["send {policy: {step: value}} for at least one policy"]}
    current = get_all()
    clean, errors = {}, {}
    for cad, pol in updates.items():
        if cad not in CADENCES:
            errors[str(cad)[:40]] = [f"unknown policy (use {', '.join(CADENCES)})"]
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
    """{policy: {updated_at, updated_by}} for the policies an operator has edited."""
    return {r["cadence"]: {"updated_at": r["updated_at"], "updated_by": r["updated_by"]}
            for r in db.rows("SELECT cadence, updated_at, updated_by FROM scan_policies") if r["cadence"] in CADENCES}


def cadence_for(target, s=None, now=None):
    """Every scheduled scan runs the weekly policy."""
    return "weekly"


# ------------------------------------------------------------------ applying a policy to one scan
def _tune(e, profile):
    """Apply PROFILE_TUNING[profile] to the settings dict e (see PROFILE_TUNING for the rules)."""
    for key, val in (PROFILE_TUNING.get(profile) or {}).items():
        cur = str(e.get(key) if e.get(key) is not None else "").strip()
        if key.endswith("_timeout") or key == "warm_top_ports":
            try:
                e[key] = str(min(int(float(cur)), int(val)) if cur else int(val))
            except ValueError:
                e[key] = str(val)
        elif key.endswith("_workers"):
            try:
                e[key] = str(max(int(float(cur)), int(val)) if cur else int(val))
            except ValueError:
                e[key] = str(val)
        elif not cur:
            e[key] = str(val)


def effective_settings(s, pol, profile=None):
    """Settings with every tool step set by the policy. The policy is the single authority on WHICH tools run (the
    per-tool switches left Settings): a stale "off" from an older Settings page can no longer block a tool the policy
    runs. What still gates a tool: it must be installed, and a keyed source still needs its API key.
    `profile` (or, when None, the profile the policy matches exactly) also applies that profile's PROFILE_TUNING:
    Fast and Medium tighten the per-tool limits and raise host parallelism."""
    e = dict(s)
    profile = profile or pol.get("_profile")   # for_run marks a policy that runs a saved profile
    cp = custom_profiles().get(profile) if profile and profile not in PROFILES else None
    if cp is None and profile not in PROFILES and profile_of(pol) == "custom":
        cp = custom_for_policy(pol)
    if cp:   # a saved profile: its base profile's tuning, then its own rates / sweep size exactly
        _tune(e, cp["base"])
        e.update(cp["tuning"])
    else:
        _tune(e, profile if profile in PROFILES else profile_of(pol))

    def gate(flag, key):
        e[key] = "1" if flag else "0"
    passive = set(pol["passive"])
    gate(bool(passive), "passive_enabled")
    feeds = pol.get("reputation_feeds", list(REPUTATION_TOKENS))
    e["passive_sources"] = ",".join([t for t in ("internetdb", "crtsh") if t in passive]
                                    + ([t for t in REPUTATION_TOKENS if t in feeds] if "reputation" in passive else []))
    gate("subfinder" in passive, "subfinder_enabled")
    e["amass_enabled"] = "0"   # not used: has a Pastebin source (egress.py)
    gate("dnsx" in passive, "dnsx_enabled")
    gate("takeover" in passive, "takeover_enabled")
    chosen = set(pol.get("osint_sources", list(OSINT_SOURCES))) if "osint" in passive else set()
    for k in [k for k in s if k.startswith("osint_")] + ["gau_enabled", "findomain_enabled"]:
        gate("osint" in passive, k)
    for src, key in OSINT_SWITCH.items():
        gate(src in chosen, key)
    for src, key in OSINT_KEYED.items():   # a keyed source runs when its key is set: an unchosen one gets no key
        if src not in chosen:
            e[key] = ""
    gate(pol["ports"] != "off", "fast_enabled")
    eng = pol["engines"]
    e["tcp_discovery_engine"] = eng[0] if eng else "masscan"
    e["nmap_mode"] = pol.get("nmap_mode") or "standard"
    if pol["ports"] != "off" or pol["verify"] or pol["udp"]:
        e["nmap_enabled"] = "1"   # verification, UDP and the ping stage of a full sweep all need nmap
    gate(pol["verify"], "active_enabled")
    gate(pol["udp"], "udp_enabled")
    gate(pol["katana"], "katana_enabled")
    gate(pol["nuclei"], "nuclei_enabled")   # always -ni / -duc, callback templates deleted (egress.py)
    web = set(pol["web"])
    gate(bool(web), "enrich_enabled")
    for t in WEB_TOOLS:
        gate(t in web, f"{t}_enabled")
    shots = pol.get("screenshots", pol["mirror"])
    gate(shots, "screenshot_enabled")
    gate(shots, "snapshot_enabled")
    gate(pol["mirror"], "mirror_enabled")
    if not pol["mirror"]:
        e["page_shots_per_host"] = "0"   # crawled-page screenshots belong to the mirror step (one Chromium per page)
    e["bbot_enabled"] = "0"     # removed: can call OAST services (egress.BANNED_TOOLS)
    e["policy_sweep"] = pol["ports"]
    e["policy_deep"] = pol["deep"]
    e["policy_identity"] = "1" if pol["identity"] else "0"
    return e


def summary(cadence, pol, s=None):
    """One plain-language sentence: "Scan now: passive recon (…), a top-1000 port sweep, …"."""
    s = s or {}
    top = s.get("warm_top_ports") or "1000"
    parts = []
    if pol["passive"]:
        parts.append("passive recon (" + ", ".join(PASSIVE_LABEL[t] for t in pol["passive"]) + ")")
    eng = " + ".join(pol["engines"]) or "no engine"
    if pol["ports"] == "top":
        parts.append(f"a top-{top} port sweep with {eng}")
    elif pol["ports"] == "auto":
        parts.append(f"a top-{top} port sweep with {eng}, and a full 65,535-port sweep when this seed is due")
    elif pol["ports"] == "full":
        parts.append(f"a full 65,535-port sweep of the live hosts with {eng}")
    if pol["verify"]:
        parts.append("nmap verification")
    for k, name in (("udp", "UDP"), ("katana", "katana crawl"), ("nuclei", "nuclei templates")):
        if pol[k]:
            parts.append(name)
    if pol["web"]:
        parts.append("web / TLS (" + ", ".join(WEB_LABEL.get(t, t) for t in pol["web"]) + ")")
    if pol.get("screenshots", pol["mirror"]):
        parts.append("landing-page screenshots")
    if pol["mirror"]:
        parts.append("site mirror with page screenshots")
    if pol["identity"]:
        parts.append("identity")
    if pol["deep"] == "on":
        parts.append("a deep scan")
    elif pol["deep"] == "due":
        parts.append("a deep scan when one is due")
    body = ", ".join(parts[:-1]) + (" and " if len(parts) > 1 else "") + parts[-1] if parts else "nothing"
    return f"{CADENCE_LEAD[cadence]}: {body}."


def _commands(pols, s):
    """{policy: {step: [commands]}} built by the pipeline's own command builders (scanner.command_preview)."""
    from . import scanner   # lazy: scanner imports this module
    out = {}
    for k in CADENCES:
        try:
            out[k] = scanner.command_preview(pols[k], s)
        except Exception as e:  # noqa: BLE001 - a preview must never take the policies page down
            out[k] = {"_error": [{"tool": "", "cmd": f"preview unavailable: {e}", "kind": "http", "note": ""}]}
    return out


def _profile_commands(name, s):
    """{step: [commands]} a run of this profile would start (same builders as the policies' Command view)."""
    from . import scanner   # lazy: scanner imports this module
    try:
        return scanner.command_preview(PROFILES[name], s)
    except Exception as e:  # noqa: BLE001 - a preview must never take the policies page down
        return {"_error": [{"tool": "", "cmd": f"preview unavailable: {e}", "kind": "http", "note": ""}]}


def profiles_brief():
    """[{key, label, note}] in PROFILE_ORDER: what a profile picker (Scan now / re-run) lists."""
    return ([{"key": k, "label": PROFILE_LABEL[k], "note": PROFILE_NOTE[k]} for k in PROFILE_ORDER]
            + [{"key": k, "label": cp["label"], "note": f"Saved profile, based on {PROFILE_LABEL[cp['base']]}", "custom": True}
               for k, cp in custom_profiles().items()])


def overview(s=None):
    """What GET /api/easm/policies returns."""
    s = s or db.get_settings()
    pols = get_all()
    seeds = [{"id": t["id"], "value": t["value"], "label": t["label"], "schedule_minutes": t["schedule_minutes"],
              "last_scan_at": t["last_scan_at"], "last_attempt": t["last_attempt"]}
             for t in db.rows("""SELECT id, value, label, schedule_minutes, last_scan_at,
                                        NULLIF(MAX(COALESCE((SELECT MAX(started_at) FROM scans s WHERE s.target_id=t.id), ''),
                                                   COALESCE(t.last_attempt_at, '')), '') last_attempt
                                 FROM targets t WHERE enabled=1 ORDER BY id LIMIT 200""")]
    return {
        "cadences": [{"key": k, "label": CADENCE_LABEL[k], "note": DEFAULT_NOTES[k]} for k in CADENCES],
        "steps": STEPS, "policies": pols, "defaults": {k: _copy(v) for k, v in DEFAULTS.items()},
        "profiles": [{"key": k, "label": PROFILE_LABEL[k], "note": PROFILE_NOTE[k], "steps": _copy(v),
                      "tuning": dict(PROFILE_TUNING.get(k) or {}), "commands": _profile_commands(k, s)}
                     for k, v in PROFILES.items()],
        "profile_of": {k: profile_of(pols[k]) for k in CADENCES},
        "summaries": {k: summary(k, pols[k], s) for k in CADENCES},
        "meta": meta(), "seeds": seeds, "week_days": WEEK_DAYS,
        "weekly_enabled": s.get("weekly_scan_enabled") == "1",
        "commands": _commands(pols, s),
        "settings": {k: s.get(k) for k in ("full_sweep_days", "warm_top_ports", "bbot_enabled", "bbot_active", "fast_rate", "full_sweep_one_stage_max",
                                           "auto_scan_minutes", "first_scan_deep", "deep_scan_biweekly", "deep_scan_engine")},
    }
