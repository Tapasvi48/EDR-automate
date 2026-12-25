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
             "confirms, versions and closes; safe NSE scripts test for Heartbleed, SMBv1 "
             "and the other probe-proven weaknesses (no CVE is claimed from a version alone)."},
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
            "scripts) on what is open, the web title / technology / headers and the TLS "
            "certificate, and the owner lookup. Tight per-tool limits and more hosts at once. No sub-domain search, UDP, "
            "crawl, screenshots, sslscan / testssl, nikto or ZAP.",
    "basic": "Fastest, for 1,000-2,000 addresses a day: top 1,000 + major ports (no full sweep), nmap fast mode (light "
             "versions + the safe vulnerability scripts), httpx and the tlsx TLS "
             "certificate on web ports, InternetDB and the owner lookup. No UDP, crawl, sslscan / testssl, nikto, "
             "screenshots, reputation feeds or OSINT archives.",
    "standard": "Fast and enough for a normal external scan: every passive source except the slow URL archives, the top "
                "1,000 ports plus the major ports and every port seen open before (a full 65,535 sweep for new hosts and "
                "every full_sweep_days), nmap verification, UDP, a short katana crawl, nuclei templates, httpx / tlsx / sslscan, testssl on each host's first TLS port "
                "and landing-page screenshots. No nikto, OWASP ZAP, deeper whatweb, wafw00f, site mirror or deep scan.",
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
    # versions, the safe vulnerability scripts, no OS guess), httpx and tlsx on web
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
    """A profile chosen for one run (Scan now / Run now / re-run) or for a seed: the profile key, or None for "the
    policy's own steps" (missing, empty, "policy" or "default"). A built-in key or the key of a saved profile
    (scan_profiles) is accepted; an unknown name raises ValueError with a message for the API."""
    if name is None:
        return None
    key = str(name).strip().lower()
    if key in ("", "policy", "default", "none"):
        return None
    if not is_profile(key):
        raise ValueError("profile must be one of: " + ", ".join(PROFILE_ORDER)
                         + " or the key of a saved profile (or leave it out for the policy)")
    return key


PROFILE_SOURCES = ("run", "seed", "cadence")
SOURCE_LABEL = {"run": "chosen for this run", "seed": "the seed's own profile", "cadence": "the cadence policy"}


def parse_run_choice(value):
    """What a Scan now / Run now / re-run asks for, as (choice, key):
    ("seed", None)  — missing, empty, "seed" or "own": each seed's own profile, else the On-demand policy (the default);
    ("policy", None) — "policy", "default", "none", "cadence" or "ondemand": the On-demand policy as saved, ignoring
                       the seeds' own profiles;
    ("profile", key) — a built-in or saved profile key, for every seed of the run.
    An unknown name raises ValueError with a message for the API."""
    key = str(value if value is not None else "").strip().lower()
    if key in ("", "seed", "own"):
        return "seed", None
    if key in ("policy", "default", "none", "cadence", "ondemand"):
        return "policy", None
    if not is_profile(key):
        raise ValueError("profile must be one of: " + ", ".join(PROFILE_ORDER) + ", the key of a saved profile, \"seed\" "
                         "(each seed's own profile — the default) or \"policy\" (the On-demand policy)")
    return "profile", key


def run_plan(seeds, choice, key=None, mode="full", cadence="ondemand"):
    """[{target_id, label, value, profile, profile_name, profile_source}]: the profile each seed of a run actually
    runs with (`seeds` are rows with id / label / value / scan_profile). profile is the cadence's profile key
    ("custom" when its steps match none) when profile_source is "cadence"; a passive / fast run names no profile
    (profile and profile_source None)."""
    names = {p["key"]: p["name"] for p in list_profiles()}
    cad_key = cadence_profile_key(cadence)
    cad_name = names.get(cad_key) or f"{CADENCE_LABEL.get(cadence, cadence)} policy (custom steps)"
    out = []
    for t in seeds:
        row = {"target_id": t.get("id"), "label": t.get("label") or t.get("value"), "value": t.get("value")}
        if mode != "full":
            row.update(profile=None, profile_name="", profile_source=None)
        elif choice == "profile" and key:
            row.update(profile=key, profile_name=names.get(key, key), profile_source="run")
        else:
            own = seed_profile(t, set(names)) if choice == "seed" else None
            if own:
                row.update(profile=own, profile_name=names.get(own, own), profile_source="seed")
            else:
                row.update(profile=cad_key, profile_name=cad_name, profile_source="cadence")
        out.append(row)
    return out


def scan_profile_label(row, names=None):
    """A scans row's "which profile ran" for display: the chosen / seed profile's name, else "<cadence> policy"."""
    key = str((row or {}).get("scan_profile") or "").strip().lower()
    if key:
        names = names if names is not None else {p["key"]: p["name"] for p in list_profiles()}
        return names.get(key) or key
    pol = (row or {}).get("policy")
    return f"{CADENCE_LABEL.get(pol, pol)} policy" if pol else ""


def for_run(cadence, profile=None):
    """The steps one run takes: the chosen profile's (built-in or saved) when the run names one, else the stored
    policy of its cadence (which may itself follow a profile, see `save`)."""
    if profile in PROFILES:
        return _copy(PROFILES[profile])
    if profile:
        prof = get_profile(profile)
        if prof:
            return prof["steps"]
    return get(cadence or "ondemand")


def run_profile(cadence, profile=None):
    """The profile whose tuning a run applies: the one chosen for the run, else the profile the cadence follows
    (None when the cadence keeps its own steps — effective_settings then matches the steps to a built-in)."""
    if profile and is_profile(profile):
        return profile
    return cadence_profiles().get(cadence or "ondemand") or None


def run_settings(s, cadence, profile=None):
    """Settings for one run of `cadence` with an optional chosen profile: the steps (for_run) and the tuning of the
    profile in effect (run_profile). The one call the worker, a remote job and a laptop push all make."""
    return effective_settings(s, for_run(cadence, profile), run_profile(cadence, profile))


SCHEMA = """CREATE TABLE IF NOT EXISTS scan_policies (
  cadence TEXT PRIMARY KEY, steps TEXT NOT NULL, updated_at TEXT, updated_by TEXT, profile TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS scan_profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL, description TEXT DEFAULT '',
  steps TEXT NOT NULL, tuning TEXT DEFAULT '{}', based_on TEXT DEFAULT '', created_at TEXT, created_by TEXT,
  updated_at TEXT, updated_by TEXT);"""


def init_schema(c):
    """Create the policy table, the scans.policy column (which policy a scan ran) and scans.scan_profile (the profile
    a run was started with — empty when it ran its policy as stored), plus remote_jobs.profile for a queued scan."""
    c.executescript(SCHEMA)
    cols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
    if "policy" not in cols:
        c.execute("ALTER TABLE scans ADD COLUMN policy TEXT")
    if "scan_profile" not in cols:
        c.execute("ALTER TABLE scans ADD COLUMN scan_profile TEXT")
    # why the run used its steps: run (a profile chosen for that run), seed (the seed's own profile) or cadence (the
    # cadence policy as saved — scans.policy says which); empty for a passive / fast run and older rows
    if "profile_source" not in cols:
        c.execute("ALTER TABLE scans ADD COLUMN profile_source TEXT")
    rcols = {r[1] for r in c.execute("PRAGMA table_info(remote_jobs)")}
    if rcols and "profile" not in rcols:
        c.execute("ALTER TABLE remote_jobs ADD COLUMN profile TEXT")
    # a cadence policy may follow a profile (built-in or saved): its key, empty = the policy keeps its own steps
    if "profile" not in {r[1] for r in c.execute("PRAGMA table_info(scan_policies)")}:
        c.execute("ALTER TABLE scan_policies ADD COLUMN profile TEXT DEFAULT ''")
    # a seed's own scan profile (scheduled and Scan-now runs of it use it); empty = the cadence policy. Not the
    # older targets.profile column, which named the long-gone nmap presets and is no longer read.
    tcols = {r[1] for r in c.execute("PRAGMA table_info(targets)")}
    if tcols and "scan_profile" not in tcols:
        c.execute("ALTER TABLE targets ADD COLUMN scan_profile TEXT DEFAULT ''")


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
    for cad, key in cadence_profiles().items():   # a cadence that follows a profile runs that profile's steps today
        prof = get_profile(key)
        if prof:
            out[cad] = prof["steps"]
    return out


def get(cadence):
    return get_all().get(cadence) or _copy(DEFAULTS["ondemand"])


def save(updates, who=""):
    """Validate and store {policy: partial-or-whole steps}. Returns (all policies, {policy: [errors]}).
    A policy's value may instead be a profile key (built-in or saved): the policy then FOLLOWS that profile — it runs
    the profile's steps as they are when it runs, so an edit to the profile reaches it — and a copy of the steps is
    stored, kept if the profile is later deleted. Sending steps (an object) stops following a profile.
    Nothing is written unless every policy in the request is valid."""
    if not isinstance(updates, dict) or not updates:
        return None, {"_": ["send {policy: {step: value}} for at least one policy"]}
    current = get_all()
    clean, errors, links = {}, {}, {}
    for cad, pol in updates.items():
        if cad not in CADENCES:
            errors[str(cad)[:40]] = [f"unknown policy (use {', '.join(CADENCES)})"]
            continue
        if isinstance(pol, str):
            try:
                key = check_profile(pol)
            except ValueError as exc:
                errors[cad] = [str(exc)]
                continue
            if key:
                clean[cad], links[cad] = get_profile(key)["steps"], key
            else:   # "" / "policy": stop following a profile, keep today's steps as the policy's own
                clean[cad], links[cad] = current[cad], ""
            continue
        if not isinstance(pol, dict):
            errors[cad] = ["policy must be an object or a profile key"]
            continue
        bad = sorted(set(pol) - set(STEP_KEYS))
        if bad:
            errors[cad] = [f"unknown step: {bad[0]}"]
            continue
        ok, errs = validate({**current[cad], **pol})
        if errs:
            errors[cad] = errs
        else:
            clean[cad], links[cad] = ok, ""
    if errors:
        return None, errors
    c = db.get_conn()
    for cad, pol in clean.items():
        c.execute("""INSERT INTO scan_policies(cadence, steps, updated_at, updated_by, profile) VALUES (?,?,?,?,?)
                     ON CONFLICT(cadence) DO UPDATE SET steps=excluded.steps, updated_at=excluded.updated_at,
                     updated_by=excluded.updated_by, profile=excluded.profile""",
                  (cad, json.dumps(pol), db.iso(), str(who or "")[:80], links.get(cad, "")))
    c.commit()
    return get_all(), {}


def cadence_profiles():
    """{cadence: profile key} for the cadence policies that follow a profile which still exists."""
    out = {}
    for r in _safe_rows("SELECT cadence, profile FROM scan_policies WHERE COALESCE(profile,'')<>''"):
        key = str(r.get("profile") or "").strip().lower()
        if r.get("cadence") in CADENCES and key and is_profile(key):
            out[r["cadence"]] = key
    return out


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
    if profile in PROFILES or not profile:
        _tune(e, profile if profile in PROFILES else profile_of(pol))
    else:   # a saved profile: its own tuning values replace the settings they name (see TUNING_KEYS)
        prof = get_profile(profile)
        if prof is None:   # deleted since the run was queued: tune as the steps' own built-in, if any
            _tune(e, profile_of(pol))
        for key, val in ((prof or {}).get("tuning") or {}).items():
            e[key] = str(val)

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
            out[k] = scanner.command_preview(pols[k], s, profile=cadence_profiles().get(k))
        except Exception as e:  # noqa: BLE001 - a preview must never take the policies page down
            out[k] = {"_error": [{"tool": "", "cmd": f"preview unavailable: {e}", "kind": "http", "note": ""}]}
    return out


def _profile_commands(name, s):
    """{step: [commands]} a run of this profile would start (same builders as the policies' Command view)."""
    from . import scanner   # lazy: scanner imports this module
    try:
        prof = get_profile(name)
        return scanner.command_preview(prof["steps"], s, profile=name)
    except Exception as e:  # noqa: BLE001 - a preview must never take the policies page down
        return {"_error": [{"tool": "", "cmd": f"preview unavailable: {e}", "kind": "http", "note": ""}]}


def profiles_brief():
    """[{key, label, note, builtin}]: what a profile picker (Scan now / re-run / a seed) lists — the built-ins in
    PROFILE_ORDER, then the saved profiles by name."""
    return [{"key": p["key"], "label": p["name"], "note": p["description"], "builtin": p["builtin"]}
            for p in list_profiles()]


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
        "profiles": [{"key": p["key"], "label": p["name"], "note": p["description"], "steps": p["steps"],
                      "tuning": p["tuning"], "builtin": p["builtin"], "commands": _profile_commands(p["key"], s)}
                     for p in list_profiles()],
        "profile_of": {k: cadence_profile_key(k) for k in CADENCES},
        "cadence_profiles": {k: cadence_profiles().get(k, "") for k in CADENCES},
        "summaries": {k: summary(k, pols[k], s) for k in CADENCES},
        "meta": meta(), "seeds": seeds, "week_days": WEEK_DAYS,
        "weekly_enabled": s.get("weekly_scan_enabled") == "1",
        "commands": _commands(pols, s),
        "settings": {k: s.get(k) for k in ("full_sweep_days", "warm_top_ports", "bbot_enabled", "bbot_active", "scan_rate_pps", "fast_rate",
                                           "masscan_wait", "full_sweep_one_stage_max", "full_sweep_one_stage_secs", "full_sweep_max_minutes",
                                           "auto_scan_minutes", "first_scan_deep", "deep_scan_biweekly", "deep_scan_engine")},
    }


# ------------------------------------------------------------------ named profiles (built-in + saved)
# The five built-ins (PROFILES) are read-only templates: they are not stored, they can be run, chosen for a seed or a
# cadence, previewed and copied ("save as"). Saved profiles live in scan_profiles: an operator creates, renames,
# edits, duplicates and deletes them. A saved profile's `key` is fixed when it is made (seeds, cadences and past scans
# keep naming it); its name can change. Its steps have the shape of a PROFILES entry and pass `validate`.
#
# A saved profile may carry tuning: {setting: value} for the per-tool time limits, worker counts, packet rates and
# port lists (TUNING_KEYS). Unlike the built-ins' PROFILE_TUNING (which only tightens limits and raises pools), a
# saved profile's value REPLACES the setting for its runs, so an operator can lower masscan's rate (fast_rate /
# rate_limit) for one profile, or raise it.
import re as _re
import sqlite3 as _sqlite3

KEY_RX = _re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
RESERVED_KEYS = frozenset(PROFILES) | {"policy", "default", "none", "custom", "all", "new", "steps", "preview", "seed",
                                       "own", "cadence",
                                       *CADENCES}
NAME_MAX, DESC_MAX = 80, 600
_TUNE_RX = _re.compile(r"(_timeout|_workers|_parallel|_rate)$")
_TUNE_EXTRA = ("rate_limit", "warm_top_ports", "full_sweep_days", "mirror_pages_per_host", "nmap_version_intensity",
               "ident_max_ports")
_TUNE_PORTS = ("tcp_major_ports", "udp_major_ports", "verify_major_ports", "udp_ports")


def tuning_keys():
    """{setting: "int" | "ports"} a saved profile may tune: every time limit, worker / parallel count and packet
    rate in db.DEFAULT_SETTINGS, plus a few sweep sizes and the port lists. Read from the settings themselves, so a
    limit added later is tunable without a change here. Credentials never are."""
    out = {}
    for k in db.DEFAULT_SETTINGS:
        if k in db.SECRET_SETTINGS:
            continue
        if k in _TUNE_PORTS:
            out[k] = "ports"
        elif _TUNE_RX.search(k) or k in _TUNE_EXTRA:
            out[k] = "int"
    return out


def validate_tuning(tuning):
    """(clean {setting: str}, [errors]). An int setting takes a whole number 0-10,000,000 (a rate at least 1); a
    port list takes comma-separated ports 1-65535 (or empty = the built-in list). null / "" drops the key."""
    if tuning in (None, ""):
        return {}, []
    if not isinstance(tuning, dict):
        return None, ["tuning must be an object {setting: value}"]
    keys, out, errs = tuning_keys(), {}, []
    for k, v in tuning.items():
        if k not in keys:
            errs.append(f"tuning: {str(k)[:60]} is not a setting a profile can tune")
            continue
        if v is None or (isinstance(v, str) and not v.strip()):
            if keys[k] == "ports" and v == "":
                out[k] = ""
            continue
        if keys[k] == "ports":
            parts = [x.strip() for x in str(v).split(",") if x.strip()]
            if not all(x.isdigit() and 1 <= int(x) <= 65535 for x in parts) or len(parts) > 4096:
                errs.append(f"tuning: {k} must be comma-separated ports 1-65535")
                continue
            out[k] = ",".join(str(int(x)) for x in dict.fromkeys(parts))
            continue
        if k == "nmap_version_intensity":
            # nmap -sV takes --version-light, its full default, or --version-intensity 0-9; a larger number made nmap
            # refuse to start, so every host's verification failed on that profile's runs
            iv = str(v).strip().lower()
            if isinstance(v, bool) or not (iv in ("light", "full") or (iv.isdigit() and int(iv) <= 9)):
                errs.append(f"tuning: {k} must be light, full or a number 0-9")
                continue
            out[k] = iv
            continue
        if isinstance(v, bool):
            errs.append(f"tuning: {k} must be a whole number")
            continue
        try:
            n = int(str(v).strip()) if not isinstance(v, (int, float)) else int(v)
            if isinstance(v, float) and v != int(v):
                raise ValueError
        except (TypeError, ValueError):
            errs.append(f"tuning: {k} must be a whole number")
            continue
        low = 1 if k.endswith("_rate") or k == "rate_limit" or k.endswith("_workers") else 0
        if not low <= n <= 10_000_000:
            errs.append(f"tuning: {k} must be between {low} and 10000000")
            continue
        out[k] = str(n)
    return (None, errs) if errs else (out, [])


def _safe_rows(sql, args=()):
    """db.rows that reads as empty before the schema exists (a settings-only call in a test or a tool)."""
    try:
        return db.rows(sql, args)
    except _sqlite3.OperationalError:
        return []


def _builtin(key):
    return {"key": key, "id": None, "name": PROFILE_LABEL[key], "description": PROFILE_NOTE[key], "builtin": True,
            "based_on": "", "steps": _copy(PROFILES[key]), "tuning": dict(PROFILE_TUNING.get(key) or {}),
            "tuning_mode": "limits", "created_at": None, "created_by": "", "updated_at": None, "updated_by": ""}


def _row_profile(r):
    try:
        raw = json.loads(r.get("steps") or "{}")
    except ValueError:
        raw = {}
    steps, errs = validate({**PROFILES["standard"], **_migrate(raw if isinstance(raw, dict) else {})})
    if errs:   # a stored profile that no longer validates (a step changed meaning) runs Standard rather than nothing
        steps = _copy(PROFILES["standard"])
    try:
        raw_t = json.loads(r.get("tuning") or "{}")
    except ValueError:
        raw_t = {}
    # keep the values that are still valid (a setting renamed or removed since the profile was saved is dropped)
    tuning = {}
    for k, v in (raw_t.items() if isinstance(raw_t, dict) else ()):
        ok, terr = validate_tuning({k: v})
        if not terr:
            tuning.update(ok)
    return {"key": r["key"], "id": r["id"], "name": r["name"], "description": r.get("description") or "",
            "builtin": False, "based_on": r.get("based_on") or "", "steps": steps, "tuning": tuning,
            "tuning_mode": "override", "created_at": r.get("created_at"), "created_by": r.get("created_by") or "",
            "updated_at": r.get("updated_at"), "updated_by": r.get("updated_by") or ""}


def get_profile(key):
    """One profile by key (built-in or saved) as a dict (see _builtin / _row_profile), or None."""
    key = str(key or "").strip().lower()
    if key in PROFILES:
        return _builtin(key)
    if not KEY_RX.match(key):
        return None
    rows = _safe_rows("SELECT * FROM scan_profiles WHERE key=?", (key,))
    return _row_profile(rows[0]) if rows else None


def is_profile(key):
    key = str(key or "").strip().lower()
    return key in PROFILES or (bool(KEY_RX.match(key)) and bool(_safe_rows("SELECT 1 FROM scan_profiles WHERE key=?", (key,))))


def list_profiles():
    """Every profile: the built-ins in PROFILE_ORDER, then the saved ones by name."""
    return [_builtin(k) for k in PROFILE_ORDER] + [
        _row_profile(r) for r in _safe_rows("SELECT * FROM scan_profiles ORDER BY LOWER(name), id")]


def profile_name(key):
    p = get_profile(key) if key else None
    return p["name"] if p else ""


def _slug(name):
    base = _re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:32] or "profile"
    if not base[0].isalnum():
        base = "p" + base
    key, n = base, 2
    while key in RESERVED_KEYS or is_profile(key):
        key, n = f"{base}-{n}"[:40], n + 1
    return key


def _clean_text(data, field, limit, required=False):
    v = data.get(field)
    if v is None:
        return None, ([f"{field} is required"] if required else [])
    v = " ".join(str(v).split())
    if required and not v:
        return None, [f"{field} must not be empty"]
    if len(v) > limit:
        return None, [f"{field} must be at most {limit} characters"]
    return v, []


def _name_taken(name, except_key=""):
    low = name.strip().lower()
    if any(PROFILE_LABEL[k].lower() == low for k in PROFILES):
        return True
    return bool(_safe_rows("SELECT 1 FROM scan_profiles WHERE LOWER(name)=? AND key<>?", (low, except_key)))


def create_profile(data, who=""):
    """data: {name, description?, key?, from?, steps?, tuning?}. `from` (a profile key, default "standard") is the
    starting point; `steps` (whole or partial) and `tuning` are laid over it. Returns (profile, [errors])."""
    if not isinstance(data, dict):
        return None, ["send {name, from?, steps?, tuning?, description?}"]
    name, errs = _clean_text(data, "name", NAME_MAX, required=True)
    if errs:
        return None, errs
    if _name_taken(name):
        return None, [f"a profile named {name!r} already exists"]
    desc, errs = _clean_text(data, "description", DESC_MAX)
    if errs:
        return None, errs
    src_key = str(data.get("from") or "standard").strip().lower()
    src = get_profile(src_key)
    if not src:
        return None, [f"from: no profile {src_key!r}"]
    key = str(data.get("key") or "").strip().lower()
    if key:
        if not KEY_RX.match(key):
            return None, ["key must be 1-40 characters: lower-case letters, digits, - and _ (starting with a letter or digit)"]
        if key in RESERVED_KEYS or is_profile(key):
            return None, [f"key {key!r} is already used or reserved"]
    else:
        key = _slug(name)
    steps_in = data.get("steps")
    if steps_in is not None and not isinstance(steps_in, dict):
        return None, ["steps must be an object {step: value}"]
    bad = sorted(set(steps_in or {}) - set(STEP_KEYS))
    if bad:
        return None, [f"unknown step: {bad[0]}"]
    steps, errs = validate({**src["steps"], **(steps_in or {})})
    if errs:
        return None, errs
    if "tuning" in data:
        tuning, errs = validate_tuning(data.get("tuning"))
        if errs:
            return None, errs
    else:   # a copy of a built-in starts with its tuning as plain values; a copy of a saved one with its values
        tuning = {k: str(v) for k, v in (src.get("tuning") or {}).items() if k in tuning_keys()}
    now = db.iso()
    c = db.get_conn()
    try:
        c.execute("""INSERT INTO scan_profiles(key, name, description, steps, tuning, based_on, created_at, created_by,
                                               updated_at, updated_by) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                  (key, name, desc if desc is not None else (f"Copy of {src['name']}." if data.get("from") else ""),
                   json.dumps(steps), json.dumps(tuning), src["key"], now, str(who or "")[:80], now, str(who or "")[:80]))
        c.commit()
    except _sqlite3.IntegrityError:
        return None, [f"key {key!r} is already used"]
    return get_profile(key), []


def update_profile(key, data, who=""):
    """Rename / re-describe / edit a saved profile. data: {name?, description?, steps? (whole or partial, merged
    onto the stored steps), tuning? (the whole tuning map: it replaces the stored one; {} clears it)}.
    Returns (profile, [errors]); a built-in is refused (copy it first)."""
    key = str(key or "").strip().lower()
    if key in PROFILES:
        return None, [f"{PROFILE_LABEL[key]} is a built-in profile and cannot be changed — duplicate it and edit the copy"]
    cur = get_profile(key)
    if not cur:
        return None, ["no such profile"]
    if not isinstance(data, dict) or not data:
        return None, ["send at least one of name, description, steps, tuning"]
    unknown = sorted(set(data) - {"name", "description", "steps", "tuning"})
    if unknown:
        return None, [f"unknown field: {unknown[0]}"]
    sets = {}
    if "name" in data:
        name, errs = _clean_text(data, "name", NAME_MAX, required=True)
        if errs:
            return None, errs
        if _name_taken(name, except_key=key):
            return None, [f"a profile named {name!r} already exists"]
        sets["name"] = name
    if "description" in data:
        desc, errs = _clean_text({"description": data["description"] or ""}, "description", DESC_MAX)
        if errs:
            return None, errs
        sets["description"] = desc
    if "steps" in data:
        if not isinstance(data["steps"], dict):
            return None, ["steps must be an object {step: value}"]
        bad = sorted(set(data["steps"]) - set(STEP_KEYS))
        if bad:
            return None, [f"unknown step: {bad[0]}"]
        steps, errs = validate({**cur["steps"], **data["steps"]})
        if errs:
            return None, errs
        sets["steps"] = json.dumps(steps)
    if "tuning" in data:
        tuning, errs = validate_tuning(data["tuning"])
        if errs:
            return None, errs
        sets["tuning"] = json.dumps(tuning)
    sets.update(updated_at=db.iso(), updated_by=str(who or "")[:80])
    c = db.get_conn()
    c.execute(f"UPDATE scan_profiles SET {', '.join(f'{k}=?' for k in sets)} WHERE key=?", [*sets.values(), key])
    c.commit()
    return get_profile(key), []


def duplicate_profile(key, name=None, who=""):
    """A saved copy of any profile (built-in or saved): its steps and tuning, named `name` or "<name> copy"."""
    src = get_profile(key)
    if not src:
        return None, ["no such profile"]
    if not name:
        base, n = f"{src['name']} copy", 2
        name = base
        while _name_taken(name):
            name, n = f"{base} {n}", n + 1
    return create_profile({"name": name, "from": src["key"], "description": src["description"]}, who=who)


def profile_usage(key):
    """{seeds: [{id, label, value, enabled}], seed_count, cadences: [cadence]} — who names this profile."""
    key = str(key or "").strip().lower()
    seeds = _safe_rows("SELECT id, label, value, enabled FROM targets WHERE LOWER(COALESCE(scan_profile,''))=? ORDER BY id",
                       (key,))
    cads = [r["cadence"] for r in _safe_rows("SELECT cadence FROM scan_policies WHERE LOWER(COALESCE(profile,''))=?", (key,))
            if r["cadence"] in CADENCES]
    return {"seeds": seeds[:500], "seed_count": len(seeds), "cadences": cads}


def usage_counts():
    """{profile key: {seeds: n, cadences: [..]}} for every profile some seed or cadence names (one query each)."""
    out = {}
    for r in _safe_rows("""SELECT LOWER(scan_profile) k, COUNT(*) n FROM targets WHERE COALESCE(scan_profile,'')<>''
                           GROUP BY LOWER(scan_profile)"""):
        out.setdefault(r["k"], {"seeds": 0, "cadences": []})["seeds"] = r["n"]
    for r in _safe_rows("SELECT cadence, LOWER(profile) k FROM scan_policies WHERE COALESCE(profile,'')<>''"):
        if r["cadence"] in CADENCES:
            out.setdefault(r["k"], {"seeds": 0, "cadences": []})["cadences"].append(r["cadence"])
    return out


def delete_profile(key, reassign=None, who=""):
    """Delete a saved profile. Refused while a seed or a cadence names it, unless `reassign` is given: "" moves
    them to the default (seeds: their cadence policy; a cadence keeps the profile's steps as its own), or another
    profile's key moves them to it. Returns ({deleted, reassigned_seeds, cadences}, [errors], usage-or-None)."""
    key = str(key or "").strip().lower()
    if key in PROFILES:
        return None, [f"{PROFILE_LABEL[key]} is a built-in profile and cannot be deleted"], None
    if not get_profile(key):
        return None, ["no such profile"], None
    use = profile_usage(key)
    in_use = bool(use["seed_count"] or use["cadences"])
    if in_use and reassign is None:
        where = []
        if use["seed_count"]:
            where.append(f"{use['seed_count']} seed(s)")
        if use["cadences"]:
            where.append("the " + " and ".join(CADENCE_LABEL[c] for c in use["cadences"]) + " policy")
        return None, [f"the profile is in use by {', '.join(where)} — choose a profile to move them to "
                      "(reassign), or the default"], use
    to = None
    if reassign is not None:
        try:
            to = check_profile(reassign)
        except ValueError as exc:
            return None, [f"reassign: {exc}"], use
        if to == key:
            return None, ["reassign must name another profile"], use
    c = db.get_conn()
    c.execute("UPDATE targets SET scan_profile=? WHERE LOWER(COALESCE(scan_profile,''))=?", (to or "", key))
    c.execute("UPDATE scan_policies SET profile=?, updated_at=?, updated_by=? WHERE LOWER(COALESCE(profile,''))=?",
              (to or "", db.iso(), str(who or "")[:80], key))
    if to:   # a cadence moved to another profile also stores that profile's steps as its fallback copy
        steps = json.dumps(get_profile(to)["steps"])
        c.execute("UPDATE scan_policies SET steps=? WHERE profile=?", (steps, to))
    c.execute("DELETE FROM scan_profiles WHERE key=?", (key,))
    c.commit()
    return {"deleted": key, "reassigned_to": to or "", "reassigned_seeds": use["seed_count"],
            "cadences": use["cadences"]}, [], None


# ------------------------------------------------------------------ which profile a seed's runs use
def seed_profile(target, known=None):
    """The profile a seed names (targets.scan_profile) when it still exists, else None (= the cadence policy).
    `target` is a row dict or a seed id; `known` (a set of profile keys) saves a lookup per seed in a loop."""
    if not isinstance(target, dict):
        rows = _safe_rows("SELECT scan_profile FROM targets WHERE id=?", (int(target),))
        target = rows[0] if rows else {}
    key = str(target.get("scan_profile") or "").strip().lower()
    if not key:
        return None
    return key if (key in known if known is not None else is_profile(key)) else None


def profile_keys():
    """Every profile key (built-in and saved)."""
    return set(PROFILES) | {r["key"] for r in _safe_rows("SELECT key FROM scan_profiles")}


def profiles_of_seeds(ids):
    """{profile key or "": [seed ids]} for these seeds, in first-seen order ("" = the cadence policy)."""
    ids = [int(x) for x in ids]
    named = {}
    for i in range(0, len(ids), 500):
        ch = ids[i:i + 500]
        for r in _safe_rows(f"SELECT id, scan_profile FROM targets WHERE id IN ({','.join('?' * len(ch))})", ch):
            if str(r.get("scan_profile") or "").strip():
                named[r["id"]] = str(r["scan_profile"]).strip().lower()
    valid = {k: is_profile(k) for k in set(named.values())}
    out = {}
    for tid in ids:
        k = named.get(tid, "")
        out.setdefault(k if valid.get(k) else "", []).append(tid)
    return out


def cadence_profile_key(cadence):
    """The profile a cadence policy runs: the one it follows, else the built-in its steps match, else "custom"."""
    return cadence_profiles().get(cadence) or profile_of(get(cadence))


def scheduler_on(s):
    try:
        return int(s.get("auto_scan_minutes") or 0) > 0 or s.get("weekly_scan_enabled") == "1"
    except (TypeError, ValueError):
        return s.get("weekly_scan_enabled") == "1"


def next_run(t, s, last_attempt=None):
    """When the scheduler next scans this seed (ISO time; the past = due on the next tick), or None when it will not
    (disabled, no repeat interval and the weekly schedule off, or the scheduler off). Mirrors scanner.due_targets
    (an interrupted run's earlier resume is not predicted)."""
    if not t.get("enabled") or not scheduler_on(s):
        return None
    weekly = s.get("weekly_scan_enabled") == "1"
    minutes = int(t.get("schedule_minutes") or 0)
    if not minutes and not weekly:
        return None
    minutes = minutes or WEEK_DAYS * 1440
    last = max([x for x in (t.get("last_scan_at"), last_attempt, t.get("last_attempt_at")) if x] or [""])
    if not last:
        return db.iso()
    try:
        from datetime import datetime, timedelta
        when = datetime.fromisoformat(str(last).replace("Z", "+00:00")) + timedelta(minutes=minutes)
    except ValueError:
        return None
    return db.iso(when)


def seed_schedule(rows, s=None):
    """Add to each seed row: scan_profile, scan_profile_name, ondemand_profile(+_name) (what Scan now runs),
    scheduled_profile(+_name) (what the next scheduled run runs), scheduled_source ("seed" | "weekly_policy"),
    next_scan_at. One pass of lookups for the whole list."""
    s = s or db.get_settings()
    names = {p["key"]: p["name"] for p in list_profiles()}
    cad = {c: cadence_profile_key(c) for c in CADENCES}
    cad_name = {c: names.get(k) or f"{CADENCE_LABEL[c]} policy (custom steps)" for c, k in cad.items()}
    last = {r["target_id"]: r["t"] for r in _safe_rows(
        "SELECT target_id, MAX(started_at) t FROM scans WHERE target_id IS NOT NULL GROUP BY target_id")}
    for r in rows:
        key = str(r.get("scan_profile") or "").strip().lower()
        own = key if key in names else ""
        r["scan_profile"] = key
        r["scan_profile_name"] = names.get(key, "") if own else ("" if not key else f"{key} (deleted)")
        r["scan_profile_missing"] = bool(key and not own)
        for c, field in (("ondemand", "ondemand_profile"), ("weekly", "scheduled_profile")):
            r[field] = own or cad[c]
            r[field + "_name"] = names[own] if own else cad_name[c]
        r["scheduled_source"] = "seed" if own else "weekly_policy"
        r["next_scan_at"] = next_run(r, s, last.get(r.get("id")))
    return rows
