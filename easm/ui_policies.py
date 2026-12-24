"""Read-only API behind the Scan Policies comparison and the Settings page (UI only, no scan logic).

  GET /api/easm/policies/preview   the Basic / Standard / Complete profiles side by side, the exact commands each stage
                                   runs (built by scanner.command_preview, the pipeline's own command builders), the
                                   nmap modes with the flags that differ, and every per-tool time limit
  GET /api/easm/settings/catalog   every setting with its default, whether it was changed, its group and the comment
                                   db.py keeps beside it (credentials are reported as set / not set, never their value)

The commands are a PREVIEW: example addresses are replaced with placeholders (<range>, <host>, <domain>, <url>) and the
runtime port lists with <ports …>.

Profile builder (Scan Policies) and per-seed profiles — the only writes here (admin, by the auth middleware):
  GET    /api/easm/profiles               built-in profiles (templates), saved profiles, the step catalog, which profile
                                          each policy (On-demand / Weekly) and how many seeds use, and the packet rates
  POST   /api/easm/profiles               save a new profile {label, base, steps, tuning}
  PUT    /api/easm/profiles/{key}         update its steps / tuning / base, or rename it {label}
  DELETE /api/easm/profiles/{key}         delete it (seeds that used it go back to their policy)
  GET    /api/easm/profiles/seeds         every seed with the profile its scans use + the options a picker lists
  PUT    /api/easm/targets/{tid}/profile  {profile: key | ""} — "" = the seed follows its policy
  GET    /api/easm/scan-rate              the packet rates (discovery, nmap) with presets and the scanner's floor
  PUT    /api/easm/scan-rate              {fast_rate, rate_limit, verify_workers}
"""
import inspect
import json
import re

from fastapi import APIRouter, Body, HTTPException, Request

from . import db, policy, scanner

router = APIRouter()

# the documentation-range examples scanner.command_preview builds its commands for → what the UI shows instead
_EXAMPLES = (("https://198.51.100.10:443", "<url>"), ("198.51.100.0/24", "<range>"), ("198.51.100.10", "<host>"),
             ("%25.example.com", "%25.<domain>"), ("example.com", "<domain>"))

# per-tool time limits: (settings key, the tool it limits, what the number means). Every key must stay in
# db.DEFAULT_SETTINGS and be read by the scan code (tests/test_ui_policies.py fails otherwise).
TIME_LIMITS = (
    ("host_timeout", "nmap", "verify", "nmap --host-timeout per live host (verification)"),
    ("nmap_script_timeout", "nmap", "verify", "nmap --script-timeout per script; empty = by nmap mode"),
    ("udp_host_timeout", "nmap", "udp", "nmap --host-timeout for the UDP pass"),
    ("assetfinder_timeout", "assetfinder", "passive", "assetfinder per domain"),
    ("dig_timeout", "dig", "passive", "dig batch, plus 1 s per 4 names"),
    ("gau_timeout", "osint", "passive", "gau URL archives per domain"),
    ("findomain_timeout", "osint", "passive", "findomain per domain"),
    ("katana_timeout", "katana", "katana", "crawl per host"),
    ("curl_timeout", "curl + whatweb", "web", "curl probe per URL"),
    ("whatweb_timeout", "curl + whatweb", "web", "whatweb run, plus 10 s per URL"),
    ("openssl_timeout", "openssl", "web", "openssl s_client certificate read per port"),
    ("sslscan_timeout", "sslscan", "web", "sslscan per TLS port"),
    ("testssl_timeout", "testssl", "web", "one testssl run (first TLS port per host)"),
    ("nikto_timeout", "nikto", "web", "nikto -maxtime per web port"),
    ("zap_timeout", "zap", "web", "one ZAP passive baseline per web port"),
    ("whatweb_timeout", "whatweb", "web", "whatweb run, plus 10 s per URL"),
    ("wafw00f_timeout", "wafw00f", "web", "wafw00f per URL"),
    ("screenshot_timeout", "chromium", "screenshots", "Chromium per page"),
)
# other settings the comparison reads (port range wording, throughput)
READ_KEYS = ("warm_top_ports", "full_sweep_days", "full_sweep_one_stage_max", "fast_rate", "rate_limit", "verify_workers",
             "enrich_workers", "os_detect_enabled", "nmap_version_intensity", "nmap_vuln_scripts", "mirror_pages_per_host")

# the stages of the comparison, in pipeline order: (key, label, step keys it covers)
STAGES = (
    ("passive", "Passive recon", ("passive",)),
    ("reputation_feeds", "Reputation feeds", ("reputation_feeds",)),
    ("osint_sources", "OSINT sources", ("osint_sources",)),
    ("ports", "Port discovery", ("ports", "engines")),
    ("verify", "Nmap verification", ("verify", "nmap_mode")),
    ("udp", "UDP services", ("udp",)),
    ("katana", "Crawl (katana, hakrawler fallback)", ("katana",)),
    ("web", "Web / TLS", ("web",)),
    ("nuclei", "Vulnerability templates (nuclei)", ("nuclei",)),
    ("screenshots", "Landing-page screenshots", ("screenshots",)),
    ("mirror", "Site mirror", ("mirror",)),
    ("identity", "Ownership (RDAP)", ("identity",)),
    ("deep", "Deep scan", ("deep",)),
)

# what the profile notes in policy.py say about speed; there are no measured whole-scan timings in the code or docs
SPEED = {"fast": "Fastest", "basic": "Very fast", "medium": "Fast", "standard": "Moderate", "complete": "Several times slower than Standard"}
DESIGNED_FOR = {"basic": "1,000-2,000 addresses a day"}
NOT_MEASURED = "not measured"


def _placeholders(cmd):
    for a, b in _EXAMPLES:
        cmd = cmd.replace(a, b)
    # the long explicit port lists (major ports + what discovery found) are runtime values
    cmd = re.sub(r"(-p )(\d+(?:,\d+){6,})", lambda m: m.group(1) + "<ports: discovered + major>", cmd)
    return cmd


def _limits(s):
    out = []
    for key, tool, step, what in TIME_LIMITS:
        val, dflt = s.get(key, ""), db.DEFAULT_SETTINGS.get(key, "")
        out.append({"key": key, "tool": tool, "step": step, "what": what, "value": val, "default": dflt,
                    "changed": str(val) != str(dflt), "unit": "s"})
    return out


def _commands(pol, s, limits):
    by_tool = {}
    for lim in limits:
        by_tool.setdefault((lim["step"], lim["tool"]), []).append(lim)
    raw = scanner.command_preview(pol, s)
    out = {}
    for step, cmds in raw.items():
        if step in ("engines", "nmap_mode"):   # duplicates of ports / verify
            continue
        out[step] = [{**c, "cmd": _placeholders(c["cmd"]), "note": _placeholders(c.get("note") or ""),
                      "limits": [_effective({k: x[k] for k in ("key", "value", "default", "changed", "what")}, c["cmd"])
                                 for x in by_tool.get((step, c["tool"]), [])]} for c in cmds]
    return out


def _effective(lim, cmd):
    """An empty limit means "the tool's own default for this mode": show the number the command really carries."""
    lim["effective"] = lim["value"]
    if lim["value"] in ("", None) and lim["key"] == "nmap_script_timeout":
        m = re.search(r"--script-timeout (\d+)s", cmd)
        lim["effective"] = m.group(1) if m else ""
    return lim


def _port_text(pol, s):
    top = s.get("warm_top_ports") or "1000"
    eng = " + ".join(pol.get("engines") or []) or "no engine"
    return {"off": "No port sweep (passive only)",
            "top": f"Top {top} + major ports + ports seen open before; no full sweep ({eng})",
            "auto": f"Top {top} + major + known ports; all 65,535 for new hosts and every {s.get('full_sweep_days') or 30} days ({eng})",
            "full": f"All 65,535 ports on every scan ({eng})"}.get(pol.get("ports"), str(pol.get("ports")))


def _list_text(pol, key, labels):
    chosen = pol.get(key) or []
    return {"on": bool(chosen), "text": ", ".join(labels.get(t, t) for t in chosen) or "Off", "n": len(chosen),
            "of": len(policy.TOOL_STEPS[key])}


def _cells(pol, s):
    """{stage: {on, text}} — what each stage does in this policy, in words."""
    mode = pol.get("nmap_mode") or "standard"
    c = {
        "passive": _list_text(pol, "passive", policy.PASSIVE_LABEL),
        "reputation_feeds": _list_text(pol, "reputation_feeds", policy.REPUTATION_LABEL),
        "osint_sources": _list_text(pol, "osint_sources", policy.OSINT_LABEL),
        "ports": {"on": pol.get("ports") != "off", "text": _port_text(pol, s)},
        "verify": {"on": bool(pol.get("verify")),
                   "text": f"nmap {policy.NMAP_MODE_LABEL.get(mode, mode)} mode" if pol.get("verify") else "Off"},
        "web": _list_text(pol, "web", policy.WEB_LABEL),
        "deep": {"on": pol.get("deep") != "off",
                 "text": {"off": "Off", "due": "When due (first scan / every 14 days)", "on": "Every run"}.get(pol.get("deep"), "")},
    }
    if "reputation" not in (pol.get("passive") or []):
        c["reputation_feeds"] = {**c["reputation_feeds"], "on": False, "text": "Off (source not included)"}
    if "osint" not in (pol.get("passive") or []):
        c["osint_sources"] = {**c["osint_sources"], "on": False, "text": "Off (source not included)"}
    for k in ("udp", "katana", "nuclei", "screenshots", "mirror", "identity"):
        c[k] = {"on": bool(pol.get(k)), "text": "On" if pol.get(k) else "Off"}
    return c


def _nmap_modes(s):
    """The verification command in each nmap mode and the settings that differ between them, read from the argv the
    pipeline's own builder makes (scanner._nmap_detail_cmd)."""
    out = []
    for mode in policy.NMAP_MODES:
        argv = scanner._nmap_detail_cmd("<host>", [22, 80, 443], "standard", {**s, "nmap_mode": mode})
        def val(flag):
            return argv[argv.index(flag) + 1] if flag in argv and argv.index(flag) + 1 < len(argv) else ""
        if "--version-light" in argv:
            ver = "light (--version-light)"
        elif "--version-intensity" in argv:
            ver = f"intensity {val('--version-intensity')}"
        else:
            ver = "full (nmap default intensity 7)"
        scripts = val("--script").split(",") if "--script" in argv else []
        out.append({"key": mode, "label": policy.NMAP_MODE_LABEL[mode],
                    "cmd": _placeholders(" ".join(argv)),
                    "os_guess": "-O" in argv, "version": ver,
                    "default_scripts": any(x.startswith("(default") for x in scripts),
                    "scripts": len(scripts), "script_timeout": val("--script-timeout"),
                    "host_timeout": val("--host-timeout")})
    return out


def _profile_matches(pols):
    return {k: policy.profile_of(pols[k]) for k in policy.CADENCES}


def preview(which="all", steps=None, tuning=None):
    base = {**db.get_settings(), **(tuning or {})}   # tuning: an unsaved profile's own rates / sweep size
    limits = _limits(base)
    pols = policy.get_all()
    current = _profile_matches(pols)
    items = []
    if steps is not None:
        targets = [("custom", "Edited policy", steps)]
    elif which in policy.CADENCES:
        targets = [(which, policy.CADENCE_LABEL[which], pols[which])]
    else:
        names = list(policy.PROFILES) if which in ("all", "", None) else [which]
        targets = [(n, policy.PROFILE_LABEL[n], policy.PROFILES[n]) for n in names]
    for key, label, pol in targets:
        items.append({
            "key": key, "label": label, "note": policy.PROFILE_NOTE.get(key, ""),
            "steps": json.loads(json.dumps(pol)),
            "current_for": [c for c, p in current.items() if p == key],
            "cells": _cells(pol, base),
            "port_range": _port_text(pol, base),
            "nmap_mode": pol.get("nmap_mode") if pol.get("verify") else None,
            "speed": SPEED.get(key, ""),
            "designed_for": DESIGNED_FOR.get(key, ""),
            "time_1000_ips": NOT_MEASURED,
            "commands": _commands(pol, base, limits),
        })
    return {
        "preview": True,
        "placeholders": {"<range>": "a seed's address range", "<host>": "one live host", "<domain>": "a domain seed",
                         "<url>": "one web service URL", "<ports: discovered + major>": "ports discovery found + the major ports"},
        "stages": [{"key": k, "label": l, "steps": list(st)} for k, l, st in STAGES],
        "profiles": items,
        "current": current,
        "cadences": [{"key": k, "label": policy.CADENCE_LABEL[k]} for k in policy.CADENCES],
        "nmap_modes": _nmap_modes(base),
        "time_limits": limits,
        "timing_note": "No whole-scan timing for ~1,000 IPs is measured in the code or docs, so none is shown.",
    }


@router.get("/api/easm/policies/preview")
def get_policy_preview(profile: str = "all", steps: str = "", tuning: str = ""):
    """Read-only. profile = all | basic | standard | complete | ondemand | weekly; or steps = a policy as JSON (an
    unsaved edit) — validated, never stored — with tuning = a profile's own rates as JSON (optional)."""
    if steps:
        try:
            raw = json.loads(steps)
            tune = json.loads(tuning) if tuning else {}
        except ValueError:
            raise HTTPException(400, "steps and tuning must be JSON")
        clean, errs = policy.validate(raw)
        if errs:
            raise HTTPException(400, errs[0])
        return preview(steps=clean, tuning=_clean_tuning(tune))
    if profile not in ("all", *policy.PROFILES, *policy.CADENCES):
        raise HTTPException(400, "profile must be all, " + ", ".join([*policy.PROFILES, *policy.CADENCES]))
    return preview(profile)


# ------------------------------------------------------------------ settings catalog
_GROUP_NAME = {"pipeline": "Scan pipeline", "alerts": "Alerts", "engines & tools": "Engines & tools",
               "newly wired engines": "Engines & tools", "tools added Dec 2026": "Engines & tools",
               "per-step time limits": "Time limits", "scale": "Scale (large ranges)", "nessus": "Deep scan engines",
               "openvas / greenbone gvm": "Deep scan engines", "deep vulnerability scan cadence": "Deep scan engines"}
# db.py's section comments are loose (a time limit sits under the OpenVAS heading): these prefixes / suffixes win
_GROUP_BY_KEY = ((r"_timeout$", "Time limits"), (r"(_workers|_parallel)$", "Concurrency"), (r"^alert_", "Alerts"),
                 (r"^sso_", "Single sign-on"), (r"^(nessus|openvas)_", "Deep scan engines"), (r"^sync_", "Sync to a central console"),
                 (r"^osint_", "Free passive OSINT sources"), (r"^(artifact|artifacts)_", "Scan artifacts"))
_CATALOG = None


def _parse_defaults_source():
    """[(key, group, comment)] in db.py order, from the comments beside DEFAULT_SETTINGS."""
    try:
        src = inspect.getsource(db)
    except (OSError, TypeError):
        return [(k, "Other", "") for k in db.DEFAULT_SETTINGS]
    start = src.find("DEFAULT_SETTINGS = {")
    body = src[start: src.find("\n}\n", start)]
    group, out, last = "Other", [], None
    for line in body.splitlines()[1:]:
        m = re.match(r'\s*# ----\s*(.+?)\s*(?:----)?\s*$', line)
        if m:
            g = m.group(1).rstrip("- ").strip()
            g = re.split(r"[:(]", g)[0].strip() or g
            group = _GROUP_NAME.get(g.lower(), _GROUP_NAME.get(g, g[:1].upper() + g[1:]))
            last = None
            continue
        m = re.match(r'\s*"([a-z0-9_]+)":\s*(?:"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^#]*?),?\s*(?:#\s*(.*))?$', line)
        if m and m.group(1) in db.DEFAULT_SETTINGS:
            g = next((name for rx, name in _GROUP_BY_KEY if re.search(rx, m.group(1))), group)
            out.append([m.group(1), g, (m.group(2) or "").strip()])
            last = out[-1]
            continue
        m = re.match(r"\s*#\s*(.*)$", line)
        if m and last is not None and line.startswith(" " * 20):   # a comment continued on the next line
            last[2] = (last[2] + " " + m.group(1).strip()).strip()
    seen = {k for k, _g, _c in out}
    out += [[k, "Other", ""] for k in db.DEFAULT_SETTINGS if k not in seen]
    return [tuple(x) for x in out]


def catalog():
    global _CATALOG
    if _CATALOG is None:
        _CATALOG = _parse_defaults_source()
    s = db.get_settings()
    rows = []
    for key, group, what in _CATALOG:
        secret = key in db.SECRET_SETTINGS
        val, dflt = s.get(key, ""), db.DEFAULT_SETTINGS.get(key, "")
        rows.append({"key": key, "group": group, "what": what, "secret": secret,
                     "value": (db.SECRET_MASK if val else "") if secret else val,
                     "default": "" if secret else dflt,
                     "changed": bool(val) if secret else str(val) != str(dflt)})
    groups = list(dict.fromkeys(r["group"] for r in rows))
    return {"settings": rows, "groups": groups, "changed": sum(r["changed"] for r in rows), "total": len(rows)}


@router.get("/api/easm/settings/catalog")
def get_settings_catalog():
    """Read-only: every setting with its default and description; credentials only as set / not set."""
    return catalog()


# ------------------------------------------------------------------ profile builder: saved profiles
_LABEL_MAX = 40
# what each tuning key means on the page (the keys and their ranges are policy.CUSTOM_TUNING)
TUNING_LABEL = {"fast_rate": "Port discovery rate (packets/sec)", "rate_limit": "nmap --min-rate (packets/sec)",
                "warm_top_ports": "Top ports in the sweep", "verify_workers": "Hosts nmap verifies at once"}
RATE_PRESETS = (50, 100, 300, 1000, 3000)
RATE_HINTS = {50: "very gentle, slow", 100: "home router / Wi-Fi", 300: "laptop on a home line (default)",
              1000: "office line", 3000: "datacenter scanner"}


def _actor(request):
    try:
        from . import auth
        return auth.actor_name(request)
    except Exception:  # noqa: BLE001
        return "api"


def _slug(label):
    base = re.sub(r"[^a-z0-9]+", "-", str(label).strip().lower()).strip("-")[:32] or "profile"
    if base in policy.PROFILES or base in ("policy", "default", "none", "custom", "all", "assign", "seeds"):
        base = f"my-{base}"
    have = set(policy.custom_profiles()) | {r["key"] for r in db.rows("SELECT key FROM scan_profiles_custom")}
    key, n = base, 2
    while key in have:
        key, n = f"{base}-{n}", n + 1
    return key


def _clean_label(label, skip_key=None):
    lab = re.sub(r"\s+", " ", str(label or "")).strip()
    if not lab:
        raise HTTPException(400, "give the profile a name")
    if len(lab) > _LABEL_MAX:
        raise HTTPException(400, f"a profile name is at most {_LABEL_MAX} characters")
    low = lab.lower()
    if low in {k.lower() for k in policy.PROFILES} | {v.lower() for v in policy.PROFILE_LABEL.values()}:
        raise HTTPException(400, f"{lab} is a built-in profile: pick another name")
    for r in db.rows("SELECT key, label FROM scan_profiles_custom"):
        if r["key"] != skip_key and str(r["label"]).strip().lower() == low:
            raise HTTPException(400, f"a profile named {r['label']} already exists")
    return lab


def _clean_tuning(raw):
    """{key: "value"} of the allowed tuning keys; an empty value drops the key (the run uses Settings)."""
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict):
        raise HTTPException(400, "tuning must be an object")
    out = {}
    for k, v in raw.items():
        if k not in policy.CUSTOM_TUNING:
            raise HTTPException(400, f"unknown tuning setting: {str(k)[:40]}")
        if v in (None, ""):
            continue
        lo, hi = policy.CUSTOM_TUNING[k]
        try:
            n = int(str(v).strip())
        except ValueError:
            raise HTTPException(400, f"{k} must be a whole number")
        if not lo <= n <= hi:
            raise HTTPException(400, f"{k} must be between {lo} and {hi}")
        out[k] = str(n)
    return out


def _clean_steps(raw, base):
    if not isinstance(raw, dict):
        raise HTTPException(400, "steps must be an object")
    bad = sorted(set(raw) - set(policy.STEP_KEYS))
    if bad:
        raise HTTPException(400, f"unknown step: {bad[0]}")
    clean, errs = policy.validate({**policy.PROFILES[base], **raw})
    if errs:
        raise HTTPException(400, errs[0])
    return clean


def _base(raw):
    b = str(raw or "standard").strip().lower()
    if b not in policy.PROFILES:
        raise HTTPException(400, "base must be one of: " + ", ".join(policy.PROFILE_ORDER))
    return b


def _seed_counts():
    return {r["p"]: r["n"] for r in db.rows("SELECT scan_profile p, COUNT(*) n FROM targets WHERE COALESCE(scan_profile,'')<>'' GROUP BY 1")}


def _cadence_profile(pol, cadence=None):
    """The profile key a stored policy runs: the saved profile it was switched to, a built-in one, a saved one with
    exactly these steps, or "custom"."""
    cp = policy.assigned_profile(cadence, pol) if cadence else None
    if cp:
        return cp["key"]
    name = policy.profile_of(pol)
    if name == "custom":
        cp = policy.custom_for_policy(pol)
        if cp:
            return cp["key"]
    return name


def _floor():
    """The lowest discovery rate the scanner sends, read from its own code (max(N, int(s.get("fast_rate") …)))."""
    try:
        src = inspect.getsource(scanner._fast_discover_run)
    except (OSError, TypeError, AttributeError):
        return None
    m = re.search(r'max\((\d+),\s*int\(s\.get\("fast_rate"\)', src)
    return int(m.group(1)) if m else None


def rate_info(s=None):
    s = s or db.get_settings()
    floor = _floor()
    try:
        fr = int(s.get("fast_rate") or 0)
    except ValueError:
        fr = 0
    try:
        par = max(1, int(s.get("nuclei_parallel") or 4))
    except ValueError:
        par = 4
    return {
        "fast_rate": s.get("fast_rate") or "", "fast_rate_default": db.DEFAULT_SETTINGS.get("fast_rate"),
        "rate_limit": s.get("rate_limit") or "", "rate_limit_default": db.DEFAULT_SETTINGS.get("rate_limit"),
        "verify_workers": s.get("verify_workers") or "", "verify_workers_default": db.DEFAULT_SETTINGS.get("verify_workers"),
        "discovery_parallel": s.get("discovery_parallel") or "1",
        "presets": [{"value": v, "hint": RATE_HINTS[v]} for v in RATE_PRESETS],
        "min": policy.CUSTOM_TUNING["fast_rate"][0], "max": policy.CUSTOM_TUNING["fast_rate"][1],
        # the scanner never sends less than this, whatever is set (None: no floor found in its code)
        "scanner_floor": floor, "effective_fast_rate": max(floor or 0, fr) if fr else None,
        "notes": {
            "fast_rate": "masscan --rate (or nmap --min-rate when nmap sweeps): the packets per second the port sweep "
                         "sends, shared by every sweep running at once (discovery_parallel).",
            "rate_limit": "nmap --min-rate for service verification and UDP. It is a floor, not a cap: nmap -T4 may "
                          "send faster, and each of the verify_workers nmaps sends at least this.",
            "nuclei": f"nuclei sends up to 150 HTTP requests/sec per run (built in), {par} runs at once "
                      f"(nuclei_parallel) — web requests, not raw packets.",
        },
    }


def _profile_out(cp, counts):
    return {**cp, "builtin": False, "label_base": policy.PROFILE_LABEL[cp["base"]], "seeds": counts.get(cp["key"], 0),
            **{k: v for k, v in (db.one("SELECT created_at, updated_at, updated_by FROM scan_profiles_custom WHERE key=?",
                                        (cp["key"],)) or {}).items()}}


@router.get("/api/easm/profiles")
def get_profiles():
    """Read-only: everything the profile builder draws."""
    s = db.get_settings()
    pols = policy.get_all()
    counts = _seed_counts()
    used = {c: _cadence_profile(pols[c], c) for c in policy.CADENCES}
    return {
        "steps": policy.STEPS,
        "builtin": [{"key": k, "label": policy.PROFILE_LABEL[k], "note": policy.PROFILE_NOTE[k], "builtin": True,
                     "steps": policy._copy(v), "tuning": {k2: str(v2) for k2, v2 in (policy.PROFILE_TUNING.get(k) or {}).items()
                                                          if k2 in policy.CUSTOM_TUNING},
                     "seeds": counts.get(k, 0)} for k, v in policy.PROFILES.items()],
        "custom": [_profile_out(cp, counts) for cp in policy.custom_profiles().values()],
        "cadences": [{"key": c, "label": policy.CADENCE_LABEL[c], "profile": used[c], "steps": pols[c]} for c in policy.CADENCES],
        "weekly_enabled": s.get("weekly_scan_enabled") == "1",
        "tuning_keys": [{"key": k, "label": TUNING_LABEL[k], "min": lo, "max": hi, "setting": s.get(k) or ""}
                        for k, (lo, hi) in policy.CUSTOM_TUNING.items()],
        "rate": rate_info(s),
        "warm_top_ports": s.get("warm_top_ports") or "1000",
    }


@router.post("/api/easm/profiles")
def create_profile(request: Request, data: dict = Body(...)):
    """Save a new profile: {label, base, steps (whole or partial, read over the base), tuning}."""
    base = _base(data.get("base"))
    label = _clean_label(data.get("label"))
    steps = _clean_steps(data.get("steps") or {}, base)
    tuning = _clean_tuning(data.get("tuning"))
    key = _slug(label)
    now, who = db.iso(), _actor(request)[:80]
    c = db.get_conn()
    c.execute("""INSERT INTO scan_profiles_custom(key, label, base, steps, tuning, created_at, updated_at, updated_by)
                 VALUES (?,?,?,?,?,?,?,?)""", (key, label, base, json.dumps(steps), json.dumps(tuning), now, now, who))
    c.commit()
    request.state.audit_target = key
    return {"ok": True, "profile": _profile_out(policy.custom_profiles()[key], _seed_counts())}


@router.put("/api/easm/profiles/assign")
def assign_profile(request: Request, data: dict = Body(...)):
    """{cadence: ondemand | weekly, profile: key}: the policy runs this profile from now on (its steps are saved to the
    policy; a saved profile's rates go with it)."""
    cad = str(data.get("cadence") or "")
    if cad not in policy.CADENCES:
        raise HTTPException(400, "cadence must be one of: " + ", ".join(policy.CADENCES))
    try:
        key = policy.check_profile(data.get("profile"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not key:
        raise HTTPException(400, "name the profile the policy should run")
    steps = policy.for_run(cad, key)
    _saved, errors = policy.save({cad: steps}, who=_actor(request))
    if errors:
        raise HTTPException(400, next(iter(errors.values()))[0])
    db.set_settings({f"policy_profile_{cad}": "" if key in policy.PROFILES else key})
    request.state.audit_target = f"{cad}: {key}"
    return {"ok": True, "cadence": cad, "profile": key}


@router.put("/api/easm/profiles/{key}")
def update_profile(key: str, request: Request, data: dict = Body(...)):
    """Change a saved profile: any of {label (rename), base, steps, tuning}. Built-in profiles cannot be changed."""
    if key in policy.PROFILES:
        raise HTTPException(400, "built-in profiles cannot be changed: save a copy under a new name")
    row = db.one("SELECT key, label, base, steps, tuning FROM scan_profiles_custom WHERE key=?", (key,))
    if not row:
        raise HTTPException(404, "no such profile")
    cur = policy.custom_profiles().get(key) or {"steps": json.loads(row["steps"] or "{}"), "tuning": {}, "base": row["base"]}
    base = _base(data["base"]) if "base" in data else (row["base"] if row["base"] in policy.PROFILES else "standard")
    label = _clean_label(data["label"], skip_key=key) if "label" in data else row["label"]
    steps = _clean_steps(data["steps"], base) if "steps" in data else _clean_steps(cur["steps"], base)
    tuning = _clean_tuning(data["tuning"]) if "tuning" in data else cur["tuning"]
    db.get_conn().execute("UPDATE scan_profiles_custom SET label=?, base=?, steps=?, tuning=?, updated_at=?, updated_by=? WHERE key=?",
                          (label, base, json.dumps(steps), json.dumps(tuning), db.iso(), _actor(request)[:80], key))
    # a policy (On-demand / Weekly) switched to this profile keeps running it: carry the new steps over
    pols = policy.get_all()
    follow = {c: steps for c in policy.CADENCES
              if (db.get_settings().get(f"policy_profile_{c}") or "") == key and all(pols[c].get(k) == v for k, v in cur["steps"].items())}
    db.get_conn().commit()
    if follow and "steps" in data:
        policy.save(follow, who=_actor(request))
    request.state.audit_target = key
    return {"ok": True, "profile": _profile_out(policy.custom_profiles()[key], _seed_counts()), "policies_updated": sorted(follow)}


@router.delete("/api/easm/profiles/{key}")
def delete_profile(key: str, request: Request):
    if key in policy.PROFILES:
        raise HTTPException(400, "built-in profiles cannot be deleted")
    if not db.one("SELECT 1 FROM scan_profiles_custom WHERE key=?", (key,)):
        raise HTTPException(404, "no such profile")
    c = db.get_conn()
    n = c.execute("UPDATE targets SET scan_profile='' WHERE scan_profile=?", (key,)).rowcount
    c.execute("DELETE FROM scan_profiles_custom WHERE key=?", (key,))
    c.commit()
    request.state.audit_target = key
    return {"ok": True, "seeds_reset": n}


# ------------------------------------------------------------------ per-seed profile
def _scheduler_reads_seed_profile():
    """True once the scheduler starts a seed's scans with the seed's own profile (scanner.scheduler_tick)."""
    try:
        return "scan_profile" in inspect.getsource(scanner.scheduler_tick)
    except (OSError, TypeError, AttributeError):
        return False


@router.get("/api/easm/profiles/seeds")
def seed_profiles():
    """Read-only: {seeds: {id: profile key}}, the options a picker lists, and what "" means for scheduled runs."""
    pols = policy.get_all()
    weekly = _cadence_profile(pols["weekly"], "weekly")
    ondemand = _cadence_profile(pols["ondemand"], "ondemand")
    customs = policy.custom_profiles()
    label = lambda k: policy.PROFILE_LABEL.get(k) or (customs.get(k) or {}).get("label") or "Custom"   # noqa: E731
    rows = db.rows("SELECT id, value, label, enabled, schedule_minutes, scan_profile FROM targets ORDER BY id")
    return {
        "seeds": {str(r["id"]): r["scan_profile"] or "" for r in rows},
        "options": [{"key": k, "label": policy.PROFILE_LABEL[k], "builtin": True} for k in policy.PROFILE_ORDER]
                   + [{"key": k, "label": cp["label"], "builtin": False} for k, cp in customs.items()],
        "default": {"weekly": weekly, "weekly_label": label(weekly), "ondemand": ondemand, "ondemand_label": label(ondemand)},
        "weekly_enabled": db.get_settings().get("weekly_scan_enabled") == "1",
        "scheduler_uses_seed_profile": _scheduler_reads_seed_profile(),
    }


@router.put("/api/easm/targets/{tid}/profile")
def set_seed_profile(tid: int, request: Request, data: dict = Body(...)):
    """{profile: key | ""}: the profile this seed's scans use ("" = its policy). Unknown names are refused."""
    if not db.one("SELECT 1 FROM targets WHERE id=?", (tid,)):
        raise HTTPException(404, "No such target")
    try:
        key = policy.check_profile(data.get("profile"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    db.get_conn().execute("UPDATE targets SET scan_profile=? WHERE id=?", (key or "", tid))
    db.get_conn().commit()
    request.state.audit_target = f"target {tid}: {key or 'policy'}"
    return {"ok": True, "id": tid, "profile": key or ""}


# ------------------------------------------------------------------ packet rates
@router.get("/api/easm/scan-rate")
def get_scan_rate():
    return rate_info()


@router.put("/api/easm/scan-rate")
def put_scan_rate(request: Request, data: dict = Body(...)):
    """{fast_rate?, rate_limit?, verify_workers?}: validated whole numbers, stored in Settings for every scan."""
    allowed = {"fast_rate": policy.CUSTOM_TUNING["fast_rate"], "rate_limit": policy.CUSTOM_TUNING["rate_limit"],
               "verify_workers": policy.CUSTOM_TUNING["verify_workers"]}
    out = {}
    for k, v in (data or {}).items():
        if k not in allowed:
            raise HTTPException(400, f"unknown rate setting: {str(k)[:40]}")
        lo, hi = allowed[k]
        try:
            n = int(str(v).strip())
        except ValueError:
            raise HTTPException(400, f"{k} must be a whole number")
        if not lo <= n <= hi:
            raise HTTPException(400, f"{k} must be between {lo} and {hi}")
        out[k] = str(n)
    if not out:
        raise HTTPException(400, "send fast_rate, rate_limit and / or verify_workers")
    db.set_settings(out)
    request.state.audit_target = ",".join(sorted(out))
    return rate_info()
