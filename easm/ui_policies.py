"""Read-only API behind the Scan Policies comparison and the Settings page (UI only, no scan logic).

  GET /api/easm/policies/preview   the Basic / Standard / Complete profiles side by side, the exact commands each stage
                                   runs (built by scanner.command_preview, the pipeline's own command builders), the
                                   nmap modes with the flags that differ, and every per-tool time limit
  GET /api/easm/settings/catalog   every setting with its default, whether it was changed, its group and the comment
                                   db.py keeps beside it (credentials are reported as set / not set, never their value)
  GET /api/easm/policies/seeds     every seed with the profile it names and what its Scan now / next scheduled run uses
                                   (policy.seed_schedule) — the Scan Policies seed table and the Seeds page column
  GET /api/easm/scan-rate          the packet budget (scan_rate_pps) with presets and the rates it gives each tool
                                   (easm/ratebudget.py), plus the advanced rate settings; saved through PUT /settings

Saved profiles themselves are easm/ui_profiles.py (/api/easm/profiles…); a cadence follows a profile through
PUT /policies {cadence_profiles}; a seed's profile through PUT /targets/{id} {scan_profile}.

Nothing here writes. The commands are a PREVIEW: example addresses are replaced with placeholders (<range>, <host>,
<domain>, <url>) and the runtime port lists with <ports …>.
"""
import inspect
import json
import re

from fastapi import APIRouter, HTTPException

from . import db, policy, ratebudget, scanner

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
READ_KEYS = ("warm_top_ports", "full_sweep_days", "full_sweep_one_stage_max", "scan_rate_pps", "fast_rate", "rate_limit",
             "masscan_wait", "full_sweep_one_stage_secs", "full_sweep_max_minutes", "verify_workers",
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


def _commands(pol, s, limits, profile=None):
    by_tool = {}
    for lim in limits:
        by_tool.setdefault((lim["step"], lim["tool"]), []).append(lim)
    raw = scanner.command_preview(pol, s, profile=profile)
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
    return {k: policy.cadence_profiles().get(k) or policy.profile_of(pols[k]) for k in policy.CADENCES}


def preview(which="all", steps=None, tuning_profile=None):
    base = db.get_settings()
    limits = _limits(base)
    pols = policy.get_all()
    current = _profile_matches(pols)
    items = []
    notes = {}
    if steps is not None:
        targets = [("custom", "Edited policy", steps)]
    elif which in policy.CADENCES:
        targets = [(which, policy.CADENCE_LABEL[which], pols[which])]
    elif which in ("all", "", None) or which in policy.PROFILES:
        names = list(policy.PROFILES) if which in ("all", "", None) else [which]
        targets = [(n, policy.PROFILE_LABEL[n], policy.PROFILES[n]) for n in names]
    else:   # a saved profile
        prof = policy.get_profile(which)
        targets = [(prof["key"], prof["name"], prof["steps"])]
        notes[prof["key"]] = prof["description"]
    for key, label, pol in targets:
        tune = tuning_profile if steps is not None else (key if policy.is_profile(key) else
                                                         policy.cadence_profiles().get(key))
        items.append({
            "key": key, "label": label, "note": notes.get(key) or policy.PROFILE_NOTE.get(key, ""),
            "steps": json.loads(json.dumps(pol)),
            "current_for": [c for c, p in current.items() if p == key],
            "cells": _cells(pol, base),
            "port_range": _port_text(pol, base),
            "nmap_mode": pol.get("nmap_mode") if pol.get("verify") else None,
            "speed": SPEED.get(key, ""),
            "designed_for": DESIGNED_FOR.get(key, ""),
            "time_1000_ips": NOT_MEASURED,
            "commands": _commands(pol, base, limits, tune),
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
def get_policy_preview(profile: str = "all", steps: str = ""):
    """Read-only. profile = all | a built-in (fast, basic, medium, standard, complete) | a saved profile's key |
    ondemand | weekly; or steps = a policy as JSON (an unsaved edit) — validated, never stored."""
    if steps:
        try:
            raw = json.loads(steps)
        except ValueError:
            raise HTTPException(400, "steps must be JSON")
        clean, errs = policy.validate(raw)
        if errs:
            raise HTTPException(400, errs[0])
        return preview(steps=clean)
    if profile not in ("all", *policy.PROFILES, *policy.CADENCES) and not policy.is_profile(profile):
        raise HTTPException(400, "profile must be all, " + ", ".join([*policy.PROFILES, *policy.CADENCES])
                            + " or a saved profile's key")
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


# ------------------------------------------------------------------ seeds and the profile each runs
@router.get("/api/easm/policies/seeds")
def seed_profiles():
    """Read-only. {seeds: [{id, value, label, enabled, schedule_minutes, scan_profile, scan_profile_name,
    scan_profile_missing, ondemand_profile(_name), scheduled_profile(_name), scheduled_source, next_scan_at}],
    weekly_enabled}. One pass for the whole list (policy.seed_schedule)."""
    rows = db.rows("""SELECT id, value, label, enabled, schedule_minutes, last_scan_at, last_attempt_at,
                             COALESCE(scan_profile, '') scan_profile FROM targets ORDER BY id""")
    s = db.get_settings()
    policy.seed_schedule(rows, s)
    for r in rows:
        r.pop("last_attempt_at", None)
    return {"seeds": rows, "weekly_enabled": s.get("weekly_scan_enabled") == "1"}


# ------------------------------------------------------------------ packet budget (Settings → Scan speed)
RATE_PRESETS = (50, 100, 300, 500, 1000)
RATE_HINTS = {50: "Very gentle: hotspot, weak Wi-Fi", 100: "Gentle home router", 300: "Home router",
              500: "Home / small office", 1000: "Office or VPN (default)"}
# the other rate settings, shown as advanced: (key, label, (min, max) as PUT /settings accepts them, what it does)
RATE_ADVANCED = (
    ("fast_rate", "Port sweep rate", (10, 100000),
     "masscan --rate (or nmap's sweep) in packets/s, never above the packet budget."),
    ("rate_limit", "nmap minimum rate", (1, 100000),
     "nmap --min-rate floor, lowered to each nmap's share of the packet budget."),
    ("verify_workers", "nmap runs at once", (1, 64),
     "Live hosts verified in parallel; they share the packet budget, so more runs means less each."),
    ("masscan_wait", "masscan wait (s)", (1, 60), "Seconds masscan waits for late answers after its last probe."),
)


@router.get("/api/easm/scan-rate")
def get_scan_rate():
    """Read-only. The packet budget every scanner shares (scan_rate_pps), its presets, and what it gives each tool
    now: {scan_rate_pps, default, min, max, presets: [{value, hint}], effective: {total, discovery, probe},
    advanced: [{key, label, value, default, min, max, what}]}."""
    s = db.get_settings()
    return {
        "scan_rate_pps": s.get("scan_rate_pps") or db.DEFAULT_SETTINGS["scan_rate_pps"],
        "default": db.DEFAULT_SETTINGS["scan_rate_pps"], "min": ratebudget.MIN_PPS, "max": ratebudget.MAX_PPS,
        "presets": [{"value": v, "hint": RATE_HINTS[v]} for v in RATE_PRESETS],
        "effective": {"total": ratebudget.total(s), "discovery": ratebudget.discovery_rate(s),
                      "probe": ratebudget.probe_rate(s)},
        "advanced": [{"key": k, "label": label, "value": s.get(k) or "", "default": db.DEFAULT_SETTINGS.get(k, ""),
                      "min": lo, "max": hi, "what": what} for k, label, (lo, hi), what in RATE_ADVANCED],
    }
