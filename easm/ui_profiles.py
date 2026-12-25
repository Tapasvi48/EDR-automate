"""Named scan profiles API (Scan Policies → Profiles, a seed's profile picker).

  GET    /api/easm/profiles                  every profile (built-ins first, read-only), which seeds / cadences use it
  GET    /api/easm/profiles/steps            the step catalogue the editor renders (toggles, tool lists, choices) and the
                                             settings a profile may tune
  POST   /api/easm/profiles/preview          the commands an unsaved edit would run (nothing stored)
  GET    /api/easm/profiles/{key}            one profile with its seeds and its command preview
  POST   /api/easm/profiles                  create (from a profile, default Standard, with steps / tuning laid over)
  PUT    /api/easm/profiles/{key}            rename / re-describe / edit steps / replace tuning (saved profiles only)
  POST   /api/easm/profiles/{key}/duplicate  save a copy of any profile, built-ins included
  DELETE /api/easm/profiles/{key}            delete a saved profile; refused (409) while in use unless ?reassign=

The profile logic lives in easm/policy.py; this module only shapes it for the console. Writes are admin-only (the
auth middleware's default for a non-GET request).
"""
import json

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import JSONResponse

from . import db, policy, ui_policies

router = APIRouter()

PORT_LABEL = {"off": "No port sweep (passive only)", "top": "Top ports + major ports + ports seen open before",
              "auto": "Top ports, plus a full 65,535 sweep for new hosts and every full_sweep_days",
              "full": "All 65,535 ports on every scan"}
DEEP_LABEL = {"off": "Off", "due": "When due (first scan / every 14 days)", "on": "On every run"}
ENGINE_LABEL = {"masscan": "masscan", "nmap": "nmap SYN sweep"}


def _who(request):
    return (getattr(request.state, "principal", None) or {}).get("username") or ""


def _summary(steps, s):
    return policy.summary("ondemand", steps, s).split(": ", 1)[-1]


def _shape(p, s, counts, detail=False):
    use = counts.get(p["key"], {"seeds": 0, "cadences": []})
    out = {**p, "editable": not p["builtin"], "deletable": not p["builtin"], "summary": _summary(p["steps"], s),
           "used_by": {"seed_count": use["seeds"], "cadences": list(use["cadences"])}}
    if detail:
        full = policy.profile_usage(p["key"])
        out["used_by"]["seeds"] = full["seeds"]
        base = db.get_settings()
        out["commands"] = ui_policies._commands(p["steps"], base, ui_policies._limits(base), p["key"])
    return out


def _cadences(s):
    links = policy.cadence_profiles()
    names = {p["key"]: p["name"] for p in policy.list_profiles()}
    out = {}
    for c in policy.CADENCES:
        key = policy.cadence_profile_key(c)
        out[c] = {"label": policy.CADENCE_LABEL[c], "follows": links.get(c, ""), "profile": key,
                  "profile_name": names.get(key) or "Custom steps"}
    out["weekly"]["enabled"] = s.get("weekly_scan_enabled") == "1"
    return out


@router.get("/api/easm/profiles")
def list_profiles(commands: int = 0):
    """{profiles: [...], cadences: {ondemand|weekly: {follows, profile, profile_name}}, builtin_order}. Each profile:
    key, id, name, description, builtin, editable, deletable, based_on, steps, tuning, tuning_mode
    ("limits" = built-in rule, "override" = saved values replace Settings), summary, created/updated at+by, and
    used_by {seed_count, cadences}. commands=1 adds each profile's command preview (slower)."""
    s = db.get_settings()
    counts = policy.usage_counts()
    rows = [_shape(p, s, counts) for p in policy.list_profiles()]
    if commands:
        base = s
        lim = ui_policies._limits(base)
        for r in rows:
            r["commands"] = ui_policies._commands(r["steps"], base, lim, r["key"])
    return {"profiles": rows, "cadences": _cadences(s), "builtin_order": list(policy.PROFILE_ORDER)}


def _options(st):
    if st["type"] == "tools":
        labels = st.get("tool_labels") or (ENGINE_LABEL if st["key"] == "engines" else {})
        return [{"value": t, "label": labels.get(t, t)} for t in st["tools"]]
    if st["type"] == "ports":
        return [{"value": k, "label": PORT_LABEL[k]} for k in policy.PORT_CHOICES]
    if st["type"] == "deep":
        return [{"value": k, "label": DEEP_LABEL[k]} for k in policy.DEEP_CHOICES]
    if st["type"] == "choice":
        return [{"value": k, "label": v} for k, v in st["choices"].items()]
    return []


@router.get("/api/easm/profiles/steps")
def step_catalogue():
    """What the profile editor renders. steps: [{key, label, type: bool | tools | choice, raw_type, what, options:
    [{value, label}], sub_of, needs_verify, default}] in pipeline order (removed steps left out; they are always
    off). bool = an on/off switch; tools = a set of tools (none chosen = the step is off); choice = exactly one
    option. tuning: [{key, kind: int | ports, what, group, default, current}] — the settings a saved profile may set.
    rules: the cross-step checks policy.validate applies."""
    s = db.get_settings()
    std = policy.PROFILES["standard"]
    steps = []
    for st in policy.STEPS:
        if st.get("removed"):
            continue
        t = {"bool": "bool", "tools": "tools"}.get(st["type"], "choice")
        steps.append({"key": st["key"], "label": st["label"], "type": t, "raw_type": st["type"], "what": st["what"],
                      "options": _options(st), "sub_of": st.get("sub_of") or "",
                      "needs_verify": st["key"] in policy.NEEDS_VERIFY, "default": json.loads(json.dumps(std[st["key"]]))})
    cat = {r["key"]: r for r in ui_policies.catalog()["settings"]}
    tuning = [{"key": k, "kind": kind, "what": (cat.get(k) or {}).get("what", ""), "group": (cat.get(k) or {}).get("group", ""),
               "default": db.DEFAULT_SETTINGS.get(k, ""), "current": s.get(k, "")}
              for k, kind in policy.tuning_keys().items()]
    return {"steps": steps, "tuning": tuning,
            "rules": ["a port sweep needs a discovery engine (masscan or nmap)",
                      "nmap verification needs a port sweep",
                      "UDP, crawl, web / TLS, screenshots and the site mirror need nmap verification",
                      "a profile must run passive recon or a port sweep"],
            "key_rules": "1-40 characters: lower-case letters, digits, - and _; fixed once the profile is saved"}


@router.post("/api/easm/profiles/preview")
def preview_edit(data: dict = Body(...)):
    """Body: {from?: profile key (default standard), steps?: {step: value} laid over it, tuning?: {setting: value}}.
    Returns {steps (validated), summary, commands} — nothing is stored. With tuning, the preview runs on Settings
    with those values in place."""
    src = policy.get_profile(data.get("from") or "standard")
    if not src:
        raise HTTPException(400, "from: no such profile")
    steps_in = data.get("steps") or {}
    if not isinstance(steps_in, dict):
        raise HTTPException(400, "steps must be an object {step: value}")
    bad = sorted(set(steps_in) - set(policy.STEP_KEYS))
    if bad:
        raise HTTPException(400, f"unknown step: {bad[0]}")
    steps, errs = policy.validate({**src["steps"], **steps_in})
    if errs:
        raise HTTPException(400, errs[0])
    base = db.get_settings()
    tune_key = None
    if "tuning" in data:
        tuning, errs = policy.validate_tuning(data.get("tuning"))
        if errs:
            raise HTTPException(400, errs[0])
        base = {**base, **tuning}
    elif not steps_in:
        tune_key = src["key"]
    return {"steps": steps, "summary": _summary(steps, base),
            "commands": ui_policies._commands(steps, base, ui_policies._limits(base), tune_key)}


def _get_or_404(key):
    p = policy.get_profile(key)
    if not p:
        raise HTTPException(404, "No such profile")
    return p


@router.get("/api/easm/profiles/{key}")
def get_profile(key: str):
    """One profile (as in the list) plus used_by.seeds [{id, label, value, enabled}] and commands {stage: [...]}."""
    p = _get_or_404(key)
    return _shape(p, db.get_settings(), policy.usage_counts(), detail=True)


@router.post("/api/easm/profiles")
def create_profile(request: Request, data: dict = Body(...)):
    """Body: {name, description?, key?, from?: profile key (default standard), steps?: {step: value},
    tuning?: {setting: value}}. Returns {ok, profile}."""
    p, errs = policy.create_profile(data, who=_who(request))
    if errs:
        raise HTTPException(400, errs[0])
    request.state.audit_target = f"profile {p['key']}"
    return {"ok": True, "profile": _shape(p, db.get_settings(), policy.usage_counts())}


@router.put("/api/easm/profiles/{key}")
def update_profile(request: Request, key: str, data: dict = Body(...)):
    """Body: any of {name, description, steps (partial, merged), tuning (whole map; {} clears)}. Built-ins: 403."""
    if str(key).strip().lower() in policy.PROFILES:
        raise HTTPException(403, f"{policy.PROFILE_LABEL[str(key).strip().lower()]} is a built-in profile and cannot be "
                                 "changed — duplicate it and edit the copy")
    _get_or_404(key)
    p, errs = policy.update_profile(key, data, who=_who(request))
    if errs:
        raise HTTPException(400, errs[0])
    request.state.audit_target = f"profile {p['key']}"
    return {"ok": True, "profile": _shape(p, db.get_settings(), policy.usage_counts())}


@router.post("/api/easm/profiles/{key}/duplicate")
def duplicate_profile(request: Request, key: str, data: dict = Body(default={})):
    """Body: {name?} (default "<name> copy"). Copies steps, tuning and description of any profile."""
    _get_or_404(key)
    p, errs = policy.duplicate_profile(key, name=(data or {}).get("name"), who=_who(request))
    if errs:
        raise HTTPException(400, errs[0])
    request.state.audit_target = f"profile {p['key']} (copy of {key})"
    return {"ok": True, "profile": _shape(p, db.get_settings(), policy.usage_counts())}


@router.delete("/api/easm/profiles/{key}")
def delete_profile(request: Request, key: str, reassign: str = None):
    """?reassign= (absent: refuse while in use · empty or "default": seeds back to the cadence policy, a cadence keeps
    the profile's steps as its own · a key: move them to that profile). 409 {detail, usage} while in use."""
    if str(key).strip().lower() in policy.PROFILES:
        raise HTTPException(403, "a built-in profile cannot be deleted")
    _get_or_404(key)
    res, errs, use = policy.delete_profile(key, reassign=reassign, who=_who(request))
    if errs:
        if use is not None and reassign is None:
            return JSONResponse({"detail": errs[0], "usage": use}, status_code=409)
        raise HTTPException(400, errs[0])
    request.state.audit_target = f"profile {key}"
    return {"ok": True, **res}
