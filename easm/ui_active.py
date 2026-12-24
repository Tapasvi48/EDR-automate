"""Active / Passive / All: which findings a page shows and counts (round 5, "active").

The user's rule: wherever findings are shown or counted, show the ACTIVE ones by default, with a switch to Passive or
All, and every total says how many of them are active.

What "active" means for a finding (one definition, used by every endpoint through `pred()` / `is_active()`):

  active   at least one engine of ours tested the service and saw the weakness in its answer: a packet engine or probe
           (nmap NSE scripts, nuclei, sslscan / testssl / openssl, curl / httpx, WhatWeb, ZAP, Nikto, the crawler ...)
           or a vulnerability scanner we drive or import (Nessus, OpenVAS / Greenbone, Qualys, an imported report).
  passive  everything else, i.e. no active proof:
             - third-party claims (InternetDB / Shodan / Censys / OSINT feeds): reported about us, not measured;
             - version-to-CVE matches (`nmap-vulners`, the console's own `cve-match`, `vulners`): the CVE was looked
               up for the product version a banner printed. The user said matching by version only is not adequate
               proof, so these are listed as passive / unconfirmed even when the confidence model rates the exact-version
               match "likely" (the scanner and cvematch.py are unchanged; only the classification for display is);
             - discovery-only rows (a bare SYN-ACK from masscan / naabu) and rows with no engine recorded at all
               (empty or unknown `source`): nothing we can name proved them, so they cannot be presented as active.
  all      both.

A row becomes active as soon as a proving engine joins its `source` (e.g. `nmap-vulners+nmap-nse`: the version match
was later confirmed by an NSE script). Active + passive = all, by construction: passive is NOT active.

The mode of a request is its `?mode=active|passive|all` query parameter (default active), read once by
`ModeMiddleware` into a context variable, so every helper deep inside an endpoint (`server._overview_build()`,
`ui_exposure.build()` ...) filters the same way without threading a parameter through each call.
"""
import contextvars
import functools
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Request

from . import confidence, db, evidence

router = APIRouter()

MODES = ("active", "passive", "all")
DEFAULT = "active"
_LABEL = {"active": "Active", "passive": "Passive", "all": "All"}

# engines whose presence on a finding's source proves it: our own probes and the vulnerability scanners, never a
# discovery sweep and never a version lookup
PROOF = frozenset((evidence.ACTIVE - evidence.DISCOVERY - confidence.VERSION_ONLY) | {"nmap-nse"})
VERSION_ONLY = frozenset(confidence.VERSION_ONLY)

_cur = contextvars.ContextVar("easm_findings_mode", default=None)


def norm(value, default=None):
    """'active' | 'passive' | 'all' from a query value; anything else gives `default` (the module default)."""
    v = str(value or "").strip().lower()
    if v in MODES:
        return v
    if v in ("both", "any", "*"):
        return "all"
    return default or DEFAULT


def current():
    """The mode of the request being served (or DEFAULT outside a request)."""
    return _cur.get() or DEFAULT


def set_current(mode):
    """Set the mode for the rest of this context; returns a token for `reset`."""
    return _cur.set(norm(mode))


def reset(token):
    _cur.reset(token)


# ------------------------------------------------------------------ classification
def _norm_source(src):
    # the same transformation as the SQL expression below: lower case, ',' and '/tcp' read as separators, the transport
    # suffix ('-udp' / '-tcp') is not part of the engine name
    s = str(src or "").lower().replace(",", "+").replace("/tcp", "+tcp").replace("-udp", "").replace("-tcp", "")
    return s


def is_active(source):
    """True when an engine of ours proved the finding (see module doc). Mirrors `pred(..., 'active')` exactly."""
    if isinstance(source, dict):
        source = source.get("source")
    return any(t in PROOF for t in _norm_source(source).split("+"))


def classify(source):
    """'active' | 'passive' for one finding's `source`."""
    return "active" if is_active(source) else "passive"


def passive_reason(source):
    """Why a passive finding is not active: version_match | third_party | discovery | no_engine."""
    toks = [t for t in _norm_source(source).split("+") if t]
    if any(t in VERSION_ONLY for t in toks):
        return "version_match"
    if any(t in evidence.PASSIVE for t in toks):
        return "third_party"
    if any(t in evidence.DISCOVERY for t in toks):
        return "discovery"
    return "no_engine"


def _col(alias):
    return f"{alias}.source" if alias else "source"


def _expr(alias):
    c = _col(alias)
    return ("'+'||replace(replace(replace(replace(lower(COALESCE(%s,'')),',','+'),'/tcp','+tcp'),'-udp',''),'-tcp','')||'+'"
            % c)


def active_sql_ref(alias=""):
    """The same predicate as `active_sql` in plain SQL (an instr() per proving engine; engine names are this module's
    own constants, inlined as literals). Slower — the tests check the fast form against it."""
    e = _expr(alias)
    return "(" + " OR ".join(f"instr({e},'+{t}+')>0" for t in sorted(PROOF)) + ")"


@functools.lru_cache(maxsize=8192)
def _udf(src):
    return 1 if is_active(src) else 0


def _ensure_fn():
    """Register easm_factive(source) on this thread's connection, once (re-registering while a cursor is open on the
    connection would fail). The distinct source strings are few, so the cached Python check is far cheaper than ~35
    instr() calls over a replace() chain on every row."""
    c = db.get_conn()
    if getattr(db._local, "_fmode_conn", None) is not c:
        c.create_function("easm_factive", 1, _udf, deterministic=True)
        db._local._fmode_conn = c


def active_sql(alias=""):
    """SQL predicate: the finding row (vulns table, optionally aliased) is active (see `is_active`)."""
    _ensure_fn()
    return f"(easm_factive({_col(alias)})=1)"


def pred(alias="", mode=None):
    """SQL predicate for the given mode (default: the request's mode). 'all' is a no-op `1=1`."""
    m = norm(mode) if mode else current()
    if m == "all":
        return "1=1"
    a = active_sql(alias)
    return a if m == "active" else f"NOT {a}"


def split_cols(alias="", prefix=""):
    """`SUM(..) active, SUM(..) passive` select columns for a mode split in one query."""
    a = active_sql(alias)
    return (f"SUM(CASE WHEN {a} THEN 1 ELSE 0 END) {prefix}active, "
            f"SUM(CASE WHEN {a} THEN 0 ELSE 1 END) {prefix}passive")


def annotate(rows):
    """Tag finding rows with `fmode` (active | passive) and, for passive ones, `fmode_why`."""
    for r in rows or []:
        r["fmode"] = classify(r.get("source"))
        if r["fmode"] == "passive":
            r["fmode_why"] = passive_reason(r.get("source"))
    return rows


def meta(mode=None):
    """What the page needs to label its numbers: the mode and its label."""
    m = norm(mode) if mode else current()
    return {"mode": m, "label": _LABEL[m]}


_NOT_TELCO = "vuln_id NOT LIKE 'telco-exposure-%'"


def counts(where="status='open'", params=()):
    """{active, passive, all} for the vulns rows matching `where` (telecom exposure rows excluded, as on every page)."""
    r = db.one(f"SELECT COUNT(*) total, {split_cols()} FROM vulns WHERE {where} AND {_NOT_TELCO}", tuple(params)) or {}
    return {"active": int(r.get("active") or 0), "passive": int(r.get("passive") or 0), "all": int(r.get("total") or 0)}


# ------------------------------------------------------------------ middleware
class ModeMiddleware:
    """Pure ASGI middleware: reads `?mode=` of an /api/ request into the context variable for the endpoint (pure ASGI,
    so the value is visible in sync endpoints run in the thread pool too). A bad value falls back to the default."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not str(scope.get("path") or "").startswith("/api/"):
            return await self.app(scope, receive, send)
        qs = parse_qs((scope.get("query_string") or b"").decode("latin-1"))
        raw = (qs.get("mode") or [""])[0]
        tok = _cur.set(norm(raw))
        try:
            return await self.app(scope, receive, send)
        finally:
            _cur.reset(tok)


# ------------------------------------------------------------------ endpoint
@router.get("/api/easm/findings/modes")
def findings_modes(request: Request):
    """Counts of findings per mode for the switch on every findings page: {active, passive, all} of the open findings
    (or ?status=open|in-progress|accepted|fixed|all), by severity per mode, and why the passive ones are not active."""
    st = str(request.query_params.get("status") or "open").strip().lower()
    statuses = {"open": ("open",), "in-progress": ("in-progress",), "accepted": ("accepted",), "fixed": ("fixed",),
                "unresolved": ("open", "in-progress"), "all": None}
    if st not in statuses:
        raise HTTPException(400, "status must be open, in-progress, accepted, fixed, unresolved or all")
    sts = statuses[st]
    where = f"status IN ({','.join('?' * len(sts))})" if sts else "1=1"
    prm = list(sts or ())
    a = active_sql()
    sev = db.rows(f"""SELECT CASE WHEN severity IN ('critical','high','medium','low') THEN severity ELSE 'info' END sev,
                             SUM(CASE WHEN {a} THEN 1 ELSE 0 END) active, SUM(CASE WHEN {a} THEN 0 ELSE 1 END) passive,
                             COUNT(*) total, SUM(CASE WHEN kev=1 AND {a} THEN 1 ELSE 0 END) kev_active,
                             SUM(kev=1) kev_total
                      FROM vulns WHERE {where} AND {_NOT_TELCO} GROUP BY 1""", prm)
    out = {"active": 0, "passive": 0, "all": 0, "kev": {"active": 0, "passive": 0, "all": 0},
           "severity": {k: {"active": 0, "passive": 0, "all": 0} for k in ("critical", "high", "medium", "low", "info")}}
    for r in sev:
        s = out["severity"][r["sev"]]
        s["active"], s["passive"], s["all"] = int(r["active"] or 0), int(r["passive"] or 0), int(r["total"] or 0)
        out["active"] += s["active"]
        out["passive"] += s["passive"]
        out["all"] += s["all"]
        out["kev"]["active"] += int(r["kev_active"] or 0)
        out["kev"]["all"] += int(r["kev_total"] or 0)
    out["kev"]["passive"] = out["kev"]["all"] - out["kev"]["active"]
    # why the passive ones are passive: classified once per distinct source string
    why = {"version_match": 0, "third_party": 0, "discovery": 0, "no_engine": 0}
    for r in db.rows(f"SELECT source, COUNT(*) n FROM vulns WHERE {where} AND {_NOT_TELCO} GROUP BY source", prm):
        if not is_active(r["source"]):
            why[passive_reason(r["source"])] += r["n"]
    out["passive_why"] = why
    out["status"] = st
    out["mode"] = current()
    out["definition"] = {
        "active": "Proved by an engine of ours: a probe saw the weakness, or a vulnerability scanner reported it.",
        "passive": "Not proved by an active check: version-to-CVE matches, third-party intelligence, discovery-only "
                   "rows and findings with no engine recorded.",
        "all": "Every finding."}
    return out
