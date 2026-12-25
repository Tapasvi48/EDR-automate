"""Active / Passive / All switch: the counts it shows (round 6, "active").

The classification itself is easm/vulnview.py, the one definition every count, total and list of the console uses, and
every endpoint reads it from `?evidence=active|passive|all` (default active; `?vuln_evidence=` on endpoints whose own
`evidence` filters ports / hosts / web rows by engine). This module only serves the numbers the switch in the page title
row shows: how many open findings each choice holds, by severity and KEV, plus why the passive ones are passive.
"""
from fastapi import APIRouter, HTTPException, Request

from . import db, evidence, vulnview

router = APIRouter()

_NOT_TELCO = "vuln_id NOT LIKE 'telco-exposure-%'"
_STATUSES = {"open": ("open", "in-progress"), "unresolved": ("open", "in-progress"), "in-progress": ("in-progress",),
             "accepted": ("accepted",), "fixed": ("fixed",), "all": None}


@router.get("/api/easm/findings/modes")
def findings_modes(request: Request):
    """{active, passive, all} open-finding counts (vulnview: open = open or in progress) for the switch, by severity and
    KEV, and why the passive ones are passive (third_party: only a third-party database claims it; no_engine: no engine
    we can name reported it). ?status=open (default) | in-progress | accepted | fixed | all narrows the rows counted."""
    st = str(request.query_params.get("status") or "open").strip().lower()
    if st not in _STATUSES:
        raise HTTPException(400, "status must be open, in-progress, accepted, fixed, unresolved or all")
    sts = _STATUSES[st]
    where = f"status IN ({','.join('?' * len(sts))})" if sts else f"status<>'{vulnview.RETIRED}'"
    prm = list(sts or ())
    act = vulnview.active_evidence_sql("")
    sev = db.rows(f"""SELECT CASE WHEN severity IN ('critical','high','medium','low') THEN severity ELSE 'info' END sev,
                             SUM(CASE WHEN {act} THEN 1 ELSE 0 END) active, COUNT(*) total,
                             SUM(CASE WHEN kev=1 AND {act} THEN 1 ELSE 0 END) kev_active, SUM(kev=1) kev_total
                      FROM vulns WHERE {where} AND {_NOT_TELCO} GROUP BY 1""", prm)
    out = {"active": 0, "passive": 0, "all": 0, "kev": {"active": 0, "passive": 0, "all": 0},
           "severity": {k: {"active": 0, "passive": 0, "all": 0} for k in ("critical", "high", "medium", "low", "info")}}
    for r in sev:
        a, t = int(r["active"] or 0), int(r["total"] or 0)
        out["severity"][r["sev"]] = {"active": a, "passive": t - a, "all": t}
        out["active"] += a
        out["all"] += t
        out["kev"]["active"] += int(r["kev_active"] or 0)
        out["kev"]["all"] += int(r["kev_total"] or 0)
    out["passive"] = out["all"] - out["active"]
    out["kev"]["passive"] = out["kev"]["all"] - out["kev"]["active"]
    why = {"third_party": 0, "no_engine": 0}
    for r in db.rows(f"""SELECT source, COUNT(*) n FROM vulns WHERE {where} AND {_NOT_TELCO} AND NOT {act}
                         GROUP BY source""", prm):
        why["third_party" if evidence.classify(r["source"]) == "passive" else "no_engine"] += r["n"]
    out["passive_why"] = why
    out["status"] = st
    out["evidence_kind"] = vulnview.kind(dict(request.query_params))
    out["definition"] = {
        "active": "Measured on the asset by an engine of ours (or an imported scanner report), or rated confirmed / likely.",
        "passive": "Not measured by us: a third-party database's claim, or a finding no engine we can name reported.",
        "all": "Every open finding, active and passive."}
    return out
