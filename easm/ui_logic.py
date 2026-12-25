"""Read endpoints that keep the console's numbers consistent (round 2, "logic").

GET /api/easm/domains/names — every live host that carries a DNS name, one row per (name, address). The Domains page
built its host-name rows from `/hosts?size=500`, so on 1,500 hosts it listed the names of the first 500 only while the
Overview / Dashboards tile counts every name (server._domain_counts). This list is what that count counts.

GET /api/easm/logic/consistency — the headline numbers every page shows, computed once with the shared counting rules,
plus the cross-checks between them. Used by the tests (and handy when a page looks off): if two pages disagree, the
`checks` list names the pair.
"""
from fastapi import APIRouter

from . import db

router = APIRouter()

_NAMES_CAP = 50_000


@router.get("/api/easm/domains/names")
def domain_names():
    rows = db.rows(f"""SELECT h.ip, LOWER(TRIM(h.hostname)) hostname, h.asn, h.asn_holder, h.org, h.up, h.first_seen,
                              h.last_seen, h.target_id
                       FROM hosts h WHERE h.up=1 AND COALESCE(TRIM(h.hostname),'')<>''
                       ORDER BY h.last_seen DESC, h.ip LIMIT {_NAMES_CAP + 1}""")
    truncated = len(rows) > _NAMES_CAP
    rows = rows[:_NAMES_CAP]
    return {"rows": rows, "total": len(rows), "names": len({r["hostname"] for r in rows}), "truncated": truncated}


@router.get("/api/easm/logic/consistency")
def consistency(evidence: str = "active"):
    """?evidence=active (default) | passive | all: the finding numbers compared are of that kind (easm/vulnview.py)."""
    from . import server, vulnview   # late import: server includes this router
    kind = vulnview.kind({"evidence": evidence})
    ov = server._overview_build(kind)
    from . import ui_exposure, ui_certweb
    ex = ui_exposure.build(None, kind=kind)
    certs, groups, intercepted = ui_certweb._load_certs()
    cs = ui_certweb._summary(certs, groups, intercepted)
    ds = server._dashboards_build(kind)
    ident_total, ident_priv = server._identity_totals()
    nums = {
        "hosts_live": ov["hosts_up"],
        "open_ports": ov["open_ports"],
        "risky_ports": ov["risky_ports"],
        "findings_open": ov["vulns"]["total"],
        "kev_open": ov["vulns"]["kev"],
        "certificates": cs["total"],
        "certs_expired": cs["buckets"]["expired"],
        "certs_30d": cs["buckets"]["d7"] + cs["buckets"]["d30"],
        "changes_7d": ov["changes_7d"],
        "domains": ds["summary"]["domains"] + ds["summary"]["subdomains"],
        "identities": ident_total,
        "identities_privileged": ident_priv,
    }
    pairs = [
        ("hosts_live", "exposure.totals.hosts", ex["totals"]["hosts"]),
        ("hosts_live", "dashboards.summary.external_ips", ds["summary"]["external_ips"]),
        ("open_ports", "exposure.totals.open_ports", ex["totals"]["open_ports"]),
        ("open_ports", "dashboards.summary.network_services", ds["summary"]["network_services"]),
        ("open_ports", "dashboards.trend_network_services[-1]", ds["summary"]["trend_network_services"]["values"][-1]),
        ("risky_ports", "exposure.totals.risky_ports", ex["totals"]["risky_ports"]),
        ("risky_ports", "dashboards.risky.total", ds["risky"]["total"]),
        ("findings_open", "exposure.findings.total", ex["findings"]["total"]),
        ("findings_open", "overview severity sum", sum(ov["vulns"][k] or 0 for k in ("critical", "high", "medium", "low", "info"))),
        ("kev_open", "exposure.findings.kev", ex["findings"]["kev"]),
        ("kev_open", "dashboards.vuln.kev", ds["vuln"]["kev"]),
        ("certificates", "overview.tls_stats.total", ov["tls_stats"]["total"]),
        ("certificates", "exposure.certs.total", ex["certs"]["total"]),
        ("certificates", "dashboards.summary.certs", ds["summary"]["certs"]),
        ("certs_expired", "overview.tls_stats.expired", ov["tls_stats"]["expired"]),
        ("certs_expired", "exposure.certs.expired", ex["certs"]["expired"]),
        ("certs_30d", "overview.tls_stats.month", ov["tls_stats"]["month"]),
        ("certs_30d", "exposure.certs.d7+d30", ex["certs"]["d7"] + ex["certs"]["d30"]),
        ("domains", "overview.assets.domains", ov["assets"]["domains"]),
        ("identities", "overview.assets.identities", ov["assets"]["identities"]),
    ]
    checks = [{"number": k, "where": where, "expected": nums[k], "got": got, "ok": nums[k] == got}
              for k, where, got in pairs]
    return {"numbers": nums, "checks": checks, "ok": all(c["ok"] for c in checks), "generated_at": db.iso(),
            "evidence_kind": kind}
