"""What an "active" vulnerability is: the one definition every count, total and list of the console uses.

  active   an OPEN finding (status open or in-progress: not fixed, not risk-accepted / false positive, not retired, and
           not a telecom-exposure roll-up row) that one of our own engines measured on the asset (an nmap NSE check
           that answered VULNERABLE, Heartbleed, nuclei, testssl / sslscan / openssl, nikto, ZAP, the web and TLS
           probes, an exposure script that got data without a password, an imported scanner report), or that the
           confidence model (easm/confidence.py) rates confirmed / likely.
  passive  an OPEN finding that is not active: a third-party database's claim about the asset (InternetDB / Shodan
           "vulns" lists, which are themselves inferred from banners) or a finding no engine we can name reported.
           Shown one filter away, never counted in an active total.
  all      every OPEN finding, active + passive.

Every endpoint that returns a vulnerability count reads `?evidence=active|passive|all` (default active) through
`kind()` and filters with `sql()`; where a total is shown it also returns `totals()` (active, passive, all) so the UI
can show "N active (M total)".

A CVE claimed only because a product version is in a CVE's affected range is not a finding at all (the owner's rule,
Dec 24: a version alone does not prove the vulnerability exists). The engines that did that, nmap's vulners NSE script
and the console's own CPE -> CVE matcher (easm/cvematch.py), no longer run, and `retire_version_only()` closes the
rows they left behind at start-up: status 'retired' with a remark that says why, kept for history, never counted."""
from . import evidence

KINDS = ("active", "passive", "all")
DEFAULT_KIND = "active"
OPEN_STATUSES = ("open", "in-progress")
RETIRED = "retired"
RETIRED_REMARK = ("Retired: this CVE was claimed only from the product version the service banner showed "
                  "(version match by {engine}). A version match does not prove the vulnerability exists, so it is "
                  "no longer a finding. History kept; not counted.")
# engines that inferred a CVE from a product version instead of testing for it (no longer run)
VERSION_ONLY = evidence.VERSION_ONLY


def kind(p, default=DEFAULT_KIND, key="evidence"):
    """`?evidence=` of a request (a dict of query parameters) -> active | passive | all. Anything else -> default.
    `?vuln_evidence=` wins when given: endpoints whose own `evidence` filters ports / hosts / web rows by the engine
    that saw them read the finding kind from `vuln_evidence` alone (key="vuln_evidence")."""
    p = p or {}
    v = str(p.get("vuln_evidence") or p.get(key) or "").strip().lower()
    return v if v in KINDS else default


def _a(alias):
    return f"{alias}." if alias else ""


def open_sql(alias="v"):
    """The finding is open (open / in-progress) and is a real finding (not a telecom-exposure roll-up row)."""
    a = _a(alias)
    return f"({a}status IN ('open','in-progress') AND {a}vuln_id NOT LIKE 'telco-exposure-%')"


_SRC_CACHE = {"key": None, "active": None}
_SRC_MAX = 900


def _active_sources():
    """The distinct vulns.source strings that classify as measured (evidence.classify), or None when there are too many
    to list. Cached until the table changes: the key holds the database, this thread's connection, its write counter,
    SQLite's data_version (bumped by another connection's commit) and the newest row id, so a write anywhere makes the
    next call read the strings again."""
    from . import db
    c = db.get_conn()
    try:
        key = (db.DB_PATH, id(c), c.total_changes, c.execute("PRAGMA data_version").fetchone()[0],
               c.execute("SELECT MAX(id) FROM vulns").fetchone()[0])
    except Exception:  # noqa: BLE001 - no vulns table yet (a bare test database): the full expression is used
        return None
    if _SRC_CACHE["key"] != key:
        srcs = [r[0] for r in c.execute(f"SELECT DISTINCT COALESCE(source,'') FROM vulns LIMIT {_SRC_MAX + 1}")]
        _SRC_CACHE.update(key=key, active=None if len(srcs) > _SRC_MAX else
                          sorted(x for x in srcs if evidence.classify(x) == "active"))
    return _SRC_CACHE["active"]


def active_evidence_sql(alias="v"):
    """Evidence part of `active` alone (no status test): rated confirmed / likely, or measured by our engines.
    "Measured" is the source strings evidence.classify calls active, inlined as SQL literals (a handful of distinct
    strings, read once per table change): the per-row instr() chain of evidence.counted_sql, which this mirrors and
    falls back to past 900 distinct strings, tripled the time of a 1,500-host list page."""
    a = _a(alias)
    act = _active_sources()
    if act is None:
        return evidence.counted_sql(f"{a}source", with_likely=True)
    lits = ",".join("'" + x.replace("'", "''") + "'" for x in act)
    src = f"COALESCE({a}source,'') IN ({lits})" if act else "0"
    return f"(COALESCE({a}confidence,'') IN ('confirmed','likely') OR {src})"


def evidence_sql(k=DEFAULT_KIND, alias="v"):
    """Evidence part of a kind (no status test), for a query whose status filter is the caller's own. 'all' -> 1=1."""
    if k == "active":
        return active_evidence_sql(alias)
    if k == "passive":
        return f"(NOT {active_evidence_sql(alias)})"
    return "(1=1)"


def sql(k=DEFAULT_KIND, alias="v"):
    """SQL predicate (no parameters) over the vulns table aliased `alias` ('' for none): open AND the kind."""
    if k == "all":
        return open_sql(alias)
    return f"({open_sql(alias)} AND {evidence_sql(k, alias)})"


def count_cols(alias="v", prefix="vulns_total"):
    """SELECT fragment with three sums over the vulns rows of a query: <prefix>_active, <prefix>_passive,
    <prefix>_all (open findings only)."""
    o, act = open_sql(alias), active_evidence_sql(alias)
    return (f"COALESCE(SUM(CASE WHEN {o} AND {act} THEN 1 ELSE 0 END),0) {prefix}_active, "
            f"COALESCE(SUM(CASE WHEN {o} AND NOT {act} THEN 1 ELSE 0 END),0) {prefix}_passive, "
            f"COALESCE(SUM(CASE WHEN {o} THEN 1 ELSE 0 END),0) {prefix}_all")


def totals(where="1=1", params=(), alias="v"):
    """{active, passive, all} open-finding counts over `vulns {alias}` rows matching `where`."""
    from . import db
    r = db.one(f"SELECT {count_cols(alias, 'n')} FROM vulns {alias} WHERE {where}", tuple(params)) or {}
    return {"active": int(r.get("n_active") or 0), "passive": int(r.get("n_passive") or 0), "all": int(r.get("n_all") or 0)}


def is_active(row):
    """Python twin of `active_evidence_sql` for one row (source, confidence)."""
    return evidence.classify(row.get("source")) == "active" or str(row.get("confidence") or "") in ("confirmed", "likely")


def is_open(row):
    return str(row.get("status") or "open") in OPEN_STATUSES and not str(row.get("vuln_id") or "").startswith("telco-exposure-")


def row_kind(row):
    """active | passive for one open finding row."""
    return "active" if is_active(row) else "passive"


def correlated_counts(where_join, alias="vv", prefix="vulns"):
    """Three correlated sub-selects for a row query (one per host / port / seed ...): `<prefix>_active`,
    `<prefix>_passive`, `<prefix>_all`. `where_join` ties the vulns alias to the outer row, e.g. "vv.ip=h.ip"."""
    o, act = open_sql(alias), active_evidence_sql(alias)
    base = f"SELECT COUNT(*) FROM vulns {alias} WHERE {where_join} AND {o}"
    return (f"({base} AND {act}) {prefix}_active, ({base} AND NOT {act}) {prefix}_passive, ({base}) {prefix}_all")


# ------------------------------------------------------------------ version-only CVEs: retired at start-up
def _version_only_rows(c):
    return c.execute("SELECT id, ip, source, status FROM vulns WHERE COALESCE(source,'')<>'' AND ("
                     + " OR ".join("instr('+'||replace(lower(source),',','+')||'+','+" + t + "+')>0" for t in sorted(VERSION_ONLY))
                     + ")").fetchall()


def retire_version_only(commit=True):
    """Rows that a version-only engine created (nmap's vulners script, the CVE matcher):
      * only version-only engines on the row -> status 'retired' with a remark that says why (history kept), wherever
        the row is not already closed by a person (fixed / accepted / false positive keep their status);
      * another engine on the row too (an NSE check that proved the same CVE, an InternetDB claim) -> the version-only
        token is dropped from its source and the row stays, judged by the evidence that is left.
    Hosts whose findings changed are re-scored. -> {'retired': n, 'cleaned': n}."""
    from . import confidence, db, findings
    c = db.get_conn()
    retired = cleaned = 0
    ips = set()
    for r in _version_only_rows(c):
        toks = evidence.tokens(r["source"])
        rest = [t for t in toks if t not in VERSION_ONLY]
        if rest:
            c.execute("UPDATE vulns SET source=? WHERE id=?", ("+".join(rest), r["id"]))
            cleaned += 1
            ips.add(r["ip"])
            continue
        if r["status"] in OPEN_STATUSES:
            eng = " / ".join(sorted({"nmap's vulners script" if t in ("nmap-vulners", "vulners") else "the CVE matcher"
                                     for t in toks if t in VERSION_ONLY}))
            c.execute("UPDATE vulns SET status=?, remark=? WHERE id=?", (RETIRED, RETIRED_REMARK.format(engine=eng), r["id"]))
            retired += 1
            ips.add(r["ip"])
    if ips:
        confidence.refresh(ips, commit=False)
        findings.rescore_hosts(ips)
    if commit:
        c.commit()
    return {"retired": retired, "cleaned": cleaned}
