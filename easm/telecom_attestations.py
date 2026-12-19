"""Read-only inventory annotations maintained by the deployment operator."""
import ipaddress
import json
from datetime import date, datetime, timezone

from .telecom_posture import evidence_age

ROLES = {"core", "interconnect", "management", "subscriber", "voice", "messaging", "transport"}
BOUNDARIES = {"private", "partner", "public"}
ASSET_AUDIENCES = {"operator-infrastructure", "customer-premises", "partner-managed"}
RENEWAL_DUE_SOON_DAYS = 30
_REQUIRED_FIELDS = {"ip", "first_seen", "scope_id", "scope_value", "role", "boundary", "attested_on", "review_by"}
_ALLOWED_FIELDS = _REQUIRED_FIELDS | {"asset_audience"}


def _iso_date(value):
    day = date.fromisoformat(value)
    if day.isoformat() != value:
        raise ValueError("date must use YYYY-MM-DD")
    return day


def _timestamp(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("timestamp requires timezone")
    return stamp.astimezone(timezone.utc)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def parse(raw):
    """Validate the complete bounded configuration, without disclosing invalid data."""
    if not raw:
        return "disabled", {}
    if len(raw) > 65536:
        return "invalid", {}
    try:
        rows = json.loads(raw, object_pairs_hook=_unique_object)
        if not isinstance(rows, list) or len(rows) > 500:
            raise ValueError
        entries = {}
        for row in rows:
            if not isinstance(row, dict) or not (_REQUIRED_FIELDS <= row.keys() <= _ALLOWED_FIELDS):
                raise ValueError
            ip, first, sid, target = (row[k] for k in ("ip", "first_seen", "scope_id", "scope_value"))
            if str(ipaddress.ip_address(ip)) != ip or len(first) > 48:
                raise ValueError
            if type(sid) is not int or sid < 1 or not isinstance(target, str) or not 1 <= len(target) <= 255:
                raise ValueError
            if row["role"] not in ROLES or row["boundary"] not in BOUNDARIES:
                raise ValueError
            entry = {k: row[k] for k in ("role", "boundary", "attested_on", "review_by")}
            if "asset_audience" in row:
                audience = row["asset_audience"]
                if not isinstance(audience, str) or audience not in ASSET_AUDIENCES:
                    raise ValueError
                entry["asset_audience"] = audience
            signed, due = _iso_date(row["attested_on"]), _iso_date(row["review_by"])
            if signed > due or signed < _timestamp(first).date():
                raise ValueError
            key = (ip, first, sid, target)
            if key in entries:
                raise ValueError
            entries[key] = entry
    except (ValueError, TypeError, RecursionError, OverflowError):
        return "invalid", {}
    return "ready", entries


def _within_inventory_lifetime(first_seen, finding_observed_at, as_of):
    try:
        return _timestamp(first_seen) <= _timestamp(finding_observed_at) <= as_of
    except (ValueError, TypeError, OverflowError):
        return False


def review(entries, key, *, as_of, basis, surface, observed_at, same_scan,
           observation_scope_matched=False, finding_observed_at=None):
    """Provide declaration context without asserting public reachability or compliance."""
    entry = entries.get(key)
    if not entry:
        return {"status": "undeclared"}
    # A declaration describes a specific generation of the inventory asset. A legacy
    # row without recorded scope, or an observation outside that generation, is not
    # evidence that the same declaration applies. Do not copy its fields or trigger
    # boundary/renewal actions on the historic observation.
    if not observation_scope_matched or not _within_inventory_lifetime(key[1], finding_observed_at, as_of):
        return {"status": "unbound"}
    today = as_of.astimezone(timezone.utc).date()
    signed, due = _iso_date(entry["attested_on"]), _iso_date(entry["review_by"])
    status = "declared"
    if signed > today:
        return {"status": "future"}
    if due < today:
        status = "expired"
    elif (same_scan and basis == "observed" and surface == "external" and entry["boundary"] != "public"
          and evidence_age(observed_at, as_of) == "recent"
          and _timestamp(observed_at).date() > signed):
        # Day-level declarations cannot establish ordering for observations on the same UTC day.
        status = "compare-boundary"
    result = {**entry, "status": status}
    # Renewal timing is independent of an evidence comparison. Date subtraction also avoids
    # overflowing at the end of the calendar supported by the declaration format.
    if 0 <= (due - today).days <= RENEWAL_DUE_SOON_DAYS:
        result["renewal_due_soon"] = True
    # Keep an expired declaration only for its review workflow, not audience classification.
    if status == "expired":
        result.pop("asset_audience", None)
    return result


def renewal_report(config_status, entries, inventory, observation_counts, *, as_of):
    """Upcoming inventory declarations, including bound assets without open service hints."""
    utc = as_of.astimezone(timezone.utc)
    today = utc.date()
    rows = []
    report = {"status": config_status, "as_of_utc": utc.isoformat(),
              "window_days": RENEWAL_DUE_SOON_DAYS, "count": None, "rows": rows}
    if config_status != "ready":
        return report
    for host in inventory:
        key = (host["ip"], host["first_seen"], host["scope_id"], host["scope_value"])
        entry = entries.get(key)
        if not entry or _timestamp(key[1]) > utc or _iso_date(entry["attested_on"]) > today:
            continue
        days = (_iso_date(entry["review_by"]) - today).days
        if 0 <= days <= RENEWAL_DUE_SOON_DAYS:
            rows.append({"ip": key[0], "review_by": entry["review_by"], "days_until_review": days,
                         "matching_observations": observation_counts.get(key, 0)})
    # IPs can span IPv4 and IPv6; preserve a deterministic tie-break for scoped IPv6.
    def sort_key(row):
        address = ipaddress.ip_address(row["ip"])
        return row["review_by"], address.version, int(address), row["ip"]

    rows.sort(key=sort_key)
    report["count"] = len(rows)
    return report
