"""Read-only inventory annotations maintained by the deployment operator."""
import ipaddress
import json
from datetime import date, datetime, timezone

from .telecom_posture import evidence_age

ROLES = {"core", "interconnect", "management", "subscriber", "voice", "messaging", "transport"}
BOUNDARIES = {"private", "partner", "public"}
_FIELDS = {"ip", "first_seen", "scope_id", "scope_value", "role", "boundary", "attested_on", "review_by"}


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
            if not isinstance(row, dict) or row.keys() != _FIELDS:
                raise ValueError
            ip, first, sid, target = (row[k] for k in ("ip", "first_seen", "scope_id", "scope_value"))
            if str(ipaddress.ip_address(ip)) != ip or len(first) > 48:
                raise ValueError
            if type(sid) is not int or sid < 1 or not isinstance(target, str) or not 1 <= len(target) <= 255:
                raise ValueError
            if row["role"] not in ROLES or row["boundary"] not in BOUNDARIES:
                raise ValueError
            signed, due = _iso_date(row["attested_on"]), _iso_date(row["review_by"])
            if signed > due or signed < _timestamp(first).date():
                raise ValueError
            key = (ip, first, sid, target)
            if key in entries:
                raise ValueError
            entries[key] = {k: row[k] for k in ("role", "boundary", "attested_on", "review_by")}
    except (ValueError, TypeError, RecursionError, OverflowError):
        return "invalid", {}
    return "ready", entries


def review(entries, key, *, as_of, basis, surface, observed_at, same_scan):
    """A comparison cue is neither public reachability nor a compliance verdict."""
    entry = entries.get(key)
    if not entry:
        return {"status": "undeclared"}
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
    return {**entry, "status": status}
