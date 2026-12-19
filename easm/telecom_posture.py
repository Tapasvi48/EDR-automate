"""Defensive triage of existing telecom inventory observations; does not probe targets."""
from datetime import datetime, timedelta

from . import evidence

CONTEXT = {
    "Mobile core (signalling)": "Confirm the control-plane owner and that access matches approved signalling relationships.",
    "Mobile core (user plane)": "Confirm which network owns the subscriber data path and review its segmentation policy.",
    "Mobile core (charging)": "Confirm the charging-system owner and review access to charging and mediation systems.",
    "5G/CUPS (signalling)": "Confirm the control/user-plane separation and the approved access path with the core team.",
    "LTE/IMS signalling": "Have the core or roaming team compare this service with approved partner and interconnect policy.",
    "SS7 / SIGTRAN": "Have the signalling team verify the interconnect owner and the approved traffic boundary.",
    "Voice / VoLTE / IMS": "Check whether this is an approved session border controller or an unintended exposure.",
    "Voice (media gw ctrl)": "Verify media gateway ownership and whether the management path is intended.",
    "Messaging (SMS)": "Have messaging operations verify the gateway and its approved partner access.",
    "AAA": "Confirm the authentication service owner and compare access with the approved client list.",
    "OAM (CPE mgmt)": "Confirm the device-management role and approved access from managed devices.",
    "OAM (network mgmt)": "Have network operations check the approved management access path.",
    "Routing": "Verify the border router role and approved peers before treating the observation as unintended exposure.",
    "Subscriber data": "Confirm the service role with the data owner and review the approved access boundary.",
    "Subscriber data / billing": "Confirm the application and data owner; a port number alone does not identify a billing system.",
}


def triage(port_rows, *, observation_scope=None):
    """Report reachability evidence, not protocol identity or public exposure."""
    if not port_rows:
        return "missing"
    if observation_scope is not None:
        scopes = [p.get("recorded_service_scope") for p in port_rows]
        mismatches = sum(scope is not None and scope != observation_scope for scope in scopes)
        if mismatches == len(port_rows):
            return "scope-mismatch"
        if mismatches:
            return "ambiguous"
    if all(p["state"] == "closed" for p in port_rows):
        return "closed"
    if len(port_rows) != 1:
        return "ambiguous"
    p = port_rows[0]
    kind = evidence.classify(p["source"])
    if p["state"] == "open" and kind == "active":
        return "observed"
    return "passive" if kind == "passive" else "unverified"


REVIEW_AGE_DAYS = 30


def evidence_age(last_seen, as_of):
    """Classify recency separately from reachability; malformed/future times are unknown."""
    try:
        seen = datetime.fromisoformat(last_seen)
        if seen.tzinfo is None or seen > as_of:
            return "unknown"
    except (TypeError, ValueError, OverflowError):
        return "unknown"
    return "stale" if as_of - seen > timedelta(days=REVIEW_AGE_DAYS) else "recent"


def review_reasons(record):
    """Operational review cues, not a protocol identity or a policy-violation verdict."""
    reasons = []
    if record["basis"] != "observed":
        reasons.append("reachability-unconfirmed")
    if record["basis"] == "scope-mismatch":
        reasons.append("evidence-scope-mismatch")
    elif record["evidence_age"] != "recent":
        reasons.append("evidence-" + record["evidence_age"])
    if not record["business_owner"]:
        reasons.append("owner-unassigned")
    if record["surface"] == "unknown":
        reasons.append("scope-unknown")
    if record["scope_authorized"] != 1:
        reasons.append("scope-not-approved" if record["scope_authorized"] == 0 else "scope-approval-unknown")
    return reasons

# Operator actions can overlap: an unowned observation may also lack fresh evidence.
_ACTIONS = {
    "verify-evidence": {"reachability-unconfirmed", "evidence-stale", "evidence-unknown"},
    "review-evidence-scope": {"evidence-scope-mismatch"},
    "assign-owner": {"owner-unassigned"},
    "review-boundary": {"declared-boundary-review"},
    "renew-declaration": {"owner-declaration-overdue"},
    "confirm-scope": {"scope-unknown", "scope-not-approved", "scope-approval-unknown"},
}


def queue_actions(reasons):
    reasons = set(reasons)
    return [name for name, flags in _ACTIONS.items() if reasons & flags]
