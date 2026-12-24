"""Bulk seed import and the scan budget.

Import    paste or upload a list of IPs, CIDRs, a-b ranges and domains (one per line, or comma / space separated), or
          a CSV with a header (value or target, plus optional label, owner, tags, lob, schedule_minutes, note). Each
          entry is validated and normalised (a CIDR to its network address, a host name to lower case), then:
            rejected   not an IP / CIDR / range / host name; an ASN (it needs the subnet picker of Add seed); larger than
                       max_scope; a private / reserved address on an external seed (unless allow_private)
            duplicate  the same value appears earlier in this import
            covered    an existing seed, or another entry of this import, already holds all of it
            overlaps   it would contain existing seeds (added anyway with confirm_overlap)
            added      (would_add on a dry run)
          Nothing is scanned by the import itself. A new seed has never been scanned, so it is due at once and the
          scheduler starts it as capacity allows (max_concurrent_scans).

Budget    how many seeds and addresses are due now, in the next N hours and on each of the next 7 days, from each
          seed's own repeat interval (the same rule as scanner.due_targets), with an estimate of the scanner time
          that takes from the recent scan durations.
"""
import bisect
import csv
import io
import ipaddress
import re
import sqlite3
from datetime import timedelta

from . import db
from .reports import parse_time

MAX_LINES = 20000
_ASN_RX = re.compile(r"(?i)^as(?:n:?)?\s*\d{1,10}$")
_CSV_FIELDS = ("label", "owner", "tags", "lob", "schedule_minutes", "note")


def _span(kind, data):
    """(version, first, last) as integers, or None for a host name."""
    if kind == "cidr":
        return data.version, int(data.network_address), int(data.broadcast_address)
    if kind == "range":
        return data[0].version, int(data[0]), int(data[1])
    if kind == "ip":
        a = ipaddress.ip_address(data[0])
        return a.version, int(a), int(a)
    return None


# address space that is never reachable from the internet: RFC 1918, carrier-grade NAT, loopback, link-local,
# "this network", multicast / reserved, and the IPv6 equivalents
_NON_ROUTABLE = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]


def _not_public(kind, data):
    """True when any part of the seed lies in non-routable space."""
    sp = _span(kind, data)
    if not sp:
        return False
    for net in _NON_ROUTABLE:
        if net.version == sp[0] and sp[1] <= int(net.broadcast_address) and int(net.network_address) <= sp[2]:
            return True
    return False


def normalise(value):
    """(kind, canonical value, addresses, span) or raises ValueError with the reason."""
    v = str(value or "").strip().strip("\"'").strip()
    if not v:
        raise ValueError("empty")
    if _ASN_RX.match(v):
        raise ValueError("ASN seeds need Add seed, where you pick the announced subnets to add")
    if len(v) > 260:
        raise ValueError("too long")
    kind, data, size = db.parse_scope(v)
    if not kind:
        raise ValueError("not an IP, CIDR, a-b range or host name")
    if kind == "cidr":
        canon = str(data) if data.num_addresses > 1 else str(data.network_address)
        if data.num_addresses == 1:
            kind, data = "ip", [str(data.network_address)]
    elif kind == "range":
        canon = f"{data[0]}-{data[1]}" if data[0] != data[1] else str(data[0])
        if data[0] == data[1]:
            kind, data = "ip", [str(data[0])]
    elif kind == "ip":
        canon = str(ipaddress.ip_address(data[0]))
        data = [canon]
    else:
        canon = v.lower().rstrip(".")
        data = [canon]
    return kind, canon, size, data


def parse_input(text):
    """[(line_no, raw value, extra fields)] from pasted text or CSV text."""
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    lines = text.split("\n")
    first = next((ln for ln in lines if ln.strip() and not ln.strip().startswith("#")), "")
    head = [h.strip().lower() for h in next(csv.reader([first]))] if first else []
    out = []
    if head and ("value" in head or "target" in head or "seed" in head):
        col = head.index("value") if "value" in head else head.index("target") if "target" in head else head.index("seed")
        reader = csv.reader(io.StringIO(text))
        seen_head = False
        for n, row in enumerate(reader, 1):
            if not row or not any(x.strip() for x in row) or row[0].strip().startswith("#"):
                continue
            if not seen_head:
                seen_head = True
                continue
            extra = {f: row[head.index(f)].strip() for f in _CSV_FIELDS if f in head and head.index(f) < len(row)}
            out.append((n, row[col].strip() if col < len(row) else "", extra))
        return out
    for n, ln in enumerate(lines, 1):
        ln = ln.split("#", 1)[0].strip()
        if not ln:
            continue
        for tok in re.split(r"[,;\s]+", ln):
            if tok:
                out.append((n, tok, {}))
    return out


class _Index:
    """Existing seed spans, for 'is X covered by a seed' / 'does X contain seeds' in O(log n)."""

    def __init__(self, seeds):
        self.by_ver = {}
        self.names = {}
        for t in seeds:
            kind, data, _ = db.parse_scope(t["value"])
            sp = _span(kind, data) if kind in ("cidr", "range", "ip") else None
            if sp:
                self.by_ver.setdefault(sp[0], []).append((sp[1], sp[2], t))
            elif kind == "host":
                self.names[str(t["value"]).strip().lower()] = t
        self.idx = {}
        for ver, items in self.by_ver.items():
            items.sort(key=lambda x: (x[0], -x[1]))
            starts = [i[0] for i in items]
            best, pref = None, []
            for it in items:   # prefix: the item with the furthest end among those starting at or before here
                if best is None or it[1] > best[1]:
                    best = it
                pref.append(best)
            self.idx[ver] = (starts, items, pref)

    def covering(self, sp):
        ent = self.idx.get(sp[0])
        if not ent:
            return None
        starts, _items, pref = ent
        i = bisect.bisect_right(starts, sp[1]) - 1
        if i >= 0 and pref[i][1] >= sp[2]:
            return pref[i][2]
        return None

    def inside(self, sp):
        ent = self.idx.get(sp[0])
        if not ent:
            return []
        starts, items, _ = ent
        lo, hi = bisect.bisect_left(starts, sp[1]), bisect.bisect_right(starts, sp[2])
        return [it[2] for it in items[lo:hi] if it[1] <= sp[2]]


def import_seeds(text, opts, actor="aether.admin"):
    """Validate, de-duplicate and (unless dry_run) add seeds. Returns a summary and one row per entry."""
    entries = parse_input(text)
    if not entries:
        raise ValueError("No entries found: paste IPs, CIDRs, ranges or host names, one per line or comma separated")
    if len(entries) > MAX_LINES:
        raise ValueError(f"Too many entries ({len(entries):,}); import at most {MAX_LINES:,} at a time")
    s = db.get_settings()
    max_scope = int(s.get("max_scope") or 1048576)
    dry = bool(opts.get("dry_run"))
    allow_private = bool(opts.get("allow_private"))
    confirm_overlap = bool(opts.get("confirm_overlap"))
    surface = "internal" if opts.get("surface") == "internal" else "external"
    try:
        schedule = max(0, int(opts.get("schedule_minutes", 10080)))
    except (TypeError, ValueError):
        raise ValueError("schedule_minutes must be a number")
    defaults = {k: str(opts.get(k) or "")[:200] for k in ("owner", "tags", "lob", "note")}
    existing = db.rows("SELECT id, label, value, enabled FROM targets")
    index = _Index(existing)
    seen = {}
    rows, plan = [], []
    for line, raw, extra in entries:
        rec = {"line": line, "input": raw[:300], "value": "", "kind": "", "addresses": 0, "status": "", "reason": ""}
        rows.append(rec)
        try:
            kind, canon, size, data = normalise(raw)
        except ValueError as e:
            rec.update(status="rejected", reason=str(e))
            continue
        rec.update(value=canon, kind=kind, addresses=size)
        if size > max_scope:
            rec.update(status="rejected", reason=f"{size:,} addresses is over max_scope ({max_scope:,}); split it")
            continue
        if surface == "external" and not allow_private and _not_public(kind, data):
            rec.update(status="rejected", reason="private or reserved address on an external seed (set allow_private, or surface internal)")
            continue
        if canon in seen:
            rec.update(status="duplicate", reason=f"same as line {seen[canon]}")
            continue
        seen[canon] = line
        sp = _span(kind, data)
        if sp is None:
            t = index.names.get(canon)
            if t:
                rec.update(status="covered", reason=f"already a seed: {t['label']} ({t['value']})")
                continue
        else:
            t = index.covering(sp)
            if t:
                rec.update(status="covered", reason=f"inside seed {t['label']} ({t['value']})")
                continue
            inner = index.inside(sp)
            if inner and not confirm_overlap:
                names = ", ".join(x["value"] for x in inner[:3]) + (f" and {len(inner) - 3} more" if len(inner) > 3 else "")
                rec.update(status="overlaps", reason=f"contains existing seed(s) {names}; set confirm_overlap to add it anyway")
                continue
        rec["status"] = "would_add" if dry else "added"
        plan.append((rec, kind, extra, sp))
    # inside the same import: an entry another entry covers (a /32 next to its /24, earlier or later) is dropped in
    # favour of the wider one. Sorted by start, then widest first, then earliest line: anything an earlier item in
    # that order reaches past is covered by it.
    spans = sorted((x for x in plan if x[3]), key=lambda x: (x[3][0], x[3][1], -x[3][2], x[0]["line"]))
    best = {}
    for rec, _kind, _extra, sp in spans:
        b = best.get(sp[0])
        if b and b[3][2] >= sp[2]:
            rec.update(status="covered", reason=f"inside {b[0]['value']} from line {b[0]['line']} of this import")
            continue
        if not b or sp[2] > b[3][2]:
            best[sp[0]] = (rec, None, None, sp)
    final = [(rec, kind, extra) for rec, kind, extra, _sp in plan if rec["status"] in ("added", "would_add")]
    added = 0
    if not dry and final:
        c = db.get_conn()
        now = db.iso()
        c.execute("BEGIN")
        try:
            for rec, kind, extra in final:
                try:
                    sched = int(extra.get("schedule_minutes")) if str(extra.get("schedule_minutes") or "").isdigit() else schedule
                    cur = c.execute("""INSERT INTO targets(label, kind, value, owner, tags, lob, authorized, enabled, schedule_minutes,
                                       max_ips, profile, note, created_at, surface, created_by)
                                       VALUES (?,?,?,?,?,?,1,1,?,1024,'standard',?,?,?,?)""",
                                    (str(extra.get("label") or rec["value"])[:200], kind, rec["value"],
                                     str(extra.get("owner") or defaults["owner"])[:200], str(extra.get("tags") or defaults["tags"])[:500],
                                     str(extra.get("lob") or defaults["lob"])[:200], sched,
                                     str(extra.get("note") or defaults["note"] or "Bulk import")[:1000], now, surface, actor[:120]))
                    rec["id"] = cur.lastrowid
                    added += 1
                except sqlite3.IntegrityError:
                    rec.update(status="covered", reason="already a seed")
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    addresses = sum(r["addresses"] for r in rows if r["status"] in ("added", "would_add"))
    return {"ok": True, "dry_run": dry, "entries": len(rows), "added": added, "counts": counts,
            "addresses": addresses, "rows": rows}


# ------------------------------------------------------------------ scan budget
def budget(hours=24, now=None, s=None):
    """Seeds and addresses due now / within `hours` / per day for 7 days, plus a time estimate."""
    s = s or db.get_settings()
    now = now or db.now()
    hours = max(1, min(24 * 31, int(hours)))
    weekly = s.get("weekly_scan_enabled") == "1"
    try:
        sched_on = int(s.get("auto_scan_minutes") or 0) > 0 or weekly
    except (TypeError, ValueError):
        sched_on = weekly
    horizon = now + timedelta(hours=hours)
    days = [{"date": (now + timedelta(days=i)).strftime("%Y-%m-%d"), "seeds": 0, "addresses": 0} for i in range(7)]
    seeds, due_now, due_window, never = [], {"seeds": 0, "addresses": 0}, {"seeds": 0, "addresses": 0}, 0
    unscheduled = {"seeds": 0, "addresses": 0}
    for t in db.rows("""SELECT t.id, t.label, t.value, t.enabled, t.schedule_minutes, t.last_scan_at, t.last_attempt_at,
                               (SELECT MAX(s.started_at) FROM scans s WHERE s.target_id=t.id) last_attempt
                        FROM targets t WHERE t.enabled=1 ORDER BY t.id"""):
        _, _, size = db.parse_scope(t["value"])
        minutes = int(t["schedule_minutes"] or 0) or (7 * 1440 if weekly else 0)
        if not minutes:
            unscheduled["seeds"] += 1
            unscheduled["addresses"] += size
            continue
        # as scanner.due_targets: a batch scan's start counts too (targets.last_attempt_at; its row has no target_id)
        last = max([x for x in (t.get("last_scan_at"), t.get("last_attempt"), t.get("last_attempt_at")) if x] or [""])
        if last:
            lt = parse_time(last) or now
            nxt = lt + timedelta(minutes=minutes)
        else:
            never += 1
            nxt = now
        row = {"id": t["id"], "label": t["label"], "value": t["value"], "addresses": size, "every_minutes": minutes,
               "last_scan": last or None, "next_due": db.iso(nxt), "overdue_hours": max(0, round((now - nxt).total_seconds() / 3600, 1))}
        seeds.append(row)
        if nxt <= now:
            due_now["seeds"] += 1
            due_now["addresses"] += size
        if nxt <= horizon:
            due_window["seeds"] += 1
            due_window["addresses"] += size
        # per day: the seed recurs every `minutes`; count each run that lands in the next 7 days
        k = max(nxt, now)
        end = now + timedelta(days=7)
        guard = 0
        while k < end and guard < 7 * 1440:
            i = (k.date() - now.date()).days
            if 0 <= i < 7:
                days[i]["seeds"] += 1
                days[i]["addresses"] += size
            k += timedelta(minutes=minutes)
            guard += 1
    # how long a scan takes per address, from recent finished scans of this console
    rec = db.rows("""SELECT started_at, finished_at, ips_total FROM scans WHERE status IN ('ok','partial') AND finished_at IS NOT NULL
                     AND COALESCE(ips_total,0)>0 ORDER BY id DESC LIMIT 200""")
    secs, ips = 0.0, 0
    for r in rec:
        a, b = parse_time(r["started_at"]), parse_time(r["finished_at"])
        if a and b and b > a:
            secs += (b - a).total_seconds()
            ips += r["ips_total"]
    per_ip = (secs / ips) if ips else None
    par = max(1, int(s.get("max_concurrent_scans") or 3))
    est = round(due_window["addresses"] * per_ip / par / 3600, 2) if per_ip else None
    seeds.sort(key=lambda x: x["next_due"])
    return {"generated": db.iso(now), "hours": hours, "scheduler_on": sched_on, "weekly_scan": weekly,
            "due_now": due_now, "due_in_window": due_window, "never_scanned": never, "unscheduled": unscheduled,
            "per_day": days, "seconds_per_address": round(per_ip, 2) if per_ip else None, "parallel_scans": par,
            "estimated_hours": est, "fits_in_window": (est <= hours) if est is not None else None,
            "seeds": seeds[:2000], "seeds_total": len(seeds)}
