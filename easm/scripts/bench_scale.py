#!/usr/bin/env python3
"""Scale benchmark for the scan pipeline: drives easm/scanner.py `_worker` (and the scheduler) over ~2,000 addresses
with every external tool mocked by a timed fake, and prints wall time, tool runs, peak threads and peak memory.

Nothing touches the network: masscan / nmap are replaced at the process-runner level (procutil.run_bounded), so the
scanner's own command builders, tool semaphore, artifact capture and XML / list parsers still run for real; the slow
engines (crawl, nuclei, web & TLS, snapshots, mirror, passive lookups, whois) are replaced at their function.

Each fake sleeps `SCALE x` a realistic duration (masscan pays its 10 s `--wait` plus probes / rate; nmap -sV ~25 s a
run; nuclei 60 s; web & TLS 40 s; ...), so the wall time divided by SCALE estimates the real-world duration of the
same scan (an over-estimate: the scanner's own CPU / SQLite time is multiplied too).

Scenarios
  seeds   2,000 single-IP seeds, one "all enabled seeds" scan
  range   one /21 seed (2,048 addresses), one scan
  sched   2,000 single-IP seeds that are all due, driven through scheduler_tick until every seed has a finished scan
  db      SQLite only: 2,000 hosts x 10 ports (+ findings, web rows) written through _apply_host (partial, then the
          final diff), then the scan's hot read queries timed and their query plans checked for full-table scans

Measured (Dec 2026, scale 0.002, 2,000 addresses / 300 live; real-world estimates):
              before (08038b7)                       after
  seeds       first 32.5 h, daily repeat 32.0 h      first 2.4 h, daily repeat 2.5 h   (masscan 2,000 -> 22)
  sched       32.1 h (2,000 scans), RSS 397 MB       2.5 h (8 batch scans), RSS 174 MB
  range       first 4.1 h, daily repeat 2.3 h        first 2.3 h, daily repeat 2.2 h
  db          known TCP ports of one of 2,000 seeds: 21.5 ms -> 0.027 ms

Usage:  python easm/scripts/bench_scale.py [seeds|range|sched|db|all] [--scale 0.002] [--live 300] [--ips 2000] [--repeat]
"""
import argparse
import ipaddress
import os
import random
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))

from easm import db, procutil, scanner  # noqa: E402

# realistic durations of one run of each tool, in seconds (multiplied by --scale)
T = {
    "masscan_wait": 10.0,      # masscan --wait 10 after its last probe
    "nmap_sv": 25.0,           # nmap -sV + safe scripts, one run
    "nmap_sv_per_host": 2.0,   # extra per additional host in the same run (nmap probes hosts in parallel)
    "nmap_udp": 40.0,          # nmap -sU -sV on the UDP major set, one run
    "nmap_udp_per_host": 0.5,
    "crawl": 15.0, "nuclei": 60.0, "enrich": 40.0,
    "snapshot": 2.0, "mirror": 10.0, "page_shots": 5.0,
    "passive": 0.5,            # one passive internet-DB lookup (all sources) of one address
    "identity": 1.0,           # one RDAP / whois lookup
}
WEB = (80, 443, 8080)


class World:
    """The fake internet: which addresses are live and which ports they have open."""

    def __init__(self, addrs, live_n, rng):
        self.addrs = addrs
        live = rng.sample(addrs, min(live_n, len(addrs)))
        pool = [22, 25, 80, 443, 3389, 8080, 8443, 3306]
        self.ports = {ip: sorted(rng.sample(pool, rng.randint(1, 4))) for ip in live}
        self.lock = threading.Lock()
        self.runs = {}

    def count(self, what):
        with self.lock:
            self.runs[what] = self.runs.get(what, 0) + 1


def _targets_in(argv):
    out = []
    for tok in argv:
        try:
            if "/" in tok:
                out.extend(str(a) for a in ipaddress.ip_network(tok, strict=False))
            elif "-" in tok and tok.count(".") >= 6:
                a, b = tok.split("-", 1)
                out.extend(str(ipaddress.ip_address(i)) for i in range(int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b)) + 1))
            else:
                out.append(str(ipaddress.ip_address(tok)))
        except ValueError:
            continue
    return out


def _ports_arg(argv):
    if "-p" not in argv:
        return set(range(1, 1001))
    spec = argv[argv.index("-p") + 1]
    out = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


def _nmap_xml(world, ips, ports, udp=False):
    hosts = []
    for ip in ips:
        open_ = [] if udp else [p for p in world.ports.get(ip, ()) if p in ports]
        if ip not in world.ports:
            continue
        pxml = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/>'
                       f'<service name="{"http" if p in WEB else "ssh"}" product="svc" version="1.{p}"/></port>'
                       for p in open_)
        hosts.append(f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>{pxml}</ports></host>')
    return '<?xml version="1.0"?><nmaprun>' + "".join(hosts) + "<runstats><finished/></runstats></nmaprun>"


def fake_run_bounded(world, scale):
    def run(cmd, timeout, input=None, cancel_event=None, **kw):  # noqa: A002
        tool = os.path.basename(str(cmd[0]))
        argv = [str(x) for x in cmd]
        if tool == "masscan":
            world.count("masscan")
            addrs = _targets_in(argv[1:argv.index("-p")])
            ports = _ports_arg(argv)
            rate = float(argv[argv.index("--rate") + 1])
            secs = T["masscan_wait"] + len(addrs) * len(ports) / max(1.0, rate)
            _sleep(secs * scale, cancel_event)
            lines = [f"open tcp {p} {ip} 1700000000" for ip in addrs for p in world.ports.get(ip, ()) if p in ports]
            return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")
        if tool == "nmap":
            tail = []   # the address list is at the end of the argv
            for tok in reversed(argv):
                if _targets_in([tok]):
                    tail.extend(_targets_in([tok]))
                else:
                    break
            ips = tail
            udp = "-sU" in argv
            world.count("nmap_udp" if udp else "nmap_sv")
            base = T["nmap_udp"] if udp else T["nmap_sv"]
            per = T["nmap_udp_per_host"] if udp else T["nmap_sv_per_host"]
            _sleep((base + per * max(0, len(ips) - 1)) * scale, cancel_event)
            return subprocess.CompletedProcess(cmd, 0, _nmap_xml(world, ips, _ports_arg(argv), udp), "")
        world.count(tool)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return run


def _sleep(secs, cancel_event=None):
    end = time.monotonic() + secs
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return
        if cancel_event is not None and cancel_event.is_set():
            raise procutil.Cancelled("cancelled")
        time.sleep(min(left, 0.05))


def patches(world, scale):
    def timed(name, secs, result):
        def f(*a, **k):
            world.count(name)
            _sleep(secs * scale)
            return result(*a, **k) if callable(result) else result
        return f

    def passive_lookup(ip, s, sources=None):
        world.count("passive")
        _sleep(T["passive"] * scale)
        return {"ports": [], "vulns": [], "hostnames": [], "errors": {}}

    def enrich_host(ip, rec, s, profile, phase=None, allow_shot=True):
        world.count("enrich")
        _sleep(T["enrich"] * scale)
        web = [{"port": p["port"], "scheme": "http", "status": 200, "title": f"home {ip}"}
               for p in rec.get("ports") or [] if p.get("port") in WEB]
        return {"ports": [], "vulns": [{"port": web[0]["port"], "vuln_id": f"HDR-{ip}", "name": "missing header",
                                        "severity": "low", "cvss": 0, "source": "curl"}] if web else [],
                "web": web, "failed": set()}

    def crawl(bases, s, timeout=None, cap=1000):
        world.count("crawl")
        _sleep(T["crawl"] * scale)
        return [b.rstrip("/") + "/login" for b in bases]

    def nuclei(ip, ports, phase, cancel_event=None, extra_urls=None, status=None, s=None):
        world.count("nuclei")
        _sleep(T["nuclei"] * scale, cancel_event)
        if status is not None:
            status["status"] = "ok"
        return []

    def identities(ips, workers=6, cap=400):
        world.count("identity")
        _sleep(T["identity"] * scale)
        return {ip: {"asn": "AS64500", "asn_holder": "bench", "org": "bench"} for ip in ips}

    have = {"nmap", "masscan", "nuclei"}
    return [
        mock.patch.object(procutil, "run_bounded", side_effect=fake_run_bounded(world, scale)),
        mock.patch.object(scanner, "have", side_effect=lambda t: t in have),
        mock.patch.object(scanner, "cdn_classify", return_value={}),
        mock.patch.object(scanner, "_run_nuclei", side_effect=nuclei),
        mock.patch.object(scanner, "cached_call", side_effect=lambda ns, key, ttl, fn, *a, **k: fn()),
        mock.patch.object(scanner.enrich, "enrich_host", side_effect=enrich_host),
        mock.patch.object(scanner.enrich, "crawl_ready", return_value=True),
        mock.patch.object(scanner.enrich, "katana_crawl", side_effect=crawl),
        mock.patch.object(scanner.enrich, "page_snapshot", side_effect=timed("snapshot", T["snapshot"], None)),
        mock.patch.object(scanner.enrich, "mirror_site", side_effect=timed("mirror", T["mirror"], {})),
        mock.patch.object(scanner.enrich, "mirror_pages", side_effect=timed("mirror_pages", T["mirror"], {})),
        mock.patch.object(scanner.enrich, "page_screenshots", side_effect=timed("page_shots", T["page_shots"], [])),
        mock.patch.object(scanner.sources, "passive_lookup", side_effect=passive_lookup),
        mock.patch.object(scanner.sources, "tool_exe", return_value=None),
        mock.patch.object(scanner.sources, "nuclei_templates", return_value=["x"]),
        mock.patch.object(scanner.intel, "identities", side_effect=identities),
        mock.patch.object(scanner.notify, "dispatch", return_value={}),
        mock.patch.object(scanner, "_name_resolves_to", return_value=False),
        mock.patch.object(scanner, "WARM_PROFILES_IN_BACKGROUND", False),
    ]


class Peak:
    """Samples the live thread count while a scenario runs."""

    def __init__(self):
        self.threads = threading.active_count()
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self._stop.wait(0.01):
            self.threads = max(self.threads, threading.active_count())

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *a):
        self._stop.set()
        self._t.join()


def fresh_db(tmp):
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None
    db.DB_PATH = os.path.join(tmp, f"bench-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    scanner._TOOL_SEM["sem"] = None
    if hasattr(scanner, "_DISC_SEM"):   # absent before the scale work: the script also measures older code
        scanner._DISC_SEM["sem"] = None
    db.init_db()
    db.set_settings({"cve_match_enabled": "0", "first_scan_deep": "0", "deep_scan_biweekly": "0",
                     "deep_recheck_hours": "0", "bbot_enabled": "0", "artifacts_enabled": "1"})
    return db.get_conn()


def add_seeds(c, values, schedule=0):
    for v in values:
        kind = db.parse_scope(v)[0]
        c.execute("INSERT INTO targets(label, value, kind, enabled, authorized, schedule_minutes, max_ips, created_at)"
                  " VALUES (?,?,?,1,1,?,1024,?)", (v, v, kind, schedule, db.iso()))
    c.commit()


def run_worker(target_id):
    job = scanner._new_job("bench", "full", target_id)
    scanner._worker(job, target_id, None, "manual", "full", [], False)
    return job


def scenario(name, n_ips, live, scale, tmp, repeat=False):
    rng = random.Random(7)
    base = int(ipaddress.ip_address("10.20.0.0"))
    addrs = [str(ipaddress.ip_address(base + i)) for i in range(n_ips)]
    world = World(addrs, live, rng)
    c = fresh_db(tmp)
    if name == "range":
        prefix = 32 - max(0, (n_ips - 1).bit_length())
        net = ipaddress.ip_network(f"10.20.0.0/{prefix}")
        world = World([str(a) for a in net.hosts()], live, rng)
        add_seeds(c, [str(net)])
    else:
        add_seeds(c, addrs, schedule=1440 if name == "sched" else 0)
    tid = db.one("SELECT id FROM targets ORDER BY id LIMIT 1")["id"] if name == "range" else None
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = time.monotonic()
    with ExitStack() as st, Peak() as peak:
        for p in patches(world, scale):
            st.enter_context(p)
        if name == "sched":
            scanner._SCHED_BENCH = True
            deadline = time.monotonic() + 3600
            while time.monotonic() < deadline:
                scanner.scheduler_tick()
                pending = db.one("""SELECT COUNT(*) n FROM targets t WHERE NOT EXISTS (SELECT 1 FROM scans s
                                    WHERE s.status IN ('ok','error','cancelled') AND s.finished_at IS NOT NULL
                                    AND (s.target_id=t.id OR s.id=t.last_scan_id))""")["n"]
                if not pending and not scanner.any_running():
                    break
                time.sleep(0.05)
        else:
            job = run_worker(tid)
            if "error" in str(job.get("message") or "").lower()[:20]:
                print("  scan message:", job.get("message"))
            if repeat:   # the daily steady state: the same scope again (full sweeps fresh, top ports only)
                first = time.monotonic() - t0
                print(f"  first scan {first:.1f} s (~{first / scale / 3600:.2f} h)")
                t0 = time.monotonic()
                world.runs.clear()
                run_worker(tid)
    wall = time.monotonic() - t0
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    scans = db.rows("SELECT status, COUNT(*) n FROM scans GROUP BY status")
    hosts = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"]
    ports = db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"]
    exp_ports = sum(len(v) for v in world.ports.values())
    print(f"[{name}{' repeat' if repeat else ''}] {len(world.addrs)} addresses, {len(world.ports)} live, scale {scale}")
    print(f"  wall {wall:.1f} s  (~{wall / scale / 3600:.2f} h real-world at this scale)")
    print(f"  peak threads {peak.threads}   peak RSS {max(rss, rss0) / 1024:.0f} MB")
    print(f"  tool runs {dict(sorted(world.runs.items()))}")
    print(f"  scans {[(r['status'], r['n']) for r in scans]}  hosts up {hosts}  open ports {ports}/{exp_ports}")
    return {"wall": wall, "threads": peak.threads, "runs": dict(world.runs), "hosts": hosts, "ports": ports}


HOT_QUERIES = [
    ("ports by ip", "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", "ip"),
    ("vulns by ip/port", "SELECT id, status FROM vulns WHERE ip=? AND port=? AND vuln_id=?", "ipportvid"),
    ("open vulns by ip", "SELECT id FROM vulns WHERE ip=? AND status IN ('open','in-progress')", "ip"),
    ("hosts by target", "SELECT ip FROM hosts WHERE target_id=? AND up=1", "tid"),
    ("scan host count", "SELECT COUNT(*) FROM hosts WHERE last_scan_id=? AND up=1", "sid"),
    ("scan port count", "SELECT COUNT(*) FROM ports WHERE last_scan_id=? AND state='open'", "sid"),
    ("scan vuln ids", "SELECT COUNT(*) FROM vulns WHERE last_scan_id=?", "sid"),
    ("artifacts by scan", "SELECT id FROM scan_artifacts WHERE scan_id=? ORDER BY id DESC LIMIT 200", "sid"),
    ("known tcp, /20 (old JOIN)", "SELECT p.ip, p.port FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.target_id=? "
                          "AND p.proto='tcp' AND p.state IN ('open','unverified')", "tid"),
    ("known tcp, /20 (old scan)", "SELECT p.ip, p.port FROM ports p JOIN hosts h ON h.ip=p.ip WHERE (h.target_id=? OR "
                               "LOWER(h.hostname)=LOWER(?) OR LOWER(h.hostname) LIKE '%.'||LOWER(?)) AND p.proto='tcp' "
                               "AND p.state IN ('open','unverified')", "tidval"),
    ("running scans", "SELECT id FROM scans WHERE status='running'", None),
    ("last attempt of seed", "SELECT MAX(started_at) FROM scans WHERE target_id=?", "tid"),
]


def scenario_db(n_hosts, tmp):
    """Write n_hosts x 10 ports through the real _apply_host and time the hot reads (no tool, no network)."""
    c = fresh_db(tmp)
    add_seeds(c, ["10.30.0.0/20"])
    tid = db.one("SELECT id FROM targets")["id"]
    s = db.get_settings()
    base = int(ipaddress.ip_address("10.30.0.0"))
    ips = [str(ipaddress.ip_address(base + 1 + i)) for i in range(n_hosts)]

    def rec(ip):
        ports = [{"port": p, "proto": "tcp", "service": "http" if p in WEB else "ssh", "product": "svc",
                  "version": "1.0", "source": "nmap"} for p in (22, 25, 80, 443, 3389, 8080, 8443, 3306, 5432, 6379)]
        vulns = [{"port": 80, "vuln_id": f"CVE-2024-{i}", "name": "x", "severity": "medium", "cvss": 5.0,
                  "source": "nmap-vulners", "info": {}} for i in range(3)]
        web = [{"port": p, "scheme": "http", "status": 200, "title": "t"} for p in (80, 8080)]
        return {"ports": ports, "vulns": vulns, "web": web, "hostname": "", "os_guess": ""}
    out = {}
    with mock.patch.object(scanner.notify, "dispatch", return_value={}):
        for label, partial in (("partial apply", True), ("final apply", False)):
            sid = c.execute("INSERT INTO scans(target_id, status, started_at) VALUES (?, 'running', ?)", (tid, db.iso())).lastrowid
            for i in range(0, n_hosts * 2, 1):
                c.execute("INSERT INTO scan_artifacts(scan_id, tool, command, output, created_at) VALUES (?,?,?,?,?)",
                          (sid, "nmap", "nmap -sV", "x" * 200, db.iso())) if i < 4000 else None
            t0 = time.monotonic()
            for ip in ips:
                if partial:
                    c.execute("BEGIN IMMEDIATE")
                scanner._apply_host(sid, ip, rec(ip), s, label == "partial apply", partial=partial, target_id=tid,
                                    ran_engines={"nmap"}, close_ports=True)
                if partial:
                    c.execute("COMMIT")
            out[label] = time.monotonic() - t0
            print(f"  {label}: {n_hosts} hosts x 10 ports in {out[label]:.2f} s "
                  f"({out[label] / n_hosts * 1000:.1f} ms/host)")
    params = {"ip": (ips[7],), "ipportvid": (ips[7], 80, "CVE-2024-1"), "tid": (tid,), "sid": (sid,), None: (),
              "tidval": (tid, "10.30.0.0/20", "10.30.0.0/20")}
    for name, sql, kind in HOT_QUERIES:
        plan = " | ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + sql, params[kind]).fetchall())
        t0 = time.perf_counter()
        for _ in range(50):
            c.execute(sql, params[kind]).fetchall()
        ms = (time.perf_counter() - t0) / 50 * 1000
        scan = "SCAN " in plan and "USING" not in plan.split("SCAN ", 1)[1].split("|")[0]
        print(f"  {name:22s} {ms:7.3f} ms  {'FULL SCAN  ' if scan else ''}{plan}")
    # the per-seed known-port lookup with 2,000 one-address seeds (each owns one of the hosts): every scan asks it
    # once or twice per seed
    for i, ip in enumerate(ips):
        c.execute("INSERT INTO targets(label, value, kind, enabled, created_at) VALUES (?,?, 'ip', 1, ?)", (ip, ip, db.iso()))
    c.execute("UPDATE hosts SET target_id=(SELECT id FROM targets WHERE value=hosts.ip)")
    c.commit()
    one = db.one("SELECT * FROM targets WHERE value=?", (ips[7],))
    old_sql = next(q for n, q, _k in HOT_QUERIES if n.endswith("(old scan)"))
    t0 = time.perf_counter()
    for _ in range(50):
        c.execute(old_sql, (one["id"], one["value"], one["value"])).fetchall()
    print(f"  {'known tcp, 1 of 2,000 seeds (old)':34s} {(time.perf_counter() - t0) / 50 * 1000:7.3f} ms")
    if hasattr(scanner, "_known_tcp_many"):
        t0 = time.perf_counter()
        for _ in range(50):
            scanner._known_tcp_many([one])
        print(f"  {'known tcp, 1 of 2,000 seeds (new)':34s} {(time.perf_counter() - t0) / 50 * 1000:7.3f} ms")
        every = db.rows("SELECT * FROM targets WHERE kind='ip'")
        t0 = time.perf_counter()
        scanner._known_tcp_many(every)
        print(f"  {'known tcp, all 2,000 seeds at once':34s} {(time.perf_counter() - t0) * 1000:7.3f} ms")
    jm = c.execute("PRAGMA journal_mode").fetchone()[0]
    bt = c.execute("PRAGMA busy_timeout").fetchone()[0]
    print(f"  journal_mode={jm} busy_timeout={bt}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("which", nargs="?", default="all", choices=["seeds", "range", "sched", "db", "all"])
    ap.add_argument("--scale", type=float, default=0.002)
    ap.add_argument("--ips", type=int, default=2000)
    ap.add_argument("--live", type=int, default=300)
    ap.add_argument("--repeat", action="store_true", help="scan twice and report the second (daily) run")
    a = ap.parse_args(argv)
    tmp = tempfile.mkdtemp(prefix="easm-bench-")
    try:
        for name in (["db", "seeds", "range", "sched"] if a.which == "all" else [a.which]):
            if name == "db":
                print(f"[db] synthetic {a.ips} hosts")
                scenario_db(a.ips, tmp)
            else:
                scenario(name, a.ips, a.live, a.scale, tmp, a.repeat)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
