"""Compare EASM read APIs with and without the reporting indexes on synthetic SQLite."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import tempfile
import time
from unittest.mock import patch

from fastapi.testclient import TestClient

from easm import db, server

INDEXES = ("ix_hosts_up_risk_address", "ix_scans_terminal_finished")
AS_OF = datetime(2026, 1, 18, tzinfo=timezone.utc)
CASES = {
    "inventory_default": "/api/easm/hosts?size=25",
    "inventory_text": "/api/easm/hosts?size=25&q=group-007",
    "history_default": "/api/easm/scan/history?days=30&limit=50",
}


def percentile(values, q):
    return round(sorted(values)[max(0, math.ceil(len(values) * q) - 1)], 3)


def hosts(start, count):
    # RFC 2544 benchmarking space, with no endpoints ever contacted.
    base = int(ipaddress.IPv4Address("198.18.0.0"))
    for i in range(start, start + count):
        n = base + i
        yield str(ipaddress.IPv4Address(n)), n, int(i % 10 != 0), (i * 17) % 100, f"group-{i % 400:03d}"


def runs(start, count):
    for i in range(start, start + count):
        t = AS_OF - timedelta(minutes=(i * 197) % (120 * 1440))
        yield i + 1, ("ok", "ok", "error", "cancelled", "running")[i % 5], db.iso(t - timedelta(seconds=70)), db.iso(t), i % 256


def seed(c, start, count):
    c.execute("BEGIN")
    try:
        c.executemany("INSERT INTO hosts(ip,ip_num,up,risk,hostname) VALUES(?,?,?,?,?)", hosts(start, count))
        c.executemany("INSERT INTO scans(id,status,started_at,finished_at,ips_total) VALUES(?,?,?,?,?)", runs(start, count))
    except BaseException:
        c.rollback()
        raise
    c.commit()


def sealed(*args, **kwargs):
    raise RuntimeError("Network disabled in the synthetic API benchmark")


def explain(c, request):
    seen = []
    c.set_trace_callback(seen.append)
    try:
        request()
    finally:
        c.set_trace_callback(None)
    plans = [row[3] for sql in seen if sql.lstrip().startswith("SELECT") and
             ("ORDER BY h." in sql or "ORDER BY julianday(s.finished_at)" in sql)
             for row in c.execute("EXPLAIN QUERY PLAN " + sql)]
    return plans


def measure(n, samples, path):
    with ExitStack() as stack:
        stack.enter_context(patch.object(db, "DB_PATH", str(path / "original.db")))
        stack.enter_context(patch.object(db, "now", return_value=AS_OF))
        stack.enter_context(patch.dict(os.environ, {
            "EASM_API_TOKEN": "synthetic-benchmark-token", "EASM_API_TOKEN_ROLE": "viewer",
            "EASM_CONSOLE_DB": "", "EASM_TELECOM_ATTESTATIONS": "",
        }))
        stack.enter_context(patch("socket.socket.connect", sealed))
        stack.enter_context(patch("socket.socket.connect_ex", sealed))
        db.init_db()
        original = db.get_conn()
        seed(original, 0, n)
        indexed = sqlite3.connect(path / "indexed.db", check_same_thread=False, isolation_level=None)
        baseline = sqlite3.connect(path / "baseline.db", check_same_thread=False, isolation_level=None)
        try:
            original.backup(indexed)
            original.backup(baseline)
        finally:
            original.close()
            db._local.conn = None
        stack.callback(indexed.close)
        stack.callback(baseline.close)
        for name in INDEXES:
            baseline.execute("DROP INDEX " + name)
        for c in (baseline, indexed):
            c.execute("VACUUM")
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA cache_size=-32000")
            c.execute("PRAGMA mmap_size=268435456")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA temp_store=MEMORY")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
        client = TestClient(server.app, headers={"Authorization": "Bearer synthetic-benchmark-token"})
        stack.callback(client.close)
        # Do not enter TestClient as a context manager: app lifespan starts background work.
        current = [baseline]
        stack.enter_context(patch.object(db, "get_conn", side_effect=lambda: current[0]))

        def get(c, url):
            current[0] = c
            t = time.perf_counter_ns()
            r = client.get(url)
            ms = (time.perf_counter_ns() - t) / 1e6
            r.raise_for_status()
            return r.content, ms

        results = {}
        variants = {"baseline": baseline, "indexed": indexed}
        for name, url in CASES.items():
            payload = get(baseline, url)[0]
            plans = {k: explain(c, lambda: get(c, url)) for k, c in variants.items()}
            for c in variants.values():
                for _ in range(5):
                    assert get(c, url)[0] == payload
            by = {k: [] for k in variants}
            for i in range(samples):
                for k in (("baseline", "indexed") if i % 2 else ("indexed", "baseline")):
                    raw, ms = get(variants[k], url)
                    assert raw == payload, f"{name} payload changed"
                    by[k].append(ms)
            results[name] = {"bytes": len(payload), "same_payload": True,
                             **{k: {"p50_ms": percentile(v, .5), "p95_ms": percentile(v, .95),
                                     "plan": plans[k]} for k, v in by.items()}}

        write_ms, storage_bytes = {}, {}
        for name, c in variants.items():
            storage_bytes[name] = c.execute("PRAGMA page_size").fetchone()[0] * c.execute("PRAGMA page_count").fetchone()[0]
            samples_ms = []
            for i in range(3):
                t = time.perf_counter_ns()
                seed(c, n + i * 1000, 1000)
                samples_ms.append((time.perf_counter_ns() - t) / 1e6)
            write_ms[name] = percentile(samples_ms, .5)
        return {"hosts": n, "recorded_runs": n, "requests_per_variant_case": samples, "cases": results,
                "database_bytes": storage_bytes, "insert_1000_hosts_and_runs_p50_ms": write_ms}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[1000, 10000, 50000])
    parser.add_argument("--samples", type=int, default=40)
    args = parser.parse_args()
    if not 10 <= args.samples <= 500 or not all(100 <= n <= 100000 for n in args.sizes):
        parser.error("sizes must be 100–100000, samples 10–500")
    out = []
    for n in args.sizes:
        with tempfile.TemporaryDirectory() as work:
            out.append(measure(n, args.samples, Path(work)))
    print(json.dumps({"method": "Synthetic warm sequential FastAPI TestClient; no lifespan or network",
                      "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                      "platform": platform.machine(), "logical_cpus_visible": os.cpu_count(), "results": out}, indent=2))


if __name__ == "__main__":
    main()
