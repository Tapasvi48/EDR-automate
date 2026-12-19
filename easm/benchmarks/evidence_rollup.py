"""Run from the repo root with python -m easm.benchmarks.evidence_rollup."""
import sqlite3
import statistics
import time

from easm import evidence


def main():
    sources = ("nmap", "shodan", "nmap+shodan", "unknown", None)
    with sqlite3.connect(":memory:") as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE findings(source)")
        conn.executemany("INSERT INTO findings VALUES(?)",
                         ((sources[i % len(sources)],) for i in range(50_000)))
        timings = {False: [], True: []}
        for _ in range(9):
            results, sizes = {}, {}
            for grouped in (False, True):
                start = time.perf_counter()
                sql = "SELECT source, COUNT(*) n FROM findings GROUP BY source" if grouped else "SELECT source FROM findings"
                rows = [dict(row) for row in conn.execute(sql)]
                results[grouped] = (evidence.summarize_counts if grouped else evidence.summary)(rows)
                timings[grouped].append((time.perf_counter() - start) * 1000)
                sizes[grouped] = len(rows)
            assert results[False] == results[True]
        print(f"Python rows: {sizes[False]:,} -> {sizes[True]:,}; counts: {results[True]}")
        print(f"Median evidence count: {statistics.median(timings[False]):.1f} ms -> "
              f"{statistics.median(timings[True]):.1f} ms (synthetic, not end-to-end)")


if __name__ == "__main__":
    main()
