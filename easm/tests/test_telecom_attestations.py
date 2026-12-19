"""Offline owner declaration tests."""
import json
import unittest
from datetime import datetime, timezone

from easm.telecom_attestations import parse, review


class AttestationTests(unittest.TestCase):
    def setUp(self):
        self.key = ("192.0.2.10", "2026-11-01T00:00:00+00:00", 7, "192.0.2.0/24")
        self.row = dict(zip(("ip", "first_seen", "scope_id", "scope_value"), self.key),
                        role="core", boundary="private", attested_on="2026-12-01", review_by="2026-12-31")
        self.args = dict(as_of=datetime(2026, 12, 17, tzinfo=timezone.utc), basis="observed",
                         surface="external", observed_at="2026-12-15T00:00:00+00:00", same_scan=True)

    def test_exact_inventory_and_evidence_gates(self):
        status, entries = parse(json.dumps([self.row]))
        self.assertEqual(status, "ready")
        self.assertEqual(review(entries, self.key, **self.args)["status"], "compare-boundary")
        for key in (("192.0.2.11", *self.key[1:]), (self.key[0], "recreated", *self.key[2:]),
                    (*self.key[:2], 8, self.key[-1]), (*self.key[:3], "other.example")):
            self.assertEqual(review(entries, key, **self.args), {"status": "undeclared"})
        for change in (dict(same_scan=False), dict(surface="unknown"), dict(basis="passive"),
                       dict(observed_at="2026-12-01T12:00:00+00:00"), dict(observed_at="2026-12-30T00:00:00+00:00"),
                       dict(observed_at="2026-11-02T00:00:00+00:00"), dict(observed_at=None)):
            with self.subTest(change=change):
                self.assertEqual(review(entries, self.key, **(self.args | change))["status"], "declared")
        public = parse(json.dumps([self.row | {"boundary": "public"}]))[1]
        self.assertEqual(review(public, self.key, **self.args)["status"], "declared")

    def test_age_and_invalid_configuration(self):
        self.assertEqual(parse(None), ("disabled", {}))
        entries = parse(json.dumps([self.row]))[1]
        for day, want in ((datetime(2026, 11, 30, tzinfo=timezone.utc), "future"),
                          (datetime(2026, 12, 31, tzinfo=timezone.utc), "compare-boundary"),
                          (datetime(2027, 1, 1, tzinfo=timezone.utc), "expired")):
            self.assertEqual(review(entries, self.key, **(self.args | {"as_of": day}))["status"], want)
        for raw in ("{}", "[", '[{"ip":"192.0.2.1","ip":"192.0.2.2"}]', " " * 65537,
                    json.dumps([self.row, self.row]), json.dumps([self.row | {"review_by": "2026-02-30"}]),
                    json.dumps([self.row | {"boundary": "other"}]), json.dumps([self.row | {"scope_id": True}])):
            with self.subTest(raw=raw[:20]):
                self.assertEqual(parse(raw), ("invalid", {}))
