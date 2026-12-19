"""Offline owner declaration tests."""
import json
import unittest
from datetime import datetime, timezone

from easm.telecom_attestations import parse, renewal_report, review


class AttestationTests(unittest.TestCase):
    def setUp(self):
        self.key = ("192.0.2.10", "2026-11-01T00:00:00+00:00", 7, "192.0.2.0/24")
        self.row = dict(zip(("ip", "first_seen", "scope_id", "scope_value"), self.key),
                        role="core", boundary="private", attested_on="2026-12-01", review_by="2026-12-31")
        self.args = dict(as_of=datetime(2026, 12, 17, tzinfo=timezone.utc), basis="observed",
                         surface="external", observed_at="2026-12-15T00:00:00+00:00", same_scan=True,
                         observation_scope_matched=True, finding_observed_at="2026-12-15T00:00:00+00:00")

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
            args = self.args | {"as_of": day, "finding_observed_at": min(day, self.args["as_of"]).isoformat()}
            self.assertEqual(review(entries, self.key, **args)["status"], want)
        for raw in ("{}", "[", '[{"ip":"192.0.2.1","ip":"192.0.2.2"}]', " " * 65537,
                    json.dumps([self.row, self.row]), json.dumps([self.row | {"review_by": "2026-02-30"}]),
                    json.dumps([self.row | {"boundary": "other"}]), json.dumps([self.row | {"scope_id": True}])):
            with self.subTest(raw=raw[:20]):
                self.assertEqual(parse(raw), ("invalid", {}))

    def test_due_soon_uses_utc_calendar_and_preserves_declaration_status(self):
        # Both instants are December 17 UTC; local dates on either side must not shift renewal timing.
        for stamp in ("2026-12-16T20:00:00-04:00", "2026-12-18T00:15:00+05:30"):
            args = self.args | {"as_of": datetime.fromisoformat(stamp)}
            for signed, due, expected, flagged in (
                ("2026-12-01", "2026-12-16", "expired", False),
                ("2026-12-01", "2026-12-17", "compare-boundary", True),
                ("2026-12-01", "2027-01-16", "compare-boundary", True),
                ("2026-12-01", "2027-01-17", "compare-boundary", False),
                ("2026-12-18", "2026-12-19", "future", False),
            ):
                with self.subTest(stamp=stamp, signed=signed, due=due):
                    rows = [self.row | {"attested_on": signed, "review_by": due}]
                    state, entries = parse(json.dumps(rows))
                    self.assertEqual(state, "ready")
                    result = review(entries, self.key, **args)
                    self.assertEqual(result["status"], expected)
                    if flagged:
                        self.assertIs(result["renewal_due_soon"], True)
                    else:
                        self.assertNotIn("renewal_due_soon", result)
                    self.assertEqual(review(entries, (*self.key[:2], 8, self.key[-1]), **args),
                                     {"status": "undeclared"})

    def test_asset_audience_is_opt_in_without_affecting_a_boundary_cue(self):
        status, entries = parse(json.dumps([self.row]))
        self.assertEqual(status, "ready")
        legacy = review(entries, self.key, **self.args)
        self.assertNotIn("asset_audience", legacy)
        for audience in ("operator-infrastructure", "customer-premises", "partner-managed"):
            with self.subTest(audience=audience):
                status, entries = parse(json.dumps([self.row | {"asset_audience": audience}]))
                self.assertEqual(status, "ready")
                self.assertEqual(review(entries, self.key, **self.args), legacy | {"asset_audience": audience})
                self.assertEqual(review(entries, self.key, **(self.args | {"basis": "passive"})),
                                 legacy | {"status": "declared", "asset_audience": audience})
                self.assertEqual(review(entries, (*self.key[:2], 3, self.key[-1]), **self.args),
                                 {"status": "undeclared"})
                future = self.args | {"as_of": datetime(2026, 11, 30, tzinfo=timezone.utc),
                                      "finding_observed_at": "2026-11-29T00:00:00Z"}
                self.assertEqual(review(entries, self.key, **future), {"status": "future"})
                expired = self.args | {"as_of": datetime(2027, 1, 1, tzinfo=timezone.utc)}
                overdue = review(entries, self.key, **expired)
                self.assertEqual(overdue["status"], "expired")
                self.assertNotIn("asset_audience", overdue)
                self.assertNotIn("renewal_due_soon", overdue)

    def test_asset_audience_requires_observation_from_current_inventory_generation(self):
        entries = parse(json.dumps([self.row | {"asset_audience": "customer-premises"}]))[1]
        changes = [{"observation_scope_matched": False}]
        changes.extend({"finding_observed_at": stamp} for stamp in (
            None, "invalid", "2026-12-15T00:00:00", "2026-10-31T23:59:59.999999Z", "2026-12-18T00:00:00Z"
        ))
        for change in changes:
            with self.subTest(change=change):
                unverified = review(entries, self.key, **(self.args | change))
                self.assertEqual(unverified, {"status": "unbound"})
                # Changing the declaration to overdue must not create a renewal action either.
                expired = parse(json.dumps([self.row | {"review_by": "2026-12-16"}]))[1]
                self.assertEqual(review(expired, self.key, **(self.args | change)), {"status": "unbound"})
        for stamp in ("2026-10-31T19:00:00-05:00", "2026-12-17T00:00:00Z"):
            with self.subTest(stamp=stamp):
                verified = review(entries, self.key, **(self.args | {"finding_observed_at": stamp}))
                self.assertEqual(verified["asset_audience"], "customer-premises")

    def test_invalid_asset_audience_rejects_entire_config(self):
        for value in (None, "", "customer", "Customer-premises", "partner-managed ", 1, True, {}, []):
            with self.subTest(value=value):
                second_row = self.row | {"ip": "192.0.2.11", "asset_audience": value}
                self.assertEqual(parse(json.dumps([self.row, second_row])), ("invalid", {}))
        row = self.row | {"asset_audience": "partner-managed"}
        self.assertEqual(parse(json.dumps([row | {"other_property": "do not allow"}])), ("invalid", {}))
        duplicate = json.dumps([row])[:-2] + ', "asset_audience": "customer-premises"}]'
        self.assertEqual(parse(duplicate), ("invalid", {}))

    def test_renewal_counts_only_current_generation_even_if_an_address_was_reused(self):
        old_key = (self.key[0], "2026-10-01T00:00:00Z", *self.key[2:])
        pending_key = ("2001:db8::1", "2026-12-17T01:00:00Z", *self.key[2:])
        keys = [old_key, self.key, pending_key]
        entries = parse(json.dumps([self.row | dict(zip(("ip", "first_seen", "scope_id", "scope_value"), key))
                                    | {"attested_on": "2026-12-17"} for key in keys]))[1]
        inventory = [dict(zip(("ip", "first_seen", "scope_id", "scope_value"), key)) for key in keys[1:]]
        report = renewal_report("ready", entries, inventory, {old_key: 4, self.key: 1}, as_of=self.args["as_of"])
        self.assertEqual(report["rows"], [{"ip": self.key[0], "review_by": "2026-12-31",
                                         "days_until_review": 14, "matching_observations": 1}])
        self.assertEqual(report["count"], 1)
