"""Why an inventory asset belongs to the organisation (attribution.explain_host / refresh_hosts): seed range, seed
domain, certificate SAN / organisation, RDAP owner, reverse DNS, owned ASN; CDN / shared-hosting / cloud flags; and the
attribution_changed change row."""
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import attribution, db

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-assetattr-")
    _ORIG = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


CTX = {"domains": {"example.com"}, "asns": {"64500"}, "orgs": {"example": "Example"}, "nets": [], "ranges": [],
       "ips": {"198.51.100.7": (2, "198.51.100.7")}, "seed_hosts": {"example.com": 1}}


class ExplainHostTests(unittest.TestCase):
    def test_reasons_and_score(self):
        h = {"ip": "203.0.113.10", "hostname": "web.example.com", "asn": "AS64500", "org": "Example Ltd", "asn_holder": "EXAMPLE-AS"}
        certs = [{"port": 443, "subject": "example.com", "sans": ["www.example.com"], "org": "Example Corp"}]
        ex = attribution.explain_host(h, CTX, certs, ["www.example.com"])
        pivots = {r["pivot"] for r in ex["reasons"]}
        self.assertEqual(pivots, {"seed_domain", "cert_san", "cert_org", "rdns", "rdap_org", "asn_owned"})
        self.assertEqual(ex["confidence"], "high")
        self.assertEqual(ex["flag"], "")
        self.assertGreaterEqual(ex["score"], 95)

    def test_seed_ip_alone_is_high(self):
        ex = attribution.explain_host({"ip": "198.51.100.7"}, CTX)
        self.assertEqual([r["pivot"] for r in ex["reasons"]], ["seed_ip"])
        self.assertEqual(ex["confidence"], "high")

    def test_cdn_edge_is_flagged_and_weak(self):
        ex = attribution.explain_host({"ip": "104.16.1.1", "asn_holder": "CLOUDFLARENET"}, CTX, (), ["www.example.com"], "cloudflare")
        self.assertEqual(ex["flag"], "cdn")
        self.assertEqual(ex["reasons"][0]["pivot"], "seed_domain_cdn")
        self.assertEqual(ex["confidence"], "low")

    def test_cloud_and_shared_hosting(self):
        ex = attribution.explain_host({"ip": "3.3.3.3", "asn_holder": "AMAZON-02", "org": "Amazon.com, Inc."}, CTX, (), ["app.example.com"])
        self.assertEqual(ex["flag"], "cloud")
        self.assertEqual(ex["confidence"], "high")   # our name resolves there: our rented instance
        sans = [f"site{i}.tenant{i}.com" for i in range(8)]
        ex = attribution.explain_host({"ip": "5.5.5.5"}, CTX, [{"port": 443, "subject": "x", "sans": sans}])
        self.assertEqual(ex["flag"], "shared-hosting")
        self.assertEqual(ex["confidence"], "none")

    def test_owned_asn_on_cloud_holder_is_not_cloud(self):
        ex = attribution.explain_host({"ip": "9.9.9.9", "asn": "64500", "asn_holder": "Example Google peering"}, CTX)
        self.assertEqual(ex["flag"], "")


class RefreshTests(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        c = self.c = db.get_conn()
        t = db.iso()
        c.execute("INSERT INTO targets(id, label, kind, value, authorized, enabled, created_at) VALUES (1,'ex','host','example.com',1,1,?)", (t,))
        c.execute("INSERT INTO targets(id, label, kind, value, note, authorized, enabled, created_at) "
                  "VALUES (2,'AS64500 · 198.51.100.0/24','cidr','198.51.100.0/24','Expanded from AS64500 via asnmap',1,1,?)", (t,))
        c.execute("INSERT INTO hosts(ip, target_id, hostname, up, asn, org) VALUES ('203.0.113.10', 1, 'web.example.com', 1, '64501', 'Somebody')")
        c.execute("INSERT INTO hosts(ip, target_id, up, asn) VALUES ('198.51.100.9', 2, 1, '64500')")
        c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES ('203.0.113.10', 443, 'tcp', 'open', ?)",
                  (json.dumps({"subject": "example.com", "sans": ["example.com"]}),))
        c.commit()
        self._r = mock.patch.object(attribution, "_rdap_registrant", return_value={})
        self._r.start()

    def tearDown(self):
        self._r.stop()

    def test_org_context_reads_seeds_and_settings(self):
        db.set_settings({"org_names": "Example Telecom, ExCo", "org_asns": "AS64510, 64511", "org_domains": "example.net"})
        ctx = attribution.org_context()
        self.assertEqual(ctx["domains"], {"example.com", "example.net"})
        self.assertEqual(ctx["asns"], {"64500", "64510", "64511"})
        self.assertIn("example telecom", ctx["orgs"])

    def test_refresh_stores_and_records_one_change(self):
        out = attribution.refresh_hosts()
        self.assertEqual(out, {"assessed": 2, "changed": 0})   # the first assessment is not a change
        r = db.one("SELECT * FROM hosts WHERE ip='198.51.100.9'")
        self.assertEqual(r["attr_confidence"], "high")
        self.assertIn("asn_owned", {x["pivot"] for x in json.loads(r["attr_reasons"])})
        # the address moves to a CDN: one attribution change, and none on the next unchanged refresh
        self.c.execute("UPDATE hosts SET cdn='cloudflare' WHERE ip='203.0.113.10'")
        self.c.execute("UPDATE ports SET tls=NULL")
        self.c.commit()
        self.assertEqual(attribution.refresh_hosts(["203.0.113.10"], scan_id=7)["changed"], 1)
        ch = db.one("SELECT * FROM changes WHERE kind='attribution_changed'")
        self.assertEqual(ch["scan_id"], 7)
        self.assertIn("CDN", ch["detail"])
        self.assertEqual(attribution.refresh_hosts(["203.0.113.10"])["changed"], 0)


if __name__ == "__main__":
    unittest.main()
