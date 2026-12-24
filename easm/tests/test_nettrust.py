"""Corporate root CA trust and TLS-interception detection (easm/nettrust.py)."""
import base64
import datetime
import os
import ssl
import tempfile
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from easm import nettrust


def _cert(cn, org, issuer_cn=None, issuer_org=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org or org),
                        x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


ROOT = _cert("Zscaler Root CA", "Zscaler Inc.")
PEM = ssl.DER_cert_to_PEM_cert(ROOT).encode()


class CertParsing(unittest.TestCase):
    def test_pem(self):
        self.assertEqual(nettrust.certs_from_bytes(PEM), [ROOT])

    def test_der(self):
        self.assertEqual(nettrust.certs_from_bytes(ROOT), [ROOT])

    def test_pem_with_junk_and_crlf(self):
        raw = b"Bag Attributes\r\n" + PEM.replace(b"\n", b"\r\n") + b"\r\ntrailing junk\x00\x00"
        self.assertEqual(nettrust.certs_from_bytes(raw), [ROOT])

    def test_double_wrapped_certutil_output(self):
        # `certutil -encode` run on a file that was already PEM: a PEM block whose body is a PEM file
        inner = base64.encodebytes(PEM)
        raw = b"-----BEGIN CERTIFICATE-----\r\n" + inner + b"-----END CERTIFICATE-----\r\n"
        self.assertEqual(nettrust.certs_from_bytes(raw), [ROOT])

    def test_bare_base64(self):
        self.assertEqual(nettrust.certs_from_bytes(base64.b64encode(ROOT)), [ROOT])

    def test_several_and_garbage(self):
        other = _cert("Other CA", "Example")
        raw = PEM + ssl.DER_cert_to_PEM_cert(other).encode()
        self.assertEqual(nettrust.certs_from_bytes(raw), [ROOT, other])
        self.assertEqual(nettrust.certs_from_bytes(b"not a certificate at all"), [])


class InstallCA(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.base = os.path.join(self.tmp, "base.pem")
        with open(self.base, "w") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(_cert("Public Root", "Public")))

    def env(self, **kw):
        e = {"EASM_DB_PATH": os.path.join(self.tmp, "data", "agent.db"), "EASM_BASE_CA_FILE": self.base,
             "EASM_EXTRA_CA_DIR": os.path.join(self.tmp, "nope")}
        e.update(kw)
        return e

    def test_nothing_configured_changes_nothing(self):
        env = self.env()
        before = dict(env)
        self.assertEqual(nettrust.install_extra_ca(env), {"configured": False})
        self.assertEqual(env, before)

    def test_file_is_added_to_bundle_and_env(self):
        ca = os.path.join(self.tmp, "zscaler.cer")
        with open(ca, "wb") as fh:
            fh.write(ROOT)                                   # DER, as Windows exports it
        env = self.env(EASM_EXTRA_CA_FILE=ca)
        res = nettrust.install_extra_ca(env)
        self.assertEqual(res["errors"], [])
        self.assertIn("Zscaler Root CA", res["subjects"][0])
        bundle = env["SSL_CERT_FILE"]
        self.assertEqual(env["REQUESTS_CA_BUNDLE"], bundle)
        self.assertEqual(env["CURL_CA_BUNDLE"], bundle)
        with open(bundle, "rb") as fh:
            got = nettrust.certs_from_bytes(fh.read())
        self.assertEqual(len(got), 2)                        # the base bundle + the extra CA
        self.assertIn(ROOT, got)
        ssl.create_default_context(cafile=bundle)            # a real TLS stack accepts it
        nettrust.install_extra_ca(env)                       # a second call must not stack copies
        with open(bundle, "rb") as fh:
            self.assertEqual(len(nettrust.certs_from_bytes(fh.read())), 2)

    def test_cert_folder_is_picked_up(self):
        d = os.path.join(self.tmp, "certs")
        os.makedirs(d)
        with open(os.path.join(d, "root.crt"), "wb") as fh:
            fh.write(PEM)
        env = self.env(EASM_EXTRA_CA_DIR=d)
        res = nettrust.install_extra_ca(env)
        self.assertEqual(len(res["subjects"]), 1)
        self.assertTrue(env["SSL_CERT_FILE"].endswith("ca-bundle.pem"))

    def test_bad_file_reports_and_leaves_env(self):
        bad = os.path.join(self.tmp, "bad.crt")
        with open(bad, "w") as fh:
            fh.write("hello")
        env = self.env(EASM_EXTRA_CA_FILE=bad + "," + os.path.join(self.tmp, "missing.crt"))
        res = nettrust.install_extra_ca(env)
        self.assertEqual(res["subjects"], [])
        self.assertEqual(len(res["errors"]), 2)
        self.assertNotIn("SSL_CERT_FILE", env)
        self.assertIn("no certificate could be read", nettrust.describe_install(res)[0])


class Interception(unittest.TestCase):
    def run_check(self, leaf_der, public, opens):
        with mock.patch.dict(os.environ, {}, clear=False):
            for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
                os.environ.pop(k, None)
            return nettrust.check_interception(
                tls_host="example.com", tcp_probes="192.0.2.1:47123,192.0.2.2:47123",
                leaf=lambda h, p, t: leaf_der, trusted=lambda h, p, t, c: public, tcp_open=lambda h, p, t: opens)

    def test_zscaler_issuer(self):
        leaf = _cert("example.com", "Example", issuer_cn="Zscaler Intermediate Root CA (zscalertwo.net)",
                     issuer_org="Zscaler Inc.")
        res = self.run_check(leaf, False, False)
        self.assertEqual(res["verdict"], "intercepted")
        self.assertEqual(res["interceptor"], "Zscaler")
        self.assertIn("Zscaler", nettrust.describe_check(res)[1])

    def test_unknown_private_ca(self):
        res = self.run_check(_cert("example.com", "Example", issuer_cn="Corp Inspect CA", issuer_org="Corp"), False, False)
        self.assertEqual(res["verdict"], "intercepted")
        self.assertIsNone(res["interceptor"])

    def test_phantom_open_ports(self):
        res = self.run_check(_cert("example.com", "Example", issuer_cn="DigiCert", issuer_org="DigiCert Inc"), True, True)
        self.assertTrue(res["phantom_open"])
        self.assertEqual(res["verdict"], "intercepted")

    def test_clean(self):
        res = self.run_check(_cert("example.com", "Example", issuer_cn="DigiCert", issuer_org="DigiCert Inc"), True, False)
        self.assertEqual(res["verdict"], "clean")
        self.assertTrue(nettrust.describe_check(res)[0].startswith("network : direct"))

    def test_error_hint(self):
        err = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
        self.assertIn("EASM_EXTRA_CA_FILE", nettrust.explain_error(err))
        self.assertEqual(nettrust.explain_error(OSError("connection refused")), "")


class AgentWarning(unittest.TestCase):
    def test_strict_refuses_and_warn_marks(self):
        from easm import agent
        res = {"verdict": "intercepted", "reasons": ["TLS is re-signed by Zscaler"], "tls_host": "example.com"}
        with mock.patch.object(nettrust, "cached_check", return_value=res), mock.patch.object(agent, "log"):
            with mock.patch.dict(os.environ, {"EASM_NETCHECK": "warn"}):
                self.assertIn("behind a proxy", agent._network_warning(1))
            with mock.patch.dict(os.environ, {"EASM_NETCHECK": "strict"}):
                with self.assertRaises(RuntimeError):
                    agent._network_warning(1)
            with mock.patch.dict(os.environ, {"EASM_NETCHECK": "off"}):
                self.assertEqual(agent._network_warning(1), "")


if __name__ == "__main__":
    unittest.main()
