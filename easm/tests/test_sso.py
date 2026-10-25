"""Single sign-on tests (easm/sso.py): a local fake OpenID Provider, real RSA/EC keys, no network.

`FakeIdP` answers the three calls the flow makes — discovery, JWKS and the token endpoint — and enforces what a real
provider would (the PKCE verifier, the client secret). Only `sso._http` is patched, so the authorize redirect, the
state/nonce bookkeeping, the token exchange, the JWS verification, the group gate and JIT provisioning all run for real.

Run:  python -m unittest discover -s easm/tests -t ."""
import base64
import hashlib
import json
import time
import unittest
import urllib.parse
from unittest import mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from easm import auth, db, sso
from . import test_auth
from .test_auth import ApiAuthBase, PW

ISSUER = "https://idp.test/tenant-1/v2.0"
CLIENT = "aether-client-id"
SECRET = "idp-client-secret-value"
KID = "key-1"
USERNAME = "per.kh@contoso.com"


def setUpModule():
    """Reuse the throw-away SQLite plumbing of the auth tests (these tests inherit ApiAuthBase)."""
    test_auth.setUpModule()


def tearDownModule():
    test_auth.tearDownModule()


def _b64(b):
    return base64.urlsafe_b64encode(bytes(b)).decode("ascii").rstrip("=")


def _seg(obj):
    return _b64(json.dumps(obj, separators=(",", ":")).encode())


class FakeIdP:
    """A minimal but honest OIDC provider: real keys, real signatures, PKCE checked at the token endpoint."""

    def __init__(self, alg="RS256"):
        self.alg = alg
        self.kid = KID
        if alg.startswith("RS"):
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            self.key = ec.generate_private_key(ec.SECP256R1())
        self.hash = {"RS256": hashes.SHA256, "RS384": hashes.SHA384, "RS512": hashes.SHA512,
                     "ES256": hashes.SHA256, "ES384": hashes.SHA384, "ES512": hashes.SHA512}[alg]
        self.expect_client_secret = SECRET
        self.expect_verifier = None            # the code_challenge from the authorize redirect
        self.expect_nonce = None               # the nonce from the same redirect (what a real IdP echoes back)
        self.claims = {}                        # what the id_token will carry
        self.overrides = {}                     # per-test tampering: {"exp": ...} or {"alg": "none"}
        self.token_calls = []

    # -- keys and discovery
    def jwk(self):
        pub = self.key.public_key()
        if self.alg.startswith("RS"):
            n = pub.public_numbers()
            return {"kty": "RSA", "use": "sig", "kid": self.kid, "alg": self.alg,
                    "n": _b64(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")),
                    "e": _b64(n.e.to_bytes((n.e.bit_length() + 7) // 8, "big"))}
        n = pub.public_numbers()
        size = (pub.curve.key_size + 7) // 8
        return {"kty": "EC", "crv": "P-256", "use": "sig", "kid": self.kid, "alg": self.alg,
                "x": _b64(n.x.to_bytes(size, "big")), "y": _b64(n.y.to_bytes(size, "big"))}

    def meta(self):
        return {"issuer": ISSUER,
                "authorization_endpoint": ISSUER + "/oauth2/v2.0/authorize",
                "token_endpoint": ISSUER + "/oauth2/v2.0/token",
                "jwks_uri": ISSUER + "/discovery/v2.0/keys",
                "response_types_supported": ["code", "id_token"],
                "id_token_signing_alg_values_supported": [self.alg]}

    # -- tokens
    def sign(self, msg):
        if self.alg.startswith("RS"):
            return self.key.sign(msg, padding.PKCS1v15(), self.hash())
        r, s = decode_dss_signature(self.key.sign(msg, ec.ECDSA(self.hash())))
        size = (self.key.curve.key_size + 7) // 8
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")     # JWS wants fixed-width r||s, not DER

    def id_token(self, nonce):
        now = time.time()
        claims = {"iss": ISSUER, "aud": CLIENT, "sub": "user-object-id-1", "exp": int(now + 600), "iat": int(now)}
        claims.update(self.claims)
        claims.setdefault("nonce", nonce)
        header = {"alg": self.alg, "typ": "JWT", "kid": self.kid}
        for k, v in self.overrides.items():
            if k in ("alg", "kid", "typ"):
                header[k] = v
            elif v is None:
                claims.pop(k, None)
            else:
                claims[k] = v
        unsigned = _seg(header) + "." + _seg(claims)
        if header["alg"] == "none":
            return unsigned + "."
        if header["alg"] == "HS256":     # the classic algorithm-confusion forgery: HMAC keyed with the public key
            pub = self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
            import hmac as _hmac
            return unsigned + "." + _b64(_hmac.new(pub, unsigned.encode("ascii"), hashlib.sha256).digest())
        # any other declared alg: the bytes are still our real signature, so a verifier that ignored the header
        # would have something to check — but the allow-list must stop it first
        return unsigned + "." + _b64(self.sign(unsigned.encode("ascii")))

    # -- the HTTP seam
    def http(self, method, url, body=None, headers=None, verify=True, timeout=20):
        m = self.meta()
        if url == ISSUER + "/.well-known/openid-configuration":
            return 200, m
        if url == m["jwks_uri"]:
            return 200, {"keys": [self.jwk()]}
        if url == m["token_endpoint"]:
            form = urllib.parse.parse_qs((body or b"").decode())
            self.token_calls.append(form)
            if form.get("client_secret", [""])[0] != self.expect_client_secret:
                return 401, {"error": "unauthorized_client", "error_description": "AADSTS7000211"}
            if self.expect_verifier:
                got = _b64(hashlib.sha256(form.get("code_verifier", [""])[0].encode("ascii")).digest())
                if got != self.expect_verifier:
                    return 400, {"error": "invalid_grant", "error_description": "PKCE verification failed"}
            return 200, {"token_type": "Bearer", "expires_in": 3600, "access_token": "fake-access-token",
                         "id_token": self.id_token(self.expect_nonce or "")}
        return 404, "no such endpoint"


class SsoBase(ApiAuthBase):
    ALG = "RS256"

    def setUp(self):
        super().setUp()
        sso._CACHE.clear()
        self.idp = FakeIdP(self.ALG)
        self._patch = mock.patch.object(sso, "_http", self.idp.http)
        self._patch.start()
        self.addCleanup(self._patch.stop)
        db.set_settings({"sso_enabled": "1", "sso_issuer": ISSUER, "sso_client_id": CLIENT,
                         "sso_client_secret": SECRET, "sso_label": "Contoso Entra",
                         "sso_scopes": "openid profile email", "sso_auto_provision": "1", "sso_default_role": "viewer"})
        self.idp.claims = {"email": USERNAME, "name": "Per Kh", "groups": []}
        self.q = {}

    def start(self, c=None, next="/"):
        """Step 1: ask for the redirect the browser would follow to the IdP."""
        c = c or self.client()
        r = c.get("/api/easm/auth/sso/start", params={"next": next}, follow_redirects=False)
        self.assertEqual(r.status_code, 302, r.text)
        self.q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(r.headers["location"]).query).items()}
        self.idp.expect_verifier = self.q.get("code_challenge")
        self.idp.expect_nonce = self.q.get("nonce")
        return r

    def callback(self, c=None, **over):
        """Step 2: the IdP's redirect back, with step 1's state unless the test overrides it."""
        c = c or self.client()
        params = {"code": "auth-code-from-idp", "state": self.q.get("state", "")}
        params.update(over)
        return c.get("/api/easm/auth/sso/callback", params=params, follow_redirects=False)

    def round_trip(self, c=None, next="/"):
        c = c or self.client()
        self.start(c, next=next)
        return c, self.callback(c)

    def sign_in(self):
        c, r = self.round_trip()
        self.assertEqual(r.status_code, 302, r.text)
        self.assertNotIn("sso_error", urllib.parse.urlparse(r.headers["location"]).query)
        return c

    def refused(self, r):
        """A refused sign-in is a redirect back to the sign-in page carrying the reason."""
        self.assertEqual(r.status_code, 302, r.text)
        self.assertTrue(r.headers["location"].startswith("/?"), r.headers["location"])
        return urllib.parse.parse_qs(urllib.parse.urlsplit(r.headers["location"]).query).get("sso_error", [""])[0]

    def audit_rows(self):
        return db.rows("SELECT * FROM audit_log WHERE action='sso sign-in' ORDER BY id")

    def uid(self, username=USERNAME):
        return db.one("SELECT id FROM users WHERE username=?", (username,))["id"]


class StartTests(SsoBase):
    def test_status_is_public_and_never_shows_the_secret(self):
        out = self.client().get("/api/easm/auth/sso/status")
        self.assertEqual(out.status_code, 200, out.text)
        body = out.json()
        self.assertTrue(body["enabled"] and body["ready"])
        self.assertEqual(body["label"], "Contoso Entra")
        self.assertTrue(body["has_secret"])
        self.assertNotIn(SECRET, out.text)

    def test_start_sends_state_nonce_and_a_s256_challenge(self):
        r = self.start()
        self.assertTrue(r.headers["location"].startswith(ISSUER + "/oauth2/v2.0/authorize?"), r.headers["location"])
        row = db.one("SELECT * FROM sso_state WHERE state=?", (self.q["state"],))
        self.assertIsNotNone(row)
        self.assertEqual(_b64(hashlib.sha256(row["verifier"].encode("ascii")).digest()), self.q["code_challenge"])
        self.assertEqual(row["nonce"], self.q["nonce"])
        self.assertEqual(len(row["state"]), 43)
        self.assertEqual(self.q["response_type"], "code")
        self.assertEqual(self.q["client_id"], CLIENT)
        self.assertEqual(self.q["scope"], "openid profile email")
        self.assertEqual(self.q["code_challenge_method"], "S256")
        self.assertEqual(self.q["redirect_uri"], "http://testserver/api/easm/auth/sso/callback")

    def test_a_broken_provider_is_a_message_not_a_crash(self):
        db.set_settings({"sso_issuer": "https://noidp.test/t/v2.0"})
        sso._CACHE.clear()
        r = self.client().get("/api/easm/auth/sso/start", follow_redirects=False)
        self.assertIn("identity provider", self.refused(r))

    def test_disabled_sso_refuses_the_round_trip(self):
        db.set_settings({"sso_enabled": "0"})
        self.assertIn("not switched on", self.refused(self.client().get("/api/easm/auth/sso/start",
                                                                       follow_redirects=False)))

    def test_unconfigured_sso_names_what_is_missing(self):
        db.set_settings({"sso_client_id": ""})
        self.assertIn("Application (client) ID",
                      self.refused(self.client().get("/api/easm/auth/sso/start", follow_redirects=False)))

    def test_an_issuer_that_offers_no_code_flow_is_refused(self):
        real = self.idp.meta
        self.idp.meta = lambda: {**real(), "response_types_supported": ["id_token"]}
        sso._CACHE.clear()
        self.assertIn("authorization code flow",
                      self.refused(self.client().get("/api/easm/auth/sso/start", follow_redirects=False)))


class FlowTests(SsoBase):
    def test_provisioned_sign_in_gets_a_session_and_the_default_role(self):
        c = self.sign_in()
        self.assertTrue(c.cookies.get(auth.SESSION_COOKIE))
        me = c.get("/api/easm/auth/me").json()
        self.assertEqual((me["username"], me["role"]), (USERNAME, "viewer"))
        u = db.one("SELECT * FROM users WHERE username=?", (USERNAME,))
        self.assertEqual((u["source"], u["sso_issuer"], u["sso_subject"]), ("sso", ISSUER, "user-object-id-1"))
        self.assertEqual((u["must_change"], u["disabled"], u["display_name"]), (0, 0, "Per Kh"))
        self.assertFalse(auth.verify_password("anything", u["password_hash"]))     # the directory is the authenticator
        self.assertEqual(c.get("/api/easm/overview").status_code, 200)             # an ordinary session, not a special one
        a = self.audit_rows()[-1]
        self.assertEqual((a["actor"], a["via"], a["status"]), (USERNAME, "sso", 200))
        self.assertTrue(json.loads(a["detail"])["provisioned"])

    def test_second_sign_in_reuses_the_account(self):
        self.sign_in()
        before = db.one("SELECT COUNT(*) n FROM users")["n"]
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").json()["username"], USERNAME)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM users")["n"], before)
        self.assertFalse(json.loads(self.audit_rows()[-1]["detail"])["provisioned"])

    def test_lands_on_the_page_the_user_came_from(self):
        c, r = self.round_trip(next="/#vulns")
        self.assertEqual(r.headers["location"], "/#vulns")
        self.assertTrue(c.cookies.get(auth.SESSION_COOKIE))

    def test_an_open_redirect_attempt_is_clamped_to_the_site(self):
        c = self.client()
        self.start(c, next="https://evil.test/steal")
        self.assertEqual(db.one("SELECT next FROM sso_state WHERE state=?", (self.q["state"],))["next"], "/")
        self.assertEqual(self.callback(c).headers["location"], "/")

    def test_the_idp_refuses_a_verifier_that_does_not_match_the_challenge(self):
        self.start()
        self.idp.expect_verifier = _seg({"not": "our challenge"})
        self.assertIn("authorization code", self.refused(self.callback()))

    def test_the_client_secret_is_posted_and_a_wrong_one_is_fatal(self):
        self.sign_in()
        self.assertEqual(self.idp.token_calls[0]["client_secret"], [SECRET])
        self.assertEqual(self.idp.token_calls[0]["grant_type"], ["authorization_code"])
        self.start()
        self.idp.expect_client_secret = "not-our-secret"
        self.assertIn("client secret", self.refused(self.callback()))

    def test_wrong_state_is_refused(self):
        self.start()
        self.assertIn("not one we started", self.refused(self.callback(state="x" * 43)))

    def test_state_is_single_use(self):
        c = self.client()
        self.start(c)
        self.assertEqual(self.callback(c).status_code, 302)
        self.assertIsNone(db.one("SELECT 1 FROM sso_state"))
        self.assertIn("not one we started", self.refused(self.callback(c)))

    def test_an_expired_attempt_is_refused(self):
        self.start()
        db.get_conn().execute("UPDATE sso_state SET created_at=?", (time.time() - sso.STATE_TTL - 5,))
        db.get_conn().commit()
        self.assertIn("not one we started", self.refused(self.callback()))

    def test_a_missing_code_is_refused(self):
        self.start()
        self.assertIn("no authorization code", self.refused(self.callback(code="")))

    def test_the_provider_own_refusal_is_passed_on(self):
        self.start()
        r = self.client().get("/api/easm/auth/sso/callback",
                             params={"error": "access_denied", "error_description": "The user declined"},
                             follow_redirects=False)
        self.assertIn("access_denied", self.refused(r))

    def test_a_refused_sign_in_is_audited(self):
        db.set_settings({"sso_auto_provision": "0"})
        msg = self.refused(self.round_trip()[1])
        self.assertIn("not been created", msg)
        a = self.audit_rows()[-1]
        self.assertEqual((a["actor"], a["via"], a["status"]), (USERNAME, "sso", 403))
        self.assertIn("auto_provision", json.dumps(json.loads(a["detail"])))


class TokenTests(SsoBase):
    """Each of these breaks the id_token the way an attacker or a broken provider would. The flow must refuse it."""

    def refused_token(self):
        self.start()
        return self.refused(self.callback())

    def test_audience_must_be_our_client(self):
        self.idp.claims["aud"] = "some-other-app"
        self.assertIn("not issued for our client id", self.refused_token())

    def test_issuer_must_match_the_discovery_document(self):
        self.idp.overrides = {"iss": "https://evil.test/tenant-1/v2.0"}
        self.assertIn("issuer", self.refused_token())

    def test_an_expired_token_is_refused(self):
        self.idp.overrides = {"exp": int(time.time()) - 600}
        self.assertIn("expired", self.refused_token())

    def test_a_token_that_is_not_valid_yet_is_refused(self):
        self.idp.overrides = {"nbf": int(time.time()) + 3600}
        self.assertIn("not valid yet", self.refused_token())

    def test_the_nonce_must_be_the_one_this_browser_sent(self):
        self.idp.overrides = {"nonce": "nonce-from-another-login"}
        self.assertIn("nonce", self.refused_token())

    def test_a_missing_nonce_is_refused(self):
        self.idp.overrides = {"nonce": None}
        self.assertIn("nonce", self.refused_token())

    def test_a_token_with_no_subject_is_refused(self):
        self.idp.overrides = {"sub": ""}
        self.assertIn("no subject", self.refused_token())

    def test_a_payload_swapped_under_a_valid_signature_is_refused(self):
        self.start()
        good = self.idp.id_token(self.q["nonce"])
        head, body, sig = good.split(".")
        claims = json.loads(base64.urlsafe_b64decode(body + "=="))
        claims["sub"] = "someone-else"
        forged = head + "." + _seg(claims) + "." + sig
        self.idp.id_token = lambda nonce: forged
        self.assertIn("signature does not verify", self.refused(self.callback()))

    def test_alg_none_is_refused(self):
        self.idp.overrides = {"alg": "none"}
        self.assertIn("algorithm", self.refused_token())

    def test_hmac_with_the_public_key_is_refused(self):
        self.idp.overrides = {"alg": "HS256"}
        self.assertIn("algorithm", self.refused_token())

    def test_an_algorithm_outside_the_allow_list_is_refused(self):
        self.idp.overrides = {"alg": "PS256"}
        self.assertIn("algorithm", self.refused_token())

    def test_a_key_not_in_the_jwks_is_refused(self):
        self.idp.overrides = {"kid": "a-key-the-jwks-does-not-list"}
        self.assertIn("no key", self.refused_token())

    def test_the_at_hash_must_match_the_access_token(self):
        self.idp.claims["at_hash"] = _b64(b"\x00" * 16)
        self.assertIn("at_hash", self.refused_token())

    def test_a_correct_at_hash_is_accepted(self):
        digest = hashlib.sha256(b"fake-access-token").digest()
        self.idp.claims["at_hash"] = _b64(digest[: len(digest) // 2])
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").status_code, 200)

    def test_a_malformed_token_is_refused(self):
        self.start()
        self.idp.id_token = lambda nonce: "not.a.jwt.at.all"
        self.assertIn("well-formed JWS", self.refused(self.callback()))

    def test_a_discovery_document_that_disagrees_with_the_configuration_is_refused(self):
        real = self.idp.meta
        self.idp.meta = lambda: {**real(), "issuer": "https://someone-elses-tenant/v2.0"}
        sso._CACHE.clear()
        self.assertIn("discovery document says issuer",
                      self.refused(self.client().get("/api/easm/auth/sso/start", follow_redirects=False)))


class ES256Tests(TokenTests):
    ALG = "ES256"

    def test_an_es256_id_token_signs_in(self):
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").json()["username"], USERNAME)


class GateTests(SsoBase):
    def test_group_gate_admits_a_member(self):
        db.set_settings({"sso_allowed_groups": "grp-easm-users"})
        self.idp.claims["groups"] = ["GRP-EASM-USERS", "grp-something-else"]
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").json()["role"], "viewer")

    def test_group_gate_refuses_a_non_member_and_audits_it(self):
        db.set_settings({"sso_allowed_groups": "grp-easm-users,grp-other"})
        self.idp.claims["groups"] = ["grp-nobody"]
        self.assertIn("not a member of a group allowed", self.refused(self.round_trip()[1]))
        a = self.audit_rows()[-1]
        self.assertEqual((a["actor"], a["status"]), (USERNAME, 403))
        self.assertIn("member of a group", json.loads(a["detail"])["refused"])

    def test_a_missing_groups_claim_is_refused_not_ignored(self):
        db.set_settings({"sso_allowed_groups": "grp-easm-users"})
        self.idp.claims["groups"] = []
        self.assertIn("no groups claim", self.refused(self.round_trip()[1]))

    def test_too_many_groups_to_check_is_refused(self):
        db.set_settings({"sso_allowed_groups": "grp-easm-users"})
        self.idp.overrides = {"groups": None, "hasgroups": True}
        self.assertIn("more groups than the token carries", self.refused(self.round_trip()[1]))

    def test_domain_gate(self):
        db.set_settings({"sso_allowed_domains": "good.example"})
        self.assertIn("not allowed here", self.refused(self.round_trip()[1]))
        self.idp.claims["email"] = "per.kh@good.example"
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").json()["username"], "per.kh@good.example")

    def test_a_domain_gate_needs_a_domain_to_check(self):
        db.set_settings({"sso_allowed_domains": "contoso.com"})
        self.idp.overrides = {"email": None}
        self.assertIn("no e-mail or UPN domain", self.refused(self.round_trip()[1]))

    def test_group_claims_set_the_role_on_every_sign_in(self):
        db.set_settings({"sso_admin_groups": "grp-easm-admins", "sso_analyst_groups": "grp-easm-analysts",
                         "sso_allowed_groups": "grp-easm-admins,grp-easm-analysts"})
        self.idp.claims["groups"] = ["grp-easm-admins"]
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").json()["role"], "admin")
        self.idp.claims["groups"] = ["grp-easm-analysts"]
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").json()["role"], "analyst")
        self.assertEqual(db.one("SELECT role FROM users WHERE username=?", (USERNAME,))["role"], "analyst")

    def test_no_groups_never_demotes_a_promoted_account(self):
        db.set_settings({"sso_admin_groups": "grp-easm-admins"})
        self.sign_in()
        self.login("alice").put(f"/api/easm/auth/users/{self.uid()}", json={"role": "admin"})
        self.sign_in()
        self.assertEqual(db.one("SELECT role FROM users WHERE id=?", (self.uid(),))["role"], "admin")

    def test_auto_provision_off_refuses_a_new_face(self):
        db.set_settings({"sso_auto_provision": "0"})
        self.assertIn("not been created", self.refused(self.round_trip()[1]))
        self.assertIsNone(db.one("SELECT 1 FROM users WHERE source='sso'"))

    def test_a_disabled_account_cannot_sign_back_in(self):
        self.sign_in()
        self.login("alice").put(f"/api/easm/auth/users/{self.uid()}", json={"disabled": True})
        self.assertIn("disabled", self.refused(self.round_trip()[1]))


class CollisionTests(SsoBase):
    def test_a_local_account_of_the_same_name_is_not_merged_into(self):
        db.set_settings({"sso_default_role": "admin"})
        # test_auth seeds a local 'anna'; a directory account that signs in as plain 'anna' must not pick it up
        self.idp.claims.update({"email": "anna@contoso.com", "preferred_username": "anna"})
        msg = self.refused(self.round_trip()[1])
        self.assertIn("already exists", msg)
        self.assertIn("link", msg)
        self.assertEqual(db.one("SELECT role, source FROM users WHERE username='anna'")["role"], "analyst")
        self.assertIsNone(db.one("SELECT 1 FROM users WHERE source='sso'"))

    def test_a_name_that_breaks_the_user_name_rule_falls_back_to_the_object_id(self):
        self.idp.claims["email"] = "per kh"                    # no domain, and a space
        self.idp.overrides = {"sub": "object id 42"}
        c = self.sign_in()
        self.assertEqual(c.get("/api/easm/auth/me").json()["username"], "sso-" + hashlib.sha256(
            b"object id 42").hexdigest()[:12])

    def test_an_admin_links_the_identity_and_the_next_sign_in_uses_the_existing_account(self):
        self.idp.claims.update({"email": "anna@contoso.com", "preferred_username": "anna"})
        admin = self.login("alice")
        r = admin.post("/api/easm/auth/sso/link", json={"username": "anna", "subject": "user-object-id-1",
                                                        "issuer": ISSUER})
        self.assertEqual(r.status_code, 200, r.text)
        uid = self.uid("anna")
        self.assertEqual(db.one("SELECT sso_subject, source FROM users WHERE id=?", (uid,))["sso_subject"],
                         "user-object-id-1")
        c = self.sign_in()
        self.assertEqual(c.get("/api/easm/auth/me").json()["username"], "anna")
        self.assertTrue(auth.verify_password(PW, db.one("SELECT password_hash FROM users WHERE id=?", (uid,))["password_hash"]))

    def test_one_identity_cannot_be_linked_twice(self):
        admin = self.login("alice")
        self.assertEqual(admin.post("/api/easm/auth/sso/link", json={"username": "victor", "subject": "obj-v",
                                                                     "issuer": ISSUER}).status_code, 200)
        self.assertEqual(admin.post("/api/easm/auth/sso/link", json={"username": "anna", "subject": "obj-v",
                                                                     "issuer": ISSUER}).status_code, 409)

    def test_removing_the_identity_from_an_sso_only_account_disables_it(self):
        self.sign_in()
        r = self.login("alice").post("/api/easm/auth/sso/link", json={"username": USERNAME, "subject": ""})
        self.assertTrue(r.json().get("disabled"))
        self.assertEqual(db.one("SELECT disabled FROM users WHERE id=?", (self.uid(),))["disabled"], 1)

    def test_linking_is_admin_only(self):
        self.assertEqual(self.login("victor").post("/api/easm/auth/sso/link",
                                                   json={"username": "anna", "subject": "x"}).status_code, 403)
        self.assertEqual(self.client().post("/api/easm/auth/sso/link",
                                            json={"username": "anna", "subject": "x"}).status_code, 401)

    def test_linking_a_nonexistent_user_is_404(self):
        self.assertEqual(self.login("alice").post("/api/easm/auth/sso/link",
                                                  json={"username": "nobody", "subject": "x"}).status_code, 404)


class SettingsTests(SsoBase):
    def test_the_secret_is_sealed_at_rest_and_masked_on_the_way_out(self):
        raw = db.get_conn().execute("SELECT value FROM settings WHERE key='sso_client_secret'").fetchone()[0]
        self.assertTrue(str(raw).startswith("enc:") and SECRET not in str(raw))
        admin = self.login("alice")
        self.assertEqual(admin.get("/api/easm/settings").json()["sso_client_secret"], db.SECRET_MASK)
        self.assertNotIn(SECRET, admin.get("/api/easm/settings").text)
        self.assertNotIn(SECRET, self.client().get("/api/easm/auth/sso/status").text)

    def test_echoing_the_mask_back_keeps_the_stored_secret(self):
        self.login("alice").put("/api/easm/settings", json={"sso_client_secret": db.SECRET_MASK,
                                                            "sso_label": "Renamed IdP"})
        self.assertEqual(db.get_settings()["sso_client_secret"], SECRET)
        self.assertEqual(sso.config()["label"], "Renamed IdP")

    def test_the_test_endpoint_is_admin_only(self):
        self.assertEqual(self.client().post("/api/easm/auth/sso/test").status_code, 401)
        self.assertEqual(self.login("victor").post("/api/easm/auth/sso/test").status_code, 403)

    def test_the_test_endpoint_reports_the_real_state_of_the_door(self):
        r = self.login("alice").post("/api/easm/auth/sso/test", json={"sso_allowed_groups": "grp-easm-users"})
        self.assertEqual(r.status_code, 200, r.text)
        out = r.json()
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["token"], ISSUER + "/oauth2/v2.0/token")
        self.assertEqual(out["keys"], ISSUER + "/discovery/v2.0/keys")
        self.assertIn("key-1", json.dumps(out))
        self.assertIn("grp-easm-users", json.dumps(out))   # the gate the operator configured, echoed back
        self.assertNotIn(SECRET, r.text)

    def test_the_test_endpoint_names_what_is_missing(self):
        out = self.login("alice").post("/api/easm/auth/sso/test", json={"sso_client_id": ""}).json()
        self.assertFalse(out["ok"])
        self.assertIn("Application (client) ID", out["detail"])

    def test_the_test_endpoint_survives_an_unreachable_provider(self):
        with mock.patch.object(sso, "_http", lambda *a, **k: (0, "OSError: name not resolved")):
            out = self.login("alice").post("/api/easm/auth/sso/test", json={"sso_issuer": "https://down.test/t/v2.0"}).json()
        self.assertFalse(out["ok"])
        self.assertIn("name not resolved", out["detail"])

    def test_the_test_endpoint_does_not_need_the_stored_secret(self):
        """A test run from the form uses the values typed in, not the ones already saved."""
        out = self.login("alice").post("/api/easm/auth/sso/test",
                                       json={"sso_client_secret": db.SECRET_MASK}).json()
        self.assertTrue(out["ok"], out)

    def test_status_lists_the_problems_and_a_start_refuses(self):
        db.set_settings({"sso_issuer": "http://not-https.test/v2.0"})
        c = self.client()
        out = c.get("/api/easm/auth/sso/status").json()
        self.assertTrue(out["enabled"])
        self.assertFalse(out["ready"])
        self.assertIn("https://", " ".join(out["problems"]))
        self.assertIn("Single sign-on is not configured",
                      self.refused(c.get("/api/easm/auth/sso/start", follow_redirects=False)))

    def test_a_door_without_a_client_secret_stays_closed(self):
        """Without the secret the token endpoint refuses the code back, so starting would send the user on a round
        trip that can only end in an error. Readiness treats the secret as required and says so in one sentence."""
        db.set_settings({"sso_client_secret": ""})
        c = self.client()
        out = c.get("/api/easm/auth/sso/status").json()
        self.assertTrue(out["enabled"] and not out["has_secret"] and not out["ready"])
        self.assertIn("client secret", " ".join(out["problems"]).lower())
        self.assertIn("client secret", self.refused(c.get("/api/easm/auth/sso/start", follow_redirects=False)).lower())
        tested = self.login("alice").post("/api/easm/auth/sso/test", json={}).json()
        self.assertFalse(tested["ok"])
        self.assertIn("client secret", tested["detail"].lower())
        # the fake provider answered discovery and the keys, so the test must not call this unreachable
        self.assertEqual(tested["proves"], "incomplete")


class DirectoryAddressTests(SsoBase):
    """What an operator may type as the directory address. An AD person has a tenant domain, a tenant GUID or the
    farm URL to hand — not the issuer string out of a metadata document — and the form must take what they have."""

    def test_a_tenant_domain_or_guid_becomes_the_entra_issuer(self):
        for typed in ("contoso.onmicrosoft.com", "contoso.com", "4b1cae92-2f1c-4b0e-9b3f-6b7a9d0c1111"):
            db.set_settings({"sso_issuer": typed})
            self.assertEqual(sso.config()["issuer"], "https://login.microsoftonline.com/" + typed + "/v2.0", typed)
            self.assertEqual(sso.problems(sso.config()), [])

    def test_a_pasted_discovery_url_is_cut_back_to_the_issuer(self):
        db.set_settings({"sso_issuer": ISSUER + "/.well-known/openid-configuration"})
        self.assertEqual(sso.config()["issuer"], ISSUER)

    def test_a_full_issuer_url_is_left_exactly_as_typed(self):
        db.set_settings({"sso_issuer": ISSUER + "/"})
        self.assertEqual(sso.config()["issuer"], ISSUER)

    def test_a_tenant_that_is_not_a_tenant_cannot_escape_the_authority(self):
        db.set_settings({"sso_issuer": "contoso.com/../evil.test/"})
        got = sso.config()["issuer"]
        self.assertTrue(got.startswith("https://login.microsoftonline.com/"), got)
        self.assertEqual(urllib.parse.urlsplit(got).netloc, "login.microsoftonline.com")

    def test_an_adfs_farm_address_gets_its_issuer_path_and_its_claims_scope(self):
        db.set_settings({"sso_provider": "adfs", "sso_issuer": "https://adfs.corp.example.com"})
        c = sso.config()
        self.assertEqual(c["issuer"], "https://adfs.corp.example.com/adfs")
        self.assertIn("allatclaims", c["scopes"].split())

    def test_a_bare_host_is_always_https(self):
        db.set_settings({"sso_provider": "keycloak", "sso_issuer": "sso.corp.example.com"})
        self.assertEqual(sso.config()["issuer"], "https://sso.corp.example.com")


class TransportRulesTests(SsoBase):
    """https is required of a real provider and excused only for a provider on this machine, so the door can be
    tested before it has a certificate. PKCE, state, and the iss/aud/nonce checks are what secure the flow."""

    LOCAL = {"issuer": "http://localhost:8080/realms/aether",
             "authorization_endpoint": "http://localhost:8080/realms/aether/auth",
             "token_endpoint": "http://localhost:8080/realms/aether/token",
             "jwks_uri": "http://localhost:8080/realms/aether/certs",
             "response_types_supported": ["code"]}

    def conf(self, issuer):
        return sso.config({**db.get_settings(), "sso_provider": "keycloak", "sso_issuer": issuer})

    def test_a_loopback_issuer_is_discovered_over_http(self):
        with mock.patch.object(sso, "_http", lambda *a, **k: (200, dict(self.LOCAL))):
            self.assertEqual(sso.discover(self.conf("http://localhost:8080/realms/aether"))["issuer"],
                             "http://localhost:8080/realms/aether")

    def test_a_loopback_issuer_cannot_send_us_to_a_routable_host_over_http(self):
        meta = {**self.LOCAL, "token_endpoint": "http://elsewhere.test/token"}
        with mock.patch.object(sso, "_http", lambda *a, **k: (200, meta)):
            with self.assertRaises(ValueError) as e:
                sso.discover(self.conf("http://127.0.0.1:8080/realms/aether"))
        self.assertIn("token_endpoint", str(e.exception))

    def test_a_routable_http_issuer_is_refused(self):
        routable = {**self.LOCAL, "issuer": "http://idp.example.com/realms/aether",
                    "authorization_endpoint": "http://idp.example.com/realms/aether/auth",
                    "token_endpoint": "http://idp.example.com/realms/aether/token",
                    "jwks_uri": "http://idp.example.com/realms/aether/certs"}
        c = self.conf("http://idp.example.com/realms/aether")
        self.assertIn("https://", " ".join(sso.problems(c)))
        with mock.patch.object(sso, "_http", lambda *a, **k: (200, dict(routable))):
            with self.assertRaises(ValueError) as e:
                sso.discover(c)
        self.assertIn("authorization_endpoint", str(e.exception))


class StartedByWhomTests(SsoBase):
    def test_a_door_opened_by_a_signed_in_browser_cannot_end_as_someone_else(self):
        """The directory button on a page already signed in as alice must come back as alice. Otherwise one admin
        could hand another account's session to a directory identity by pasting a link."""
        c = self.login("alice")
        self.start(c)
        self.idp.claims = {"email": "mallory@contoso.com", "name": "Mallory K"}
        self.assertIn("started by a different account", self.refused(self.callback(c)))
        self.assertIsNone(db.one("SELECT id FROM users WHERE email=?", ("mallory@contoso.com",)))
        self.assertEqual(db.one("SELECT role FROM users WHERE username=?", ("alice",))["role"], "admin")

    def test_the_account_that_opened_the_door_still_gets_its_session(self):
        """Same-browser sign-in through the directory works once the console account is bound to that identity."""
        c = self.login("alice")
        self.login("alice").post("/api/easm/auth/sso/link", json={"username": "alice", "subject": "user-object-id-1"})
        self.start(c)
        r = self.callback(c)
        self.assertNotIn("sso_error", urllib.parse.urlsplit(r.headers["location"]).query, r.headers["location"])

    def test_an_anonymous_door_still_provisions(self):
        """The guard applies only to a browser that opened the door already signed in."""
        c = self.client()
        self.start(c)
        self.assertEqual(self.callback(c).status_code, 302)
        self.assertTrue(db.one("SELECT id FROM users WHERE username=?", (USERNAME,)))


class CoexistenceTests(SsoBase):
    def test_local_password_sign_in_is_untouched(self):
        self.assertEqual(self.login("alice").get("/api/easm/auth/me").json()["username"], "alice")

    def test_a_provisioned_account_has_no_local_password(self):
        self.sign_in()
        self.assertEqual(self.client().post("/api/easm/auth/login",
                                            json={"username": USERNAME, "password": PW}).status_code, 401)

    def test_an_sso_account_can_be_given_a_local_password_and_still_sign_in_both_ways(self):
        self.sign_in()
        pw = self.login("alice").put(f"/api/easm/auth/users/{self.uid()}", json={"reset_password": True}).json()["password"]
        c = self.client()
        self.assertEqual(c.post("/api/easm/auth/login", json={"username": USERNAME, "password": pw}).status_code, 200)
        c.headers["X-CSRF-Token"] = c.cookies.get(auth.CSRF_COOKIE)
        self.assertEqual(c.post("/api/easm/auth/password", json={"current": pw, "new": "a-brand-new-password"}).status_code, 200)
        self.assertEqual(self.sign_in().get("/api/easm/auth/me").json()["username"], USERNAME)
        self.assertEqual(self.client().post("/api/easm/auth/login",
                                            json={"username": USERNAME, "password": "a-brand-new-password"}).status_code, 200)

    def test_the_users_view_shows_how_each_account_signs_in(self):
        self.sign_in()
        rows = {r["username"]: r for r in self.login("alice").get("/api/easm/auth/users").json()["rows"]}
        self.assertEqual((rows[USERNAME]["source"], rows[USERNAME]["sso_subject"], rows[USERNAME]["email"]),
                         ("sso", "user-object-id-1", USERNAME))
        self.assertEqual((rows["alice"]["source"], rows["alice"]["sso_subject"]), ("local", None))

    def test_the_users_view_says_who_has_a_local_password(self):
        self.sign_in()
        admin = self.login("alice")

        def row():
            return {r["username"]: r for r in admin.get("/api/easm/auth/users").json()["rows"]}[USERNAME]

        self.assertIs(False, row()["has_password"])          # the directory is the only authenticator
        self.assertNotIn("password_hash", row())
        admin.put(f"/api/easm/auth/users/{self.uid()}", json={"reset_password": True})
        self.assertTrue(row()["has_password"])               # an admin handed it a password: both doors now
        self.assertEqual(row()["sso_subject"], "user-object-id-1")

    def test_me_names_the_door_this_account_uses(self):
        c = self.sign_in()
        me = c.get("/api/easm/auth/me").json()
        self.assertEqual((me["username"], me["source"], me["has_password"]), (USERNAME, "sso", False))
        self.assertEqual(self.login("alice").get("/api/easm/auth/me").json()["source"], "local")

    def test_a_directory_account_cannot_change_a_password_it_does_not_have(self):
        c = self.sign_in()
        c.headers["X-CSRF-Token"] = c.cookies.get(auth.CSRF_COOKIE)
        r = c.post("/api/easm/auth/password", json={"current": PW, "new": "a-brand-new-password"})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("directory", r.json()["detail"])


class GroupClaimTests(unittest.TestCase):
    """Entra ID sends `groups`; AD FS sends `group` (and may send `role`/`roles`) — every one feeds the group gate."""

    def test_entra_and_adfs_group_claims(self):
        self.assertEqual(sso._groups_of({"groups": ["A1", "b2"]}), ["a1", "b2"])
        self.assertEqual(sso._groups_of({"group": "EASM-Admins"}), ["easm-admins"])
        self.assertEqual(sso._groups_of({"group": ["EASM-Users"], "role": "EASM-Admins", "groups": ["easm-users"]}),
                         ["easm-users", "easm-admins"])
        self.assertEqual(sso._groups_of({}), [])

    def test_pkce_challenge_is_rfc7636_s256(self):
        # RFC 7636 appendix B test vector
        self.assertEqual(sso.create_s256_code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
