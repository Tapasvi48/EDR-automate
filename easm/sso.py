"""Single sign-on for Aether EASM: OpenID Connect (Entra ID / Azure AD, Okta, Keycloak — any OIDC issuer).

Flow: standard authorization code + PKCE, on Authlib (`authlib.jose`, `authlib.oidc.core`, `authlib.oauth2.rfc7636`)
for the JWT, the ID-token claims and the S256 challenge. The operator supplies three things: the directory address,
the app's client id/secret, and — on a private PKI — the CA certificate. Everything else has a working default.
  1. `GET /api/easm/auth/sso/start`  — build the authorize URL (state, nonce, S256 code challenge), remember them in
     the `sso_state` table and redirect the browser to the IdP.
  2. `GET /api/easm/auth/sso/callback` — the IdP redirects back with `code` + `state`. The state must be present in
     `sso_state`, unexpired and unused (it is deleted here), which is what ties this browser to this login attempt.
  3. Redeem the code at the token endpoint with the code verifier and the client secret, then verify the `id_token`:
     RS256/RS384/RS512 or ES256/ES384/ES512 against the issuer's JWKS, `iss` equal to the discovered issuer, `aud`
     containing our client id, `exp`/`nbf` inside a two-minute clock skew, `nonce` equal to the one we sent, and
     `at_hash` matching the access token when both are present. HMAC algorithms and `none` are refused outright, so a
     tampered header cannot make the token verify with a public key from the JWKS.

Who is admitted (group-gated just-in-time provisioning, the policy the operator picks in Settings):
  * `sso_allowed_domains` — when set, the e-mail/UPN domain must be one of these.
  * `sso_allowed_groups` — when set, the id_token `groups` claim must contain one of these group object ids or names.
    Entra only emits the claim when the app registration asks for it; if the token says the user is in more groups than
    the claim can carry (`hasgroups`), we cannot evaluate it and refuse rather than guess.
  * First admission creates the account with `sso_default_role` (viewer unless an admin says otherwise) and an
    unusable password hash — the directory is the authenticator for that account. An admin promotes it from the Users
    page. `sso_admin_groups` re-asserts admin on every sign-in; nobody is ever demoted by an
    empty group claim, so a manual promotion survives.
  * A directory identity is never merged into an existing local account by name. The durable key is
    (sso_issuer, sso_subject); a name collision is refused and audited, and an admin links the two explicitly.

Local password sign-in keeps working all the while (`easm/auth.py`); SSO is an additional door, not a replacement.
Every outcome — signed in, provisioned, refused, or failed mid-flow — is written to the audit log with via="sso"."""
import hashlib
import os
import re
import secrets
import time
import urllib.parse

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from authlib.common.encoding import json_loads, to_bytes, urlsafe_b64decode
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose import errors as jose_errors
try:  # Authlib 1.6 delegates claim validation to joserfc; its exceptions are NOT authlib.jose ones
    from joserfc import errors as jrfc_errors
except ImportError:  # pragma: no cover - old Authlib without joserfc
    jrfc_errors = None
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from authlib.oidc.core import CodeIDToken

from . import auth, db, integrations

router = APIRouter()

STATE_TTL = 600          # a browser may take this long between /start and /callback
CLOCK_SKEW = 120         # accepted seconds of skew on exp/nbf/iat
CACHE_TTL = 600          # discovery document and JWKS are cached this long, per process
MAX_TOKEN = 32_000       # id_token size cap; anything bigger is not a token we should parse
# one sentence, used by both the readiness check and the self-test so the two can never disagree about the reason
NO_SECRET_MESSAGE = "No client secret is stored — Entra ID and Keycloak issue one for a web app, and the token " \
                    "endpoint refuses the code exchange without it."

# only asymmetric algorithms with a key from the JWKS — no HS*, no "none"
ALGS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")
_JWT = JsonWebToken(list(ALGS))   # Authlib refuses any other algorithm, "none" and HS* included
_UNUSABLE = auth.NO_PASSWORD_PREFIX    # the account signs in through the directory, not with a local password

_CACHE = {}


# ------------------------------------------------------------------ configuration
def _truthy(v):
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _csv(v):
    return [p.strip().lower() for p in re.split(r"[,\s]+", str(v or "")) if p.strip()]


PROVIDERS = ("entra", "adfs", "okta", "keycloak", "oidc")


def adfs_issuer(url):
    """AD FS publishes its OpenID metadata under /adfs: an operator types the farm's address and we derive the
    issuer (https://adfs.corp.example.com → https://adfs.corp.example.com/adfs). Pasted metadata/discovery URLs work too."""
    u = str(url or "").strip().rstrip("/")
    for tail in ("/.well-known/openid-configuration", "/FederationMetadata/2007-06/FederationMetadata.xml"):
        if u.lower().endswith(tail.lower()):
            u = u[: -len(tail)].rstrip("/")
    if u and not u.lower().endswith("/adfs"):
        u += "/adfs"
    return u


WELL_KNOWN = "/.well-known/openid-configuration"


def normalise_issuer(provider, raw):
    """The issuer from whichever of the three things an AD person actually has to hand: the tenant domain
    (contoso.com / contoso.onmicrosoft.com), the tenant GUID, the farm or realm URL, or the full issuer string —
    and the discovery/metadata URL pasted out of the provider's own docs is accepted too.

    A value with no scheme is treated as a host (or an Entra tenant id) and always gets https. The bare-tenant
    branch is what lets the whole form be "url + client + certificate"."""
    u = str(raw or "").strip().rstrip("/")
    if not u:
        return ""
    if u.lower().endswith(WELL_KNOWN.lower()):
        u = u[: -len(WELL_KNOWN)].rstrip("/")
    if provider == "adfs":
        return adfs_issuer(u)
    if "://" in u:
        return u
    if provider == "entra":
        # quoted so a typed "contoso.com/../" cannot invent a path on the Microsoft authority
        return "https://login.microsoftonline.com/" + urllib.parse.quote(u, safe="") + "/v2.0"
    return "https://" + u


def loopback(url):
    """Is this an address on the machine running the console? Only used to let a local IdP be tested over plain
    http; a routable host still has to present https."""
    host = urllib.parse.urlsplit(str(url or "")).netloc.rsplit("@", 1)[-1].split(":")[0].strip("[]").lower()
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal") or host.startswith("127.")


def https_required(url):
    """A url this module will only call over TLS: everything that is not loopback http."""
    return not (str(url or "").lower().startswith("http://") and loopback(url))


def config(s=None):
    """The SSO settings, normalised. get_settings() already decrypts sso_client_secret."""
    s = s if s is not None else db.get_settings()
    provider = str(s.get("sso_provider") or "entra").strip().lower()
    provider = provider if provider in PROVIDERS else "oidc"
    issuer = normalise_issuer(provider, s.get("sso_issuer"))
    scopes = str(s.get("sso_scopes") or "openid profile email").strip() or "openid profile email"
    if provider == "adfs" and "allatclaims" not in scopes.split():
        # AD FS only copies the issuance-rule claims (UPN, e-mail, group) into the ID token for the allatclaims scope
        scopes += " allatclaims"

    return {
        "enabled": _truthy(s.get("sso_enabled")),
        "provider": provider,
        "ca_pem": str(s.get("sso_ca_pem") or "").strip(),
        "label": str(s.get("sso_label") or "single sign-on").strip()[:40] or "single sign-on",
        "issuer": issuer,
        "client_id": str(s.get("sso_client_id") or "").strip(),
        "client_secret": str(s.get("sso_client_secret") or ""),
        "scopes": scopes,
        "auto_provision": _truthy(s.get("sso_auto_provision")),
        "default_role": _known_role(s.get("sso_default_role")),
        "allowed_groups": _csv(s.get("sso_allowed_groups")),
        "admin_groups": _csv(s.get("sso_admin_groups")),
        "allowed_domains": _csv(s.get("sso_allowed_domains")),
        "verify_tls": _truthy(s.get("sso_verify_tls")),
    }


def problems(c):
    """Why SSO cannot be used yet, as a list of operator-facing sentences. Empty means ready."""
    bad = []
    if not c["issuer"]:
        bad.append("Directory address is empty — the tenant domain, tenant ID, or the https:// URL of your "
                   "AD FS / Entra / Okta / Keycloak issuer.")
    elif https_required(c["issuer"]) and not c["issuer"].lower().startswith("https://"):
        bad.append("Issuer URL must start with https:// (a plain http:// issuer is only accepted on localhost, "
                   "for a provider you are testing against on this machine).")
    if not c["client_id"]:
        bad.append("Application (client) ID is empty.")
    if c["default_role"] not in auth.RANK:
        bad.append(f"Default role {c['default_role']!r} is not viewer or admin.")
    if c.get("ca_pem"):
        try:
            from cryptography import x509
            if not x509.load_pem_x509_certificates(c["ca_pem"].encode()):
                raise ValueError
        except Exception:  # noqa: BLE001
            bad.append("The CA certificate is not a PEM certificate (-----BEGIN CERTIFICATE-----).")
    return bad


def blockers(c):
    """Everything that must stop the sign-in page offering the door: the structural problems, plus a missing client
    secret. /start can send the browser to the IdP without one, but the token endpoint then refuses the code back —
    the user makes the whole round trip and lands on an error, so the door stays shut until it can answer."""
    return problems(c) + ([] if c["client_secret"] else [NO_SECRET_MESSAGE])


def ready(c=None):
    c = c or config()
    return c["enabled"] and not blockers(c)


def status(s=None):
    """What the login page and the Settings card show. Never includes the client secret."""
    c = config(s)
    host = urllib.parse.urlsplit(c["issuer"]).netloc
    return {"enabled": c["enabled"], "ready": ready(c), "label": c["label"], "issuer": c["issuer"],
            "provider": c["provider"], "has_ca": bool(c["ca_pem"]), "scopes": c["scopes"],
            "issuer_host": host, "client_id": c["client_id"], "has_secret": bool(c["client_secret"]),
            "auto_provision": c["auto_provision"], "default_role": c["default_role"],
            "allowed_groups": len(c["allowed_groups"]), "allowed_domains": len(c["allowed_domains"]),
            "problems": blockers(c)}


def _verify(c):
    """What the IdP calls verify TLS against: the uploaded CA PEM (written once to a file next to the database,
    named by its hash), the system CAs (True), or nothing (False, only when the operator switched verification off)."""
    if not c["verify_tls"]:
        return False
    if not c.get("ca_pem"):
        return True
    digest = hashlib.sha256(c["ca_pem"].encode()).hexdigest()[:16]
    path = os.path.join(os.path.dirname(os.path.abspath(db.DB_PATH)), f"sso-ca-{digest}.pem")
    if not os.path.exists(path):
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write(c["ca_pem"].strip() + "\n")
        os.replace(tmp, path)
    return path


# ------------------------------------------------------------------ discovery (cached per process)
def _http(method, url, body=None, headers=None, verify=True, timeout=20):
    return integrations._http(method, url, body=body, headers=headers, verify=verify, timeout=timeout)


def _cache_get(key):
    hit = _CACHE.get(key)
    if hit and hit[1] > time.time():
        return hit[0]
    return None


def _cache_put(key, val):
    _CACHE[key] = (val, time.time() + CACHE_TTL)
    if len(_CACHE) > 64:   # an attacker cannot grow this: keys come from admin-configured issuers
        now = time.time()
        for k in [k for k, v in _CACHE.items() if v[1] <= now]:
            _CACHE.pop(k, None)
    return val


def discover(c, refresh=False):
    """The issuer's OpenID configuration. Raises ValueError with the reason."""
    key = ("meta", c["issuer"], c["verify_tls"], c.get("ca_pem", "")[:64])
    if not refresh:
        meta = _cache_get(key)
        if meta:
            return meta
    url = c["issuer"] + "/.well-known/openid-configuration"
    st, data = _http("GET", url, verify=_verify(c))
    if st != 200 or not isinstance(data, dict):
        why = integrations._err(st, data)
        if "CERTIFICATE_VERIFY_FAILED" in str(data) or "certificate verify failed" in str(data).lower():
            why += (" — the server's TLS certificate is not trusted. If it is issued by your internal CA (usual for AD FS), "
                    "upload that CA certificate in the form instead of switching verification off.")
        raise ValueError(f"discovery failed for {url}: {why}")
    for req in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
        u = str(data.get(req) or "")
        if u.lower().startswith("https://"):
            continue
        # A local IdP is the one honest exception: PKCE, state, and the iss/aud/nonce checks below are what protect
        # the flow, not TLS, so clearing http only for loopback endpoints lets the door be tested without a certificate.
        if https_required(c["issuer"]) or not loopback(u):
            raise ValueError(f"discovery document from {c['issuer']} has no usable https {req}")
    if data["issuer"].rstrip("/") != c["issuer"]:
        raise ValueError(f"discovery document says issuer {data['issuer']!r}, not the configured {c['issuer']!r}")
    if str(data.get("id_token_signing_alg_values_supported") or "").strip():
        if not set(data["id_token_signing_alg_values_supported"]) & set(ALGS):
            raise ValueError("the issuer only offers id_token algorithms we do not accept "
                             f"({', '.join(data['id_token_signing_alg_values_supported'])})")
    return _cache_put(key, data)


def jwks(c, meta, refresh=False):
    key = ("jwks", meta["jwks_uri"], c["verify_tls"], c.get("ca_pem", "")[:64])
    if not refresh:
        got = _cache_get(key)
        if got:
            return got
    st, data = _http("GET", meta["jwks_uri"], verify=_verify(c))
    if st != 200 or not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ValueError(f"could not read the signing keys from {meta['jwks_uri']}: {integrations._err(st, data)}")
    keys = [k for k in data["keys"] if isinstance(k, dict) and k.get("use") in (None, "sig")]
    if not keys:
        raise ValueError("the issuer's JWKS holds no signature keys")
    return _cache_put(key, keys)


# ------------------------------------------------------------------ id_token parsing and verification
def _jws_header(token):
    """The JOSE header of a compact JWS, after checking the token's shape and that header and payload are JSON."""
    parts = str(token or "").split(".")
    if len(parts) != 3 or len(str(token)) > MAX_TOKEN:
        raise ValueError("the id_token is not a well-formed JWS")
    try:
        header = json_loads(urlsafe_b64decode(to_bytes(parts[0] + "=" * (-len(parts[0]) % 4))))
        payload = json_loads(urlsafe_b64decode(to_bytes(parts[1] + "=" * (-len(parts[1]) % 4))))
    except (ValueError, TypeError, UnicodeDecodeError):
        raise ValueError("the id_token header or payload is not valid JSON")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("the id_token header or payload is not valid JSON")
    return header


_CLAIM_WORDS = {"sub": "subject", "exp": "expiry", "iat": "issue time", "iss": "issuer", "aud": "audience"}


# Authlib <=1.5 raises its own claim errors; 1.6+ raises joserfc's. Accept both, and fall back to the class name
# so a future Authlib bump cannot turn "the token expired" into an opaque "sign-in could not be completed".
_JOSE_CLAIM_ERRORS = tuple(x for x in (
    getattr(jose_errors, "ExpiredTokenError", None), getattr(jose_errors, "InvalidTokenError", None),
    getattr(jose_errors, "InvalidClaimError", None), getattr(jose_errors, "MissingClaimError", None),
    getattr(jrfc_errors, "ExpiredTokenError", None) if jrfc_errors else None,
    getattr(jrfc_errors, "InvalidTokenError", None) if jrfc_errors else None,
    getattr(jrfc_errors, "ClaimError", None) if jrfc_errors else None,
) if x)


def _claim_of(err):
    m = re.search(r"'([^']+)'", str(getattr(err, "description", "") or ""))
    return getattr(err, "claim_name", None) or getattr(err, "claim", None) or (m.group(1) if m else "")


def verify_token(token, c, meta, *, aud, nonce=None, access_token=None, now=None):
    """The verified claims of an id_token. Every failure raises ValueError with a short reason.

    Signature, key handling and the OpenID Connect ID-token rules (iss, aud, azp, exp, nbf, iat, nonce, at_hash) are
    Authlib's (authlib.jose + authlib.oidc.core.CodeIDToken); this function picks the key from the issuer's JWKS,
    restricts the algorithms to asymmetric ones, and turns Authlib's errors into messages an operator can act on."""
    now = now if now is not None else time.time()
    header = _jws_header(token)
    alg = str(header.get("alg") or "")
    if alg not in ALGS:
        raise ValueError(f"id_token algorithm {alg or '(blank)'} is not accepted (need one of {', '.join(sorted(ALGS))})")
    kty = "EC" if alg.startswith("ES") else "RSA"
    kid = str(header.get("kid") or "")

    def usable(keys):
        return [k for k in keys if str(k.get("kty") or "").upper() == kty and (not kid or str(k.get("kid") or "") == kid)]
    cand = usable(jwks(c, meta))
    if not cand:
        cand = usable(jwks(c, meta, refresh=True))     # the keyset rotated under us: fetch it once, then give up
    if not cand:
        raise ValueError(f"no key for {kty.lower()} kid {kid or '(missing)'} in the issuer's JWKS")
    issuer = meta["issuer"].rstrip("/")
    options = {"iss": {"essential": True, "values": [issuer, issuer + "/"]}, "aud": {"essential": True, "value": aud},
               "sub": {"essential": True}, "exp": {"essential": True}}
    params = {"client_id": aud, "nonce": nonce, "access_token": access_token}
    claims = None
    for jwk in cand:
        try:
            key = JsonWebKey.import_key(jwk)
            claims = _JWT.decode(token, key, claims_cls=CodeIDToken, claims_options=options, claims_params=params)
            break
        except (jose_errors.BadSignatureError, jose_errors.DecodeError, ValueError, TypeError):
            continue    # wrong key for this signature, or a malformed key in the set: try the next candidate
    if claims is None:
        raise ValueError("the id_token signature does not verify against any key in the issuer's JWKS")
    try:
        claims.validate(now=int(now), leeway=CLOCK_SKEW)
    except _JOSE_CLAIM_ERRORS as e:
        name = _claim_of(e)
        kind = type(e).__name__
        desc = str(getattr(e, "description", "") or e).lower()
        if "expired" in kind.lower() or (name == "exp" and "expired" in desc):
            raise ValueError("the id_token has expired")
        if "notvalid" in kind.lower() or "not valid yet" in desc or "not_yet" in desc or name == "nbf":
            raise ValueError("the id_token is not valid yet")
        if "missing" in kind.lower():
            if name == "nonce":
                raise ValueError("the id_token nonce does not match the one this browser asked for")
            raise ValueError(f"the id_token has no {_CLAIM_WORDS.get(name, name or 'required claim')}")
        if name == "iss":
            raise ValueError(f"id_token issuer {claims.get('iss')!r} is not the configured issuer")
        if name == "aud":
            auds = claims.get("aud") if isinstance(claims.get("aud"), list) else [claims.get("aud")]
            raise ValueError(f"this token was not issued for our client id (aud: {', '.join(str(a) for a in auds if a) or 'none'})")
        if name == "azp":
            raise ValueError("a multi-audience token must name our client id in azp")
        if name == "nonce":
            raise ValueError("the id_token nonce does not match the one this browser asked for")
        if name == "at_hash":
            raise ValueError("the access token does not match the id_token's at_hash")
        if name in ("sub", "exp", "iat"):   # present but empty / of the wrong type is as good as absent
            raise ValueError(f"the id_token has no {_CLAIM_WORDS[name]}")
        raise ValueError(f"the id_token claim {name or '(unknown)'} is not valid")
    except (jose_errors.JoseError, *( (jrfc_errors.JoseError,) if jrfc_errors else () )) as e:
        raise ValueError(f"the id_token is not valid: {getattr(e, 'description', None) or str(e)[:160]}")
    if not str(claims.get("sub") or ""):
        raise ValueError("the id_token has no subject")
    auds = claims.get("aud") if isinstance(claims.get("aud"), list) else [claims.get("aud")]
    if len([a for a in auds if a]) > 1 and str(claims.get("azp") or "") != aud:
        raise ValueError("a multi-audience token must name our client id in azp")
    return dict(claims)


# ------------------------------------------------------------------ the login attempt we started (state + nonce + PKCE verifier)
def _new_state(request, next_path, user_id=None):
    """Remember this browser's authorize request: state is the CSRF check for the flow, nonce binds the id_token to it,
    verifier is the PKCE secret only this process knows. `user_id` records the account that was already signed in when
    the door was opened, so the callback can only hand that same person a session."""
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    now = time.time()
    conn = db.get_conn()
    conn.execute("DELETE FROM sso_state WHERE created_at < ?", (now - STATE_TTL,))
    conn.execute("INSERT INTO sso_state(state, nonce, verifier, created_at, ip, next, user_id) VALUES (?,?,?,?,?,?,?)",
                 (state, nonce, verifier, now, auth.client_ip(request), next_path, user_id))
    conn.commit()
    return state, nonce, verifier


def _take_state(state):
    """One-time read: a state row is deleted as it is used, so a callback URL cannot be replayed."""
    if not state or len(str(state)) > 200:
        return None
    c = db.get_conn()
    r = c.execute("SELECT * FROM sso_state WHERE state=?", (str(state),)).fetchone()
    if not r:
        return None
    c.execute("DELETE FROM sso_state WHERE state=?", (str(state),))
    c.execute("DELETE FROM sso_state WHERE created_at < ?", (time.time() - STATE_TTL,))
    c.commit()
    if r["created_at"] < time.time() - STATE_TTL:
        return None
    return dict(r)


def _safe_next(raw):
    """Only a path on this app — an open redirect after sign-in would hand the session to someone else."""
    p = str(raw or "")
    if not p.startswith("/") or p.startswith("//") or "\\" in p or "://" in p:
        return "/"
    return p[:200]


# ------------------------------------------------------------------ claims → who the user is here
def _email_of(claims):
    for k in ("email", "preferred_username", "upn", "userPrincipalName", "unique_name"):
        v = str(claims.get(k) or "")
        if "@" in v:
            return v.strip()[:320]
    return ""


def _groups_of(claims):
    """Group values from the ID token. Entra ID sends `groups` (object IDs); AD FS sends `group` (group names, from a
    'Token-Groups' issuance rule) and may send `role` / `roles` — all of them count, so a group gate works with both."""
    out = []
    for key in ("groups", "group", "roles", "role"):
        g = claims.get(key)
        if isinstance(g, str):
            g = [g]
        if isinstance(g, list):
            out += [str(x).strip().lower() for x in g if str(x or "").strip()]
    return list(dict.fromkeys(out))


def _display_name_of(claims):
    for k in ("name", "displayName", "preferred_username", "email"):
        v = str(claims.get(k) or "").strip()
        if v:
            return v[:120]
    return ""


def _username_of(claims, email):
    """A handle for the console, derived from the directory identity. It is never used to find an existing account —
    (issuer, subject) is — so a renamed account in the directory cannot inherit an old console account.
    The directory's own sign-in name (UPN / preferred_username, else the e-mail) wins, domain included: two people
    can share a local part across tenants, and an admin types what the directory says."""
    cand = [str(claims.get(k) or "") for k in ("preferred_username", "userPrincipalName", "upn")] + [email]
    base = ""
    for raw in cand:
        name = re.sub(r"[^A-Za-z0-9._@-]", ".", raw).strip(".")
        name = re.sub(r"\.{2,}", ".", name)[:64]
        if len(name) >= 2:
            base = name
            break
    if not base:
        base = "sso-" + hashlib.sha256(str(claims.get("sub") or "").encode()).hexdigest()[:12]
    if not auth.USERNAME_RE.match(base):
        base = "sso-" + hashlib.sha256(str(claims.get("sub") or "").encode()).hexdigest()[:12]
    return base


def gate(claims, c):
    """(ok, reason) for the domain and group rules. Refusing here is what keeps the directory from being an
    open door: anyone the IdP vouches for still has to match what the operator configured."""
    if c["allowed_domains"]:
        email = _email_of(claims)
        domain = email.rsplit("@", 1)[-1].lower() if "@" in email else ""
        if domain not in c["allowed_domains"]:
            return False, ("no e-mail or UPN domain to check against the allowed domains" if not domain
                           else f"your domain {domain!r} is not in the allowed list")
    if c["allowed_groups"]:
        groups = _groups_of(claims)
        if not groups:
            if claims.get("hasgroups") or claims.get("_claim_names"):
                return False, ("this account is in more groups than the token carries, so group access cannot be "
                               "checked — ask an admin to narrow the group list or use a role group")
            return False, ("the token carries no groups claim, so group access cannot be checked — the app "
                           "registration must emit the groups claim (Group.Read.All app consent + optional claim)")
        if not set(groups) & set(c["allowed_groups"]):
            return False, "you are not a member of a group allowed to sign in"
    return True, ""


def _known_role(value):
    """The configured role for new accounts; the retired "analyst" (and anything unknown) means viewer."""
    role = str(value or "viewer").strip().lower()
    return role if role in auth.RANK else "viewer"


def role_for(claims, c, current="viewer"):
    """Admin-group claims re-assert admin on every sign-in. An empty claim never demotes, so a role an admin set by
    hand survives a sign-in that carried no groups."""
    groups = set(_groups_of(claims))
    if groups & set(c["admin_groups"]):
        return "admin"
    return current if current in auth.RANK else "viewer"


def _find_identity(claims, issuer):
    return db.one("SELECT * FROM users WHERE sso_issuer=? AND sso_subject=?", (issuer, str(claims.get("sub") or "")))


def _provision(claims, c, username):
    """First admitted sign-in: create the account with the default role and an unusable password hash."""
    role = c["default_role"] if c["default_role"] in auth.RANK else "viewer"
    conn = db.get_conn()
    try:
        cur = conn.execute("""INSERT INTO users(username, password_hash, role, must_change, disabled, created_at, created_by,
                                          sso_issuer, sso_subject, email, display_name, source)
                              VALUES (?,?,?,0,0,?,?,?,?,?,?, 'sso')""",
                           (username, _UNUSABLE + secrets.token_urlsafe(32), role, db.iso(), "sso",
                            c["issuer"], str(claims.get("sub") or ""), _email_of(claims), _display_name_of(claims)))
        conn.commit()
    except Exception as e:  # noqa: BLE001 — unique user name or the sso index: another sign-in got here first
        raise ValueError(f"could not create the account for {username!r} ({type(e).__name__})")
    return db.one("SELECT * FROM users WHERE id=?", (cur.lastrowid,))


def _signin(u, request, claims, c, *, next_path, provisioned):
    """Issue a normal EASM session for an admitted user, then land on the requested page."""
    ip = auth.client_ip(request)
    email, dn = _email_of(claims), _display_name_of(claims)
    role = role_for(claims, c, u["role"])
    conn = db.get_conn()
    changes = {"last_login_at": db.iso(), "role": role}
    if email:
        changes["email"] = email
    if dn:
        changes["display_name"] = dn
    conn.execute(f"UPDATE users SET {', '.join(k + '=?' for k in changes)} WHERE id=?", list(changes.values()) + [u["id"]])
    conn.commit()
    token, csrf = auth.create_session(u["id"], ip, request.headers.get("user-agent", ""))
    auth.audit(u["username"], "sso sign-in", role=role, via="sso", ip=ip, method="GET",
               target=u["username"], status=200,
               detail={"provisioned": bool(provisioned), "issuer": c["issuer"],
                       "subject": str(claims.get("sub") or "")[:120], "email": email,
                       "groups": len(_groups_of(claims))})
    resp = RedirectResponse(_safe_next(next_path), status_code=302)
    auth.set_session_cookies(resp, request, token, csrf)
    return resp


# ------------------------------------------------------------------ routes
@router.get("/api/easm/auth/sso/status")
def sso_status():
    """Public: the login page asks whether to show the single sign-on button."""
    return status()


@router.get("/api/easm/auth/sso/start")
def sso_start(request: Request, next: str = "/"):
    c = config()
    if not c["enabled"]:
        return _back(request, "Single sign-on is not switched on.")
    bad = blockers(c)
    if bad:
        return _back(request, "Single sign-on is not configured: " + " ".join(bad))
    try:
        meta = discover(c)
    except ValueError as e:
        return _back(request, f"Cannot reach the identity provider: {e}")
    if "code" not in _supported_responses(meta):
        return _back(request, "the issuer does not offer the authorization code flow")
    # /start is public, but a browser that is already signed in sends its cookie: record who opened this door so the
    # callback cannot quietly hand a second account's session to the same person
    who = auth.current_principal(request) or {}
    state, nonce, verifier = _new_state(request, _safe_next(next), who.get("user_id"))
    challenge = create_s256_code_challenge(verifier)   # RFC 7636 S256, via Authlib
    params = {
        "response_type": "code", "client_id": c["client_id"], "redirect_uri": _redirect_uri(request),
        "scope": c["scopes"], "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    sep = "&" if "?" in meta["authorization_endpoint"] else "?"
    resp = RedirectResponse(meta["authorization_endpoint"] + sep + urllib.parse.urlencode(params), status_code=302)
    auth.audit(who.get("username") or "(anonymous)", "sso start", via="sso", ip=auth.client_ip(request),
               method="GET", target=c["issuer"], status=302)
    return resp


def _supported_responses(meta):
    v = meta.get("response_types_supported")
    return v if isinstance(v, list) else []


def _redirect_uri(request):
    """Where the IdP must send the browser back. Behind a proxy set EASM_PUBLIC_URL to the address users see."""
    base = (os.environ.get("EASM_PUBLIC_URL") or str(request.base_url)).rstrip("/")
    return base + "/api/easm/auth/sso/callback"


@router.get("/api/easm/auth/sso/callback")
async def sso_callback(request: Request, code: str = "", state: str = "", error: str = "", error_description: str = "",
                       next: str = ""):
    def fail(msg, status_code=403, who="(unknown)", detail=None):
        auth.audit(who, "sso sign-in", via="sso", ip=auth.client_ip(request), method="GET", status=status_code,
                   detail=detail or {"reason": msg})
        return _back(request, msg)

    if error:
        return fail(f"the identity provider refused the sign-in: {error} {error_description}".strip()[:300], 403,
                    detail={"idp_error": str(error)[:80]})
    c = config()
    if not c["enabled"]:
        return fail("single sign-on is not switched on", 400)
    row = _take_state(state)
    if not row:
        return fail("this sign-in attempt is not one we started — it may have already been used, or it expired. "
                    "Try signing in again.", 403)
    if not code:
        return fail("the identity provider sent back no authorization code", 403)
    try:
        meta = discover(c)
        issuer, id_token, access = await run_in_threadpool(_redeem, c, meta, code, row["verifier"], request)
        claims = verify_token(id_token, c, meta, aud=c["client_id"], nonce=row["nonce"], access_token=access)
    except ValueError as e:
        return fail(f"sign-in could not be completed: {str(e)[:240]}", 401)
    except Exception as e:  # noqa: BLE001 — a broken IdP answer must not become a 500 on a login page
        return fail(f"sign-in could not be completed ({type(e).__name__})", 502)
    ok, reason = gate(claims, c)
    email, username = _email_of(claims), _username_of(claims, _email_of(claims))
    who = email or username
    if not ok:
        return fail(f"your directory account is not allowed here: {reason}", 403, who,
                    {"refused": reason, "subject": str(claims.get("sub") or "")[:120], "email": email})
    u = _find_identity(claims, issuer)
    if row["user_id"] and (not u or u["id"] != row["user_id"]):
        # the browser was already signed in when it opened this door, so the directory has to vouch for that same person
        return fail("this sign-in was started by a different account than the directory vouched for. Sign out first, "
                    "then use the directory button.", 403, who,
                    {"started_as_user_id": row["user_id"], "directory_account": (u or {}).get("username"),
                     "subject": str(claims.get("sub") or "")[:120], "email": email})
    provisioned = False
    if not u:
        if not c["auto_provision"]:
            return fail("your account has not been created in Aether yet — ask an administrator to add you", 403, who,
                        {"subject": str(claims.get("sub") or "")[:120], "email": email, "auto_provision": False})
        if db.one("SELECT id FROM users WHERE username=?", (username,)):
            return fail(f"a local account named {username!r} already exists. Ask an administrator to link your "
                        f"directory identity ({str(claims.get('sub') or '')[:40]}) to it on the Users page.", 409, who,
                        {"collision": username, "subject": str(claims.get("sub") or "")[:120]})
        try:
            u = await run_in_threadpool(_provision, claims, c, username)
        except ValueError as e:
            return fail(str(e)[:240], 500, who)
        provisioned = True
    if u["disabled"]:
        return fail("this account has been disabled — ask an administrator", 403, u["username"],
                    {"subject": str(claims.get("sub") or "")[:120]})
    return await run_in_threadpool(_signin, u, request, claims, c,
                                   next_path=_safe_next(row["next"] or next), provisioned=provisioned)


def _redeem(c, meta, code, verifier, request):
    """Trade the authorization code (plus the PKCE verifier only this browser had) for tokens.
    Returns (issuer, id_token, access_token)."""
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": _redirect_uri(request),
            "client_id": c["client_id"], "code_verifier": verifier, "scope": c["scopes"]}
    if c["client_secret"]:
        form["client_secret"] = c["client_secret"]
    body = urllib.parse.urlencode(form).encode()
    st, data = _http("POST", meta["token_endpoint"], body=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
                              "Cache-Control": "no-store"}, verify=_verify(c))
    if st != 200 or not isinstance(data, dict) or not data.get("id_token"):
        raise ValueError(_token_error(st, data))
    if str(data.get("token_type") or "").strip().lower() not in ("bearer", ""):
        raise ValueError(f"the token endpoint returned an unexpected token_type {data.get('token_type')!r}")
    # the discovery document's issuer is what verify_token() compares the id_token against
    return meta["issuer"], str(data["id_token"]), (str(data["access_token"]) if data.get("access_token") else None)


def _token_error(st, data):
    if st == 0:
        return f"the token endpoint could not be reached ({data})"
    msg = ""
    if isinstance(data, dict):
        msg = str(data.get("error_description") or data.get("error") or data.get("detail") or "")[:200]
    elif isinstance(data, str):
        msg = re.sub(r"\s+", " ", data)[:200]
    if st in (400, 401):
        return ("the identity provider refused the authorization code (check the client secret, the redirect URI and "
                f"that PKCE is allowed): {msg}")
    return f"the token endpoint answered HTTP {st}: {msg}"


def self_test(s=None, redirect_uri=""):
    """Reach the discovery document, read the signing keys and report what the settings would do.
    Uses no credential and signs nobody in — it proves the door is reachable, not that a person is allowed through it."""
    c = config(s)
    out = {"enabled": c["enabled"], "label": c["label"], "issuer": c["issuer"], "checks": [], "ready": False}
    bad = problems(c)
    for b in bad:
        out["checks"].append({"ok": False, "detail": b})
    if bad:
        out["detail"] = " ".join(bad)
        return {"ok": False, "proves": "unconfigured", **out}
    try:
        meta = discover(c)
    except ValueError as e:
        out["checks"].append({"ok": False, "detail": str(e)})
        out["detail"] = str(e)
        return {"ok": False, "proves": "unreachable", **out}
    out["checks"].append({"ok": True, "detail": f"discovered authorization, token and key endpoints for {meta['issuer']}"})
    for k, v in (("authorization_endpoint", "authorize"), ("token_endpoint", "token"), ("jwks_uri", "keys")):
        out[v] = meta[k]
    if "code" not in _supported_responses(meta):
        out["checks"].append({"ok": False, "detail": "the issuer does not offer the authorization code flow"})
    else:
        out["checks"].append({"ok": True, "detail": "authorization code flow is offered"})
    try:
        keys = jwks(c, meta)
        kids = ", ".join(sorted({str(k.get("kid") or "?") for k in keys})[:4])
        out["checks"].append({"ok": True, "detail": f"{len(keys)} signing key(s) in the JWKS ({kids})"})
    except ValueError as e:
        out["checks"].append({"ok": False, "detail": str(e)})
        out["detail"] = str(e)
        return {"ok": False, "proves": "unreachable", **out}
    out["checks"].append({"ok": bool(c["client_secret"]),
                          "detail": ("client secret is stored" if c["client_secret"] else NO_SECRET_MESSAGE)})
    if redirect_uri:
        out["checks"].append({"ok": True, "detail": "redirect URI the IdP must accept: " + redirect_uri})
    gate_notes = []
    if c["allowed_domains"]:
        gate_notes.append("only these domains: " + ", ".join(c["allowed_domains"]))
    if c["allowed_groups"]:
        listed = ", ".join(c["allowed_groups"][:6]) + (f" (+{len(c['allowed_groups']) - 6} more)" if len(c["allowed_groups"]) > 6 else "")
        gate_notes.append("a groups claim matching one of these is required: " + listed)
    if gate_notes:
        out["checks"].append({"ok": True, "detail": "; ".join(gate_notes)})
    else:
        out["checks"].append({"ok": True, "detail": "no group or domain gate — anyone the IdP vouches for can sign in "
                                                    "(just-in-time provisioning " + ("on" if c["auto_provision"] else "off") + ")"})
    out["ready"] = all(ch["ok"] for ch in out["checks"])
    out["detail"] = " | ".join(ch["detail"] for ch in out["checks"] if not ch["ok"]) or "single sign-on is reachable"
    # reaching this line means discovery and the keys were read, so the provider answered; anything still failing is
    # our own setup (a missing secret, an issuer without the code flow), not a network that refused to reply
    return {"ok": out["ready"], "proves": "reachable" if out["ready"] else "incomplete", **out}


@router.post("/api/easm/auth/sso/test")
def sso_test(request: Request, data: dict = Body(default={})):
    """Admin self-test from the Connectors page or the sign-in settings form. Values typed in the form are tested as
    typed (the secret comes back from the API as a mask, so the mask means "use what is stored")."""
    s = dict(db.get_settings())
    s.update({k: str(v) for k, v in (data or {}).items() if k.startswith("sso_")})
    if str(s.get("sso_client_secret") or "") == db.SECRET_MASK:
        s["sso_client_secret"] = db.get_settings().get("sso_client_secret", "")
    return self_test(s, _redirect_uri(request))


@router.post("/api/easm/auth/sso/link")
def sso_link(request: Request, data: dict = Body(...)):
    """Admin: bind (or, with an empty subject, unbind) a directory identity on an existing console account. This is the
    only way an account changes hands — a sign-in never merges by name, so a renamed directory account cannot pick up
    an old console account's role or history."""
    username = str(data.get("username") or "").strip()
    subject = str(data.get("subject") or "").strip()[:256]
    u = db.one("SELECT * FROM users WHERE username=?", (username,))
    if not u:
        raise HTTPException(404, f"No such user: {username}")
    auth.set_audit(request, target=username, detail={"sso_subject": subject or "(removed)"})
    c = config()
    issuer = str(data.get("issuer") or c["issuer"]).strip().rstrip("/")
    conn = db.get_conn()
    if subject and db.one("SELECT id FROM users WHERE sso_issuer=? AND sso_subject=? AND id<>?", (issuer, subject, u["id"])):
        raise HTTPException(409, "That directory identity is already linked to another account")
    try:
        conn.execute("UPDATE users SET sso_issuer=?, sso_subject=? WHERE id=?", (issuer if subject else None,
                    subject or None, u["id"]))
        conn.commit()
    except Exception as e:  # noqa: BLE001 — the unique index is the backstop
        raise HTTPException(409, f"Could not link that identity ({type(e).__name__})")
    no_password = not auth.has_password(u)
    if not subject and u["source"] == "sso" and no_password:
        conn.execute("UPDATE users SET disabled=1 WHERE id=?", (u["id"],))   # no password and no directory: it could not sign in
        conn.commit()
    auth.audit(auth.actor_name(request), "sso identity " + ("linked" if subject else "removed"),
               role=(auth.principal(request) or {}).get("role", ""), via="session", ip=auth.client_ip(request),
               method="POST", target=username, status=200, detail={"issuer": issuer, "subject": subject[:120]})
    if not subject and u["source"] == "sso" and no_password:
        return {"ok": True, "disabled": True,
                "detail": "The account had no password of its own, so it has been disabled. Set one if it should keep signing in locally."}
    return {"ok": True}


def _back(request, msg):
    """Send the browser back to the sign-in page with the reason; the SPA shows it above the form."""
    q = urllib.parse.urlencode({"sso_error": str(msg)[:400]})
    return RedirectResponse("/?" + q, status_code=302)
