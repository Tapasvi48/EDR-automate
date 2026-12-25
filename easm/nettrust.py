"""Running behind a TLS-inspecting corporate proxy (Zscaler, Netskope, Palo Alto, Fortinet, ...).

Two jobs:

1. install_extra_ca() — trust a corporate root CA without rebuilding an image. Point EASM_EXTRA_CA_FILE at the CA
   (a .crt / .pem / .cer / .der file, a folder of them, or several separated by ',' or os.pathsep), or mount a
   folder at /certs. The certificate is normalised (PEM, DER, Windows `certutil -encode` output, a base64 PEM
   wrapped a second time, trailing junk), appended to the system bundle and written next to the database as
   ca-bundle.pem. SSL_CERT_FILE, REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE then point at it, so this process (urllib,
   requests) and every tool it starts (nuclei, httpx, katana, subfinder: Go reads SSL_CERT_FILE) trust it.

2. check_interception() — tell whether this machine can scan the internet faithfully. Behind an inspecting proxy
   a web or TLS check sees the proxy's certificate instead of the target's, and a proxy that completes TCP
   handshakes itself makes every port look open. Trusting the CA removes certificate errors; it does not make
   those results true. The reliable fix is a scanner outside the proxy (for example on the console's VM).
"""
from __future__ import annotations

import base64
import binascii
import glob
import ipaddress
import os
import re
import socket
import ssl
import tempfile
import time

CERT_EXTS = (".crt", ".pem", ".cer", ".der", ".ca-bundle")
DEFAULT_CERT_DIR = "/certs"
DEFAULT_TLS_HOST = "example.com"
# Two ports nobody serves on two public resolvers. A direct connection is refused or times out; a proxy that answers
# TCP handshakes itself accepts both.
DEFAULT_TCP_PROBES = "1.1.1.1:47123,8.8.8.8:47123"
# Issuer names of products that re-sign TLS traffic. Matched case-insensitively against the leaf's issuer.
INTERCEPTORS = (
    ("zscaler", "Zscaler"), ("netskope", "Netskope"), ("palo alto", "Palo Alto Networks"),
    ("paloalto", "Palo Alto Networks"), ("fortinet", "Fortinet"), ("fortigate", "Fortinet"),
    ("forcepoint", "Forcepoint"), ("websense", "Forcepoint"), ("blue coat", "Symantec / Blue Coat"),
    ("bluecoat", "Symantec / Blue Coat"), ("cisco umbrella", "Cisco Umbrella"), ("mcafee web gateway", "McAfee / Skyhigh"),
    ("skyhigh", "McAfee / Skyhigh"), ("sophos", "Sophos"), ("check point", "Check Point"), ("checkpoint", "Check Point"),
    ("cloudflare gateway", "Cloudflare Gateway"), ("iboss", "iboss"), ("barracuda", "Barracuda"),
)

_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)
_LAST = {}


# ---------------------------------------------------------------- certificate parsing

def _b64(text):
    cleaned = re.sub(rb"[^A-Za-z0-9+/=]", b"", text)
    if not cleaned:
        return b""
    cleaned += b"=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(cleaned, validate=False)
    except (binascii.Error, ValueError):
        return b""


def _der_ok(der):
    if not der or der[:1] != b"\x30":
        return False
    try:
        from cryptography import x509
        x509.load_der_x509_certificate(der)
        return True
    except ImportError:  # pragma: no cover - cryptography is in requirements.txt
        try:
            ssl.DER_cert_to_PEM_cert(der)
            return True
        except Exception:  # noqa: BLE001
            return False
    except Exception:  # noqa: BLE001 - not a certificate
        return False


def certs_from_bytes(raw, _depth=0):
    """Every X.509 certificate in `raw`, as DER bytes. Accepts PEM (one or many), DER, Windows certutil output and a
    PEM that was base64-wrapped again; ignores text around the blocks."""
    if not raw or _depth > 3:
        return []
    out = []
    blocks = _BLOCK.findall(raw)
    if blocks:
        for body in blocks:
            der = _b64(body)
            if _der_ok(der):
                out.append(der)
            elif der:
                out.extend(certs_from_bytes(der, _depth + 1))   # a PEM file that was base64-encoded again
        return out
    if _der_ok(raw):
        return [raw]
    if raw.lstrip()[:1] not in (b"\x30",):
        decoded = _b64(raw)
        if decoded and decoded != raw:
            return certs_from_bytes(decoded, _depth + 1)
    return []


def cert_subject(der):
    try:
        from cryptography import x509
        return x509.load_der_x509_certificate(der).subject.rfc4514_string()
    except Exception:  # noqa: BLE001
        return "(unreadable subject)"


def cert_issuer(der):
    try:
        from cryptography import x509
        return x509.load_der_x509_certificate(der).issuer.rfc4514_string()
    except Exception:  # noqa: BLE001
        return ""


def _to_pem(der):
    return ssl.DER_cert_to_PEM_cert(der)


def _cert_files(spec):
    files, errors = [], []
    for part in re.split(r"[,%s]" % re.escape(os.pathsep), spec or ""):
        part = part.strip()
        if not part:
            continue
        if os.path.isdir(part):
            found = sorted(f for f in glob.glob(os.path.join(part, "*")) if f.lower().endswith(CERT_EXTS)
                           and os.path.isfile(f))
            if not found:
                errors.append(f"{part}: no .crt / .pem / .cer / .der file in this folder")
            files.extend(found)
        elif os.path.isfile(part):
            files.append(part)
        else:
            errors.append(f"{part}: no such file or folder")
    return files, errors


def load_extra_cas(spec):
    """-> (list of DER certificates, list of error strings) for the files / folders named in `spec`."""
    files, errors = _cert_files(spec)
    certs = []
    for path in files:
        try:
            with open(path, "rb") as fh:
                found = certs_from_bytes(fh.read())
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        if not found:
            errors.append(f"{path}: no certificate found in this file")
        for der in found:
            if der not in certs:
                certs.append(der)
    return certs, errors


# ---------------------------------------------------------------- trust store

def _system_bundle(env):
    """The CA bundle this machine trusts today (before our change), as text."""
    candidates = []
    if env.get("EASM_BASE_CA_FILE"):
        candidates.append(env["EASM_BASE_CA_FILE"])
    paths = ssl.get_default_verify_paths()
    candidates += [paths.cafile, paths.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt",
                   "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"]
    try:
        import certifi
        candidates.append(certifi.where())
    except ImportError:
        pass
    for path in candidates:
        if path and os.path.isfile(path):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                if "BEGIN CERTIFICATE" in text:
                    return path, text
            except OSError:
                continue
    return "", ""


def _out_dir(env):
    db_path = env.get("EASM_DB_PATH") or ""
    d = os.path.dirname(os.path.abspath(db_path)) if db_path else os.path.join(tempfile.gettempdir(), "easm")
    os.makedirs(d, exist_ok=True)
    return d


def install_extra_ca(env=None):
    """Trust the CA(s) named by EASM_EXTRA_CA_FILE (or found in /certs). Returns a summary dict; with nothing
    configured it changes nothing and returns {"configured": False}."""
    env = os.environ if env is None else env
    spec = (env.get("EASM_EXTRA_CA_FILE") or "").strip()
    cert_dir = env.get("EASM_EXTRA_CA_DIR", DEFAULT_CERT_DIR)
    if not spec and cert_dir and os.path.isdir(cert_dir) and _cert_files(cert_dir)[0]:
        spec = cert_dir
    if not spec:
        return {"configured": False}
    certs, errors = load_extra_cas(spec)
    summary = {"configured": True, "source": spec, "subjects": [cert_subject(d) for d in certs], "errors": errors,
               "bundle": ""}
    if not certs:
        return summary
    base_path = env.get("EASM_CA_BUNDLE_BASE") or ""
    base_text = ""
    if base_path and os.path.isfile(base_path):
        with open(base_path, encoding="utf-8", errors="replace") as fh:
            base_text = fh.read()
    else:
        base_path, base_text = _system_bundle(env)
    out = _out_dir(env)
    extra_pem = "".join(_to_pem(d) for d in certs)
    bundle = os.path.join(out, "ca-bundle.pem")
    extra = os.path.join(out, "extra-ca.pem")
    for path, text in ((bundle, base_text.rstrip("\n") + "\n" + extra_pem if base_text else extra_pem),
                       (extra, extra_pem)):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    # remember the original bundle so a second call (a restart in the same process) does not stack copies
    env["EASM_CA_BUNDLE_BASE"] = base_path
    for key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        env[key] = bundle
    env["NODE_EXTRA_CA_CERTS"] = extra
    summary.update({"bundle": bundle, "base": base_path})
    return summary


def describe_install(summary):
    """One or more log lines for install_extra_ca()'s result."""
    if not summary.get("configured"):
        return []
    lines = []
    if summary.get("bundle"):
        lines.append(f"trusting {len(summary['subjects'])} extra CA(s) from {summary['source']}: "
                     + "; ".join(summary["subjects"]))
    else:
        lines.append(f"EASM_EXTRA_CA_FILE is set ({summary['source']}) but no certificate could be read from it")
    lines += [f"  CA problem: {e}" for e in summary.get("errors") or []]
    return lines


# ---------------------------------------------------------------- interception check

def interceptor_name(issuer):
    low = (issuer or "").lower()
    for needle, name in INTERCEPTORS:
        if needle in low:
            return name
    return None


def _leaf_der(host, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True)


def _publicly_trusted(host, port, timeout, cafile):
    """True / False: does the certificate chain verify against the public trust store (without the extra CA)?
    None when it could not be decided (no bundle, network error)."""
    if not cafile:
        return None
    try:
        ctx = ssl.create_default_context(cafile=cafile)
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except ssl.SSLCertVerificationError:
        return False
    except (OSError, ssl.SSLError):
        return None


def _public_bundle():
    try:
        import certifi
        return certifi.where()
    except ImportError:
        paths = ssl.get_default_verify_paths()
        base = os.environ.get("EASM_CA_BUNDLE_BASE")
        return base or paths.cafile or paths.openssl_cafile


def _tcp_open(host, port, timeout):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def check_interception(tls_host=None, tcp_probes=None, timeout=4.0, leaf=_leaf_der, trusted=_publicly_trusted,
                       tcp_open=_tcp_open):
    """Probe the path from this machine to the internet. -> dict with 'verdict' ('clean' | 'intercepted' |
    'unknown'), 'reasons' (list of plain sentences) and the raw observations."""
    from . import outside
    tls_host = tls_host or os.environ.get("EASM_NETCHECK_TLS_HOST") or DEFAULT_TLS_HOST
    probes_spec = tcp_probes if tcp_probes is not None else (os.environ.get("EASM_NETCHECK_TCP") or DEFAULT_TCP_PROBES)
    res = {"tls_host": tls_host, "issuer": "", "interceptor": None, "public_chain": None, "tcp": [],
           "phantom_open": False, "proxy_env": [], "reasons": [], "verdict": "unknown", "checked_at": int(time.time())}
    if outside.offline():   # an offline install has no path to the internet to test: nothing is contacted
        res["tls_error"] = "offline install (EASM_OFFLINE=1): the internet path is not tested"
        res["offline"] = True
        return res
    host, _, port = tls_host.rpartition(":") if tls_host.count(":") == 1 else (tls_host, "", "")
    port = int(port) if str(port).isdigit() else 443
    try:
        der = leaf(host, port, timeout)
        res["issuer"] = cert_issuer(der) if der else ""
        res["interceptor"] = interceptor_name(res["issuer"])
        res["public_chain"] = trusted(host, port, timeout, _public_bundle())
    except OSError as exc:
        res["tls_error"] = str(exc)
    if res["interceptor"]:
        res["reasons"].append(f"TLS to {host} is re-signed by {res['interceptor']} (issuer: {res['issuer']}): web and "
                              "TLS checks would grade the proxy's certificate, not the target's")
    elif res["public_chain"] is False:
        res["reasons"].append(f"TLS to {host} is signed by a CA that is not publicly trusted (issuer: {res['issuer']}): "
                              "a TLS-inspecting proxy is probably in the path")
    for item in [p.strip() for p in probes_spec.split(",") if p.strip()]:
        h, _, p = item.rpartition(":")
        if not h or not p.isdigit():
            continue
        try:   # a probe of an internal address says nothing about the internet path; skip it
            ipaddress.ip_address(h.strip("[]"))
            if not outside.is_global_address(h):
                continue
        except ValueError:
            pass
        res["tcp"].append({"probe": item, "open": bool(tcp_open(h, int(p), timeout))})
    if res["tcp"] and all(t["open"] for t in res["tcp"]):
        res["phantom_open"] = True
        res["reasons"].append("ports that nothing listens on (" + ", ".join(t["probe"] for t in res["tcp"]) +
                              ") accepted a connection: something on the path answers TCP handshakes itself, so "
                              "port scans from here would show closed ports as open")
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        if os.environ.get(key):
            res["proxy_env"].append(key)
    if res["proxy_env"]:
        res["reasons"].append(f"{', '.join(res['proxy_env'])} is set: web checks by some tools would go through that "
                              "proxy instead of straight to the target")
    if res["reasons"]:
        res["verdict"] = "intercepted"
    elif res["issuer"] and res["public_chain"] is not False:
        res["verdict"] = "clean"
    return res


def describe_check(res):
    if res["verdict"] == "clean":
        return [f"network : direct (TLS to {res['tls_host']} is publicly signed; unused test ports stay closed)"]
    if res["verdict"] == "unknown" and not res["reasons"]:
        return [f"network : could not test the path to the internet ({res.get('tls_error') or 'no answer'})"]
    lines = ["network : a proxy (TLS inspection or connection interception) sits between this scanner and the "
             "internet - scan results from here are unreliable"]
    lines += ["  - " + r for r in res["reasons"]]
    lines.append("  fix     : run the scanner on a machine outside the proxy (e.g. the console's VM), or ask the proxy "
                 "team to bypass inspection for this machine. See easm/docs/zscaler-and-https.md")
    return lines


def mode():
    from . import outside
    if outside.offline():   # EASM_OFFLINE=1: no interception check, it would reach out to the internet
        return "off"
    m = (os.environ.get("EASM_NETCHECK") or "warn").strip().lower()
    return m if m in ("off", "warn", "strict") else "warn"


def cached_check(max_age=600, **kw):
    """check_interception(), re-run at most every `max_age` seconds."""
    now = time.time()
    if _LAST.get("res") and now - _LAST.get("at", 0) < max_age:
        return _LAST["res"]
    res = check_interception(**kw)
    _LAST.update(res=res, at=now)
    return res


def explain_error(exc):
    """A hint for a connection error that looks like TLS inspection, or ''."""
    text = f"{exc!r} {getattr(exc, 'reason', '')}"
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text or \
            isinstance(getattr(exc, "reason", None), ssl.SSLCertVerificationError):
        return ("the console's certificate was not trusted. Behind Zscaler or another TLS-inspecting proxy, put its "
                "root CA in a file and set EASM_EXTRA_CA_FILE to it (or mount it at /certs); "
                "see easm/docs/zscaler-and-https.md")
    return ""
