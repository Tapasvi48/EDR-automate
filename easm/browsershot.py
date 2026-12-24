"""Page screenshots with the local Chromium, and nothing but the target on the wire.

This replaces ProjectDiscovery httpx's screenshot mode (`httpx -ss -system-chrome`). Chromium is started directly in
headless mode, one process per page, in its own process group (procutil), so its time limit really ends it.

Chromium on its own talks to Google in the background: component updates, Safe Browsing lists, metrics, domain
reliability reports, optimisation hints, translation, sync. A page it renders also pulls fonts, scripts and trackers
from other domains. The user's rule is that a scan contacts nothing but the target, so:
  * every background service is switched off by flag, and a fresh profile is used per run (deleted afterwards);
  * every host name except the target's resolves to nothing (--host-resolver-rules), and every connection goes to a
    dead proxy except the target's own address (--proxy-server + --proxy-bypass-list), which also catches resources
    named by a bare IP address. A page that relies on a CDN for its styles therefore renders unstyled; that is the
    price of not contacting third parties, and the screenshot still shows what the service itself serves.
Setting `screenshot_external_assets` = "1" lifts the second point for users who want styled pages (background
services stay off either way)."""
import os
import re
import shutil
import tempfile
import threading
import time
from urllib.parse import urlparse

from . import jobctx, procutil

SHOT_ENGINE = "screenshot"
WINDOW = "1280,800"
PER_PAGE_TIMEOUT = 25

# Everything Chromium would otherwise do on its own over the network.
_QUIET_FLAGS = [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--mute-audio",
    "--ignore-certificate-errors", "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-default-apps",
    "--disable-extensions", "--disable-domain-reliability", "--disable-client-side-phishing-detection",
    "--disable-breakpad", "--disable-crash-reporter", "--metrics-recording-only", "--safebrowsing-disable-auto-update",
    "--disable-features=OptimizationHints,OptimizationHintsFetching,MediaRouter,Translate,AutofillServerCommunication,"
    "CertificateTransparencyComponentUpdater,InterestFeedContentSuggestions,DialMediaRouteProvider,NetworkTimeServiceQuerying,"
    "SafeBrowsingEnhancedProtection,PrivacySandboxSettings4,Prerender2",
    "--dns-prefetch-disable", "--password-store=basic", "--use-mock-keychain",
    "--disable-dev-shm-usage",
]


def chrome_exe():
    """Path of the local Chromium / Chrome, or None."""
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return None


def _host_flags(url, allow_external, pin_ip=None):
    """Flags that keep this page's network traffic on its own host. `pin_ip`: the address the scan measured; a host
    NAME in the URL (for SNI and the virtual host) is resolved to it by Chromium itself, never through DNS — a reverse-
    DNS name that has no forward record, or points elsewhere, used to leave the page blank and no screenshot saved."""
    host = (urlparse(url).hostname or "").strip("[]")
    if not host:
        return []
    is_ip = bool(re.fullmatch(r"[0-9.:a-fA-F]+", host))
    pin = f"MAP {host} {pin_ip}" if (pin_ip and not is_ip and re.fullmatch(r"[0-9.:a-fA-F]+", str(pin_ip))) else ""
    if allow_external:
        return [f"--host-resolver-rules={pin}"] if pin else []
    # names other than the target resolve to nothing; IP literals are caught by the dead proxy below
    rules = ", ".join(x for x in (pin, "MAP * ~NOTFOUND") if x) if (pin or is_ip) else f"MAP * ~NOTFOUND, EXCLUDE {host}"
    bypass = host if ":" not in host else f"[{host}]"
    return [f"--host-resolver-rules={rules}", "--proxy-server=http://127.0.0.1:9", f"--proxy-bypass-list={bypass}"]


def command(url, out_png, profile_dir, allow_external=False, budget_ms=8000, pin_ip=None):
    """The Chromium command line for one page (also what Scan Policies shows)."""
    exe = chrome_exe() or "chromium"
    return [exe, *_QUIET_FLAGS, *_host_flags(url, allow_external, pin_ip), f"--user-data-dir={profile_dir}",
            f"--window-size={WINDOW}", f"--virtual-time-budget={int(budget_ms)}", f"--screenshot={out_png}", url]


def _why_no_png(code, err, extra):
    """One short reason a Chromium run left no picture."""
    if extra.get("timed_out"):
        return "chromium timed out"
    if extra.get("cancelled"):
        return "cancelled"
    if extra.get("error") is not None:
        return f"chromium did not start ({str(extra['error'])[:80]})"
    lines = [ln.strip() for ln in str(err or "").splitlines() if ln.strip() and "dbus" not in ln.lower()]
    tail = next((ln for ln in reversed(lines) if re.search(r"error|fail|cannot|unable|denied", ln, re.I)), "")
    tail = re.sub(r"^\[[^\]]*\]\s*", "", tail)[:100]
    return f"chromium exited {code} without a picture" + (f": {tail}" if tail else "")


def shoot(url, out_png, timeout=None, allow_external=False, record=None, pin_ip=None, why=None):
    """Render one page to `out_png`. True when a non-empty PNG was written. Never raises. `why` (a dict) receives
    {url: reason} when no picture was written, for the scan notes."""
    if timeout is None:
        from .enrich import _tset
        timeout = _tset("screenshot_timeout", PER_PAGE_TIMEOUT)
    if not chrome_exe() or not url.lower().startswith(("http://", "https://")):
        if why is not None:
            why[url] = "chromium is not installed"
        return False
    # Chromium writes a file of its own; it replaces `out_png` only when it holds a picture, so a stale picture of an
    # earlier scan is neither taken for this run's success nor lost when this run fails
    final, out_png = out_png, f"{out_png[:-4] if out_png.endswith('.png') else out_png}.part{os.getpid()}-{threading.get_ident()}.png"
    prof = tempfile.mkdtemp(prefix="easm-chrome-")
    cmd = command(url, out_png, prof, allow_external, pin_ip=pin_ip)
    started = time.time()
    code, out, err, extra = None, "", "", {}
    try:
        p = procutil.run_bounded(cmd, timeout, cancel_event=jobctx.current_cancel())
        code, out, err = p.returncode, p.stdout, p.stderr
    except procutil.Cancelled:
        extra = {"cancelled": True}
    except Exception as e:  # noqa: BLE001 - TimeoutExpired, OSError: no picture, the scan goes on
        extra = {"timed_out": True} if e.__class__.__name__ == "TimeoutExpired" else {"error": e}
    finally:
        shutil.rmtree(prof, ignore_errors=True)
    if record:
        try:
            record(cmd, started, code, out or "", err or "", **extra)
        except Exception:  # noqa: BLE001
            pass
    try:
        ok = os.path.getsize(out_png) > 0
        if ok:
            os.replace(out_png, final)
    except OSError:
        ok = False
    if not ok:
        try:
            os.remove(out_png)
        except OSError:
            pass
        if why is not None:
            why[url] = _why_no_png(code, err, extra)
    return ok


def shoot_many(urls, out_dir, name_of, timeout=None, workers=3, allow_external=False, record=None, pin_ip=None, why=None):
    """Screenshot several pages, a few at a time. `name_of(url)` gives each file name. Returns {url: file name};
    `why` (a dict) receives {url: reason} for the pages that gave no picture."""
    urls = [u for u in dict.fromkeys(urls or []) if u.lower().startswith(("http://", "https://"))]
    if not urls:
        return {}
    if not chrome_exe():
        if why is not None:
            why.update({u: "chromium is not installed" for u in urls})
        return {}
    os.makedirs(out_dir, exist_ok=True)
    got = {}

    def one(u):
        name = name_of(u)
        return u, name, shoot(u, os.path.join(out_dir, name), timeout, allow_external, record, pin_ip=pin_ip, why=why)

    with jobctx.JobPool(max_workers=max(1, min(workers, len(urls)))) as ex:
        for fut in [ex.submit(one, u) for u in urls]:
            try:
                u, name, ok = fut.result()
            except Exception:  # noqa: BLE001
                continue
            if ok:
                got[u] = name
    return got
