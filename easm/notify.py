"""EASM alert delivery — fan an alert out to the channels you have configured.

Channels (each independent, each fail-soft — a bad URL never blocks a scan):
  * generic webhook   POST {text, kind, severity, ip, port, detail, at}  (Slack-compatible: it reads `text`)
  * Microsoft Teams   POST an Office 365 MessageCard the Teams connector renders as a colour-coded card
  * Splunk HEC        POST one event to the HTTP Event Collector with `Authorization: Splunk <token>`

Routing is in `dispatch()`; it is called once per raised alert. `test()` sends a single sample so the Settings page can
prove a channel works before a real alert fires.
"""
import json
import urllib.error
import urllib.request

from . import db

_THEME = {"critical": "b3261e", "high": "d1702a", "medium": "c99a1e", "low": "2f6fb0", "info": "5a6273", "unknown": "5a6273"}


def _post(url, body, headers=None, verify=True, timeout=10):
    """POST JSON. Returns (ok, detail). TLS verification can be turned off for an on-box Splunk with a self-signed cert."""
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    ctx = None
    if url.lower().startswith("https") and not verify:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 - user-configured endpoint
            return (200 <= r.status < 300), f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}: {e.read()[:160].decode(errors='ignore')}"
    except Exception as e:  # noqa: BLE001
        return False, str(e)[:160]


def _generic(url, a):
    where = f"{a['ip']}{':' + str(a['port']) if a.get('port') else ''}"
    return _post(url, {"text": f"[EASM {a['severity'].upper()}] {a['title']} — {where}\n{a.get('detail', '')}",
                       "kind": a.get("kind"), "severity": a["severity"], "ip": a["ip"], "port": a.get("port"),
                       "title": a["title"], "detail": a.get("detail"), "at": a.get("at")})


def _teams(url, a):
    where = f"{a['ip']}{':' + str(a['port']) if a.get('port') else ''}"
    facts = [{"name": "Severity", "value": a["severity"].upper()}, {"name": "Asset", "value": where},
             {"name": "Type", "value": a.get("kind", "")}, {"name": "When", "value": a.get("at", "")}]
    card = {"@type": "MessageCard", "@context": "http://schema.org/extensions",
            "themeColor": _THEME.get(a["severity"], "5a6273"), "summary": a["title"],
            "title": f"[{a['severity'].upper()}] {a['title']}",
            "sections": [{"activityTitle": "External attack-surface alert", "facts": facts,
                          "text": a.get("detail", ""), "markdown": True}]}
    return _post(url, card)


def _splunk(url, token, a, s):
    url = url.rstrip("/")
    if not url.endswith("/services/collector") and "/services/collector" not in url:
        url += "/services/collector/event"
    event = {"event": {"source_type": "easm:alert", **a}, "sourcetype": s.get("splunk_sourcetype") or "easm:alert",
             "source": "external-asm", "index": s.get("splunk_index") or "main"}
    return _post(url, event, headers={"Authorization": f"Splunk {token}"}, verify=s.get("splunk_verify") == "1")


def dispatch(kind, severity, ip, port, title, detail, at=None):
    """Send one alert to every enabled channel. Returns {channel: (ok, detail)} (also useful for tests)."""
    s = db.get_settings()
    a = {"kind": kind, "severity": severity, "ip": ip, "port": port, "title": title, "detail": detail, "at": at or db.iso()}
    out = {}
    if s.get("webhook_url"):
        out["webhook"] = _generic(s["webhook_url"], a)
    if s.get("notify_teams") == "1" and s.get("teams_webhook_url"):
        out["teams"] = _teams(s["teams_webhook_url"], a)
    if s.get("notify_splunk") == "1" and s.get("splunk_hec_url") and s.get("splunk_hec_token"):
        out["splunk"] = _splunk(s["splunk_hec_url"], s["splunk_hec_token"], a, s)
    return out


def test(channel, s=None):
    """Send a single sample alert to one channel. Returns (ok, detail)."""
    s = s or db.get_settings()
    a = {"kind": "test", "severity": "medium", "ip": "203.0.113.10", "port": 443,
         "title": "EASM test alert", "detail": "If you can see this, the channel is wired correctly.", "at": db.iso()}
    if channel == "webhook":
        if not s.get("webhook_url"):
            return False, "No webhook URL set"
        return _generic(s["webhook_url"], a)
    if channel == "teams":
        if not s.get("teams_webhook_url"):
            return False, "No Teams webhook URL set"
        return _teams(s["teams_webhook_url"], a)
    if channel == "splunk":
        if not (s.get("splunk_hec_url") and s.get("splunk_hec_token")):
            return False, "Splunk HEC URL and token are required"
        return _splunk(s["splunk_hec_url"], s["splunk_hec_token"], a, s)
    return False, "Unknown channel"
