"""Connector hub: one aggregated status feed for every connector, plus config + live tests for the API-only
sources that don't have their own module yet (ServiceNow CMDB, Tenable). The MCP and other connectors keep
their existing endpoints; this module just gives the single Connectors page one place to read overall state."""
import requests
from fastapi import APIRouter, Body, HTTPException

from . import config, db, falconmcp, splunkmcp

router = APIRouter()


def _overview():
    s = db.get_settings()
    demo = config.DEMO
    # CrowdStrike Falcon API (sync)
    cs_ok = bool(s.get("falcon_client_id") and s.get("falcon_client_secret")) or demo
    # Falcon MCP + Splunk MCP live state (cheap: reads cached STATE, no network)
    try:
        fm = falconmcp.status()
    except Exception:  # noqa: BLE001
        fm = {"running": False, "mode": s.get("mcp_mode") or "managed"}
    try:
        sm = splunkmcp.status()
    except Exception:  # noqa: BLE001
        sm = {"connected": False, "mode": s.get("splunk_mcp_mode") or "off"}
    return {
        "crowdstrike": {"configured": cs_ok, "connected": cs_ok, "detail": "Sample data" if demo else "API client saved" if cs_ok else "Not configured"},
        "falcon_mcp": {"configured": fm.get("mode") != "off", "connected": bool(fm.get("running")), "mode": fm.get("mode"),
                       "detail": "Connected" if fm.get("running") else ("Off" if fm.get("mode") == "off" else "Not connected")},
        "splunk": {"configured": bool(s.get("splunk_url")) or demo, "connected": bool(s.get("splunk_url")) or demo,
                   "detail": "Sample data" if demo else "Configured" if s.get("splunk_url") else "Not connected"},
        "splunk_mcp": {"configured": sm.get("mode") != "off", "connected": bool(sm.get("connected")), "mode": sm.get("mode"),
                       "detail": "Connected" if sm.get("connected") else ("Off" if sm.get("mode") == "off" else "Not connected")},
        "servicenow": {"configured": bool(s.get("servicenow_url") and s.get("servicenow_user")), "connected": False,
                       "detail": "Configured" if s.get("servicenow_url") else "Not configured",
                       "url": s.get("servicenow_url") or "", "table": s.get("servicenow_table") or "cmdb_ci_server",
                       "user": s.get("servicenow_user") or "", "token_set": bool(s.get("servicenow_token"))},
        "tenable": {"configured": bool(s.get("tenable_url") and s.get("tenable_access_key")), "connected": False,
                    "detail": "Configured" if s.get("tenable_url") else "Not configured",
                    "url": s.get("tenable_url") or "", "verify_ssl": (s.get("tenable_verify_ssl") or "1") != "0",
                    "access_key_set": bool(s.get("tenable_access_key")), "secret_key_set": bool(s.get("tenable_secret_key"))},
        "satellite": {"configured": bool(s.get("satellite_url")), "connected": bool(s.get("satellite_url")),
                      "detail": "Configured" if s.get("satellite_url") else "Not connected"},
        "virustotal": {"configured": bool(s.get("virustotal_api_key")) or demo, "connected": bool(s.get("virustotal_api_key")) or demo,
                       "detail": "Sample data" if demo else "Key saved" if s.get("virustotal_api_key") else "No key"},
        "seceon": {"configured": bool(s.get("seceon_webhook_token")), "connected": False,
                   "detail": "Webhook ready" if s.get("seceon_webhook_token") else "Not configured"},
        "demo": demo,
    }


@router.get("/api/connectors/overview")
def connectors_overview():
    return _overview()


@router.put("/api/connectors/servicenow")
def servicenow_config(data: dict = Body(...)):
    """{url, table, user, token}. Stored like other secrets; the token is never sent back."""
    vals = {}
    if "url" in data:
        vals["servicenow_url"] = str(data.get("url") or "").strip().rstrip("/")
    if "table" in data:
        vals["servicenow_table"] = str(data.get("table") or "cmdb_ci_server").strip()
    if "user" in data:
        vals["servicenow_user"] = str(data.get("user") or "").strip()
    if data.get("token"):
        vals["servicenow_token"] = str(data["token"]).strip()
    db.set_settings(vals)
    return _overview()["servicenow"]


@router.post("/api/connectors/servicenow/test")
def servicenow_test():
    s = db.get_settings()
    url, user, token, table = s.get("servicenow_url"), s.get("servicenow_user"), s.get("servicenow_token"), s.get("servicenow_table") or "cmdb_ci_server"
    if not (url and user and token):
        return {"ok": False, "detail": "Enter the instance URL, user and password/token first"}
    try:
        r = requests.get(f"{url}/api/now/table/{table}", params={"sysparm_limit": 1}, auth=(user, token),
                         headers={"Accept": "application/json"}, timeout=20)
        if r.status_code == 200:
            n = len(r.json().get("result", []))
            return {"ok": True, "detail": f"Connected to {table} ({n} record read)"}
        return {"ok": False, "detail": f"ServiceNow returned HTTP {r.status_code}: {r.text[:160]}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": f"Could not reach ServiceNow: {str(e)[:200]}"}


@router.put("/api/connectors/tenable")
def tenable_config(data: dict = Body(...)):
    """{url, access_key, secret_key, verify_ssl}. Keys stored like other secrets; never sent back."""
    vals = {}
    if "url" in data:
        vals["tenable_url"] = str(data.get("url") or "").strip().rstrip("/")
    if data.get("access_key"):
        vals["tenable_access_key"] = str(data["access_key"]).strip()
    if data.get("secret_key"):
        vals["tenable_secret_key"] = str(data["secret_key"]).strip()
    if "verify_ssl" in data:
        vals["tenable_verify_ssl"] = "1" if data["verify_ssl"] else "0"
    db.set_settings(vals)
    return _overview()["tenable"]


@router.post("/api/connectors/tenable/test")
def tenable_test():
    s = db.get_settings()
    url, ak, sk = s.get("tenable_url"), s.get("tenable_access_key"), s.get("tenable_secret_key")
    verify = (s.get("tenable_verify_ssl") or "1") != "0"
    if not (url and ak and sk):
        return {"ok": False, "detail": "Enter the Tenable URL, access key and secret key first"}
    try:
        r = requests.get(f"{url}/server/properties", headers={"X-ApiKeys": f"accessKey={ak};secretKey={sk}", "Accept": "application/json"},
                         timeout=20, verify=verify)
        if r.status_code == 200:
            v = r.json().get("server_version") or r.json().get("version") or ""
            return {"ok": True, "detail": f"Connected to Tenable {v}".strip()}
        return {"ok": False, "detail": f"Tenable returned HTTP {r.status_code}: {r.text[:160]}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": f"Could not reach Tenable: {str(e)[:200]}"}
