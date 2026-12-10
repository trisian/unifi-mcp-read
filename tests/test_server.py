"""Offline unit tests for Unifi MCP Read. HTTP is mocked with httpx.MockTransport; dummy keys only."""
import os, sys, json, asyncio
os.environ["UNIFI_API_KEY"] = "DUMMY-unifi-key-0000-TEST"
os.environ["MCP_API_KEY"] = "DUMMY-bearer-1111-TEST"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import httpx, pytest
import server as S
from fastmcp import Client

calls = []
state = {}

HOSTS = [{"id": "H1", "type": "console", "ipAddress": "1.2.3.4", "isBlocked": False, "owner": True,
          "reportedState": {"name": "Carico FTL GW", "state": "connected", "hardware": {"shortname": "UDMPRO"}, "version": "4.1",
                            "wans": [{"type": "WAN", "ipv4": "1.2.3.4", "password": "pppoe-secret"}]},
          "userData": {"email": "x@y", "apiKey": "leak-me"}},
         {"id": "H2", "type": "console", "reportedState": {"name": "AF_FarmB", "state": "connected"}}]
SITES = [{"siteId": "S1", "hostId": "H1", "meta": {"desc": "Carico FTL", "name": "emg"}, "statistics": {"counts": {"totalDevice": 3, "offlineDevice": 1}}},
         {"siteId": "S2", "hostId": "H2", "meta": {"desc": "Default", "name": "default"}, "statistics": {}}]
DEVS = [{"hostId": "H1", "hostName": "Carico FTL GW", "devices": [{"id": "D1", "name": "sw1", "status": "online", "mac": "AA"}, {"id": "D2", "name": "ap1", "status": "offline"}]},
        {"hostId": "H2", "hostName": "AF_FarmB", "devices": [{"id": "D3", "name": "gw", "status": "online"}]}]


def handler(req: httpx.Request):
    calls.append(req)
    p = req.url.path
    mode = state.get(p)
    if mode == "redirect":
        return httpx.Response(302, headers={"location": "https://evil/"})
    if mode == "html":
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>x</html>")
    if mode == "text":
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="hello")
    if mode == "429once":
        state[p] = None
        return httpx.Response(429, headers={"retry-after": "3"}, json={"message": "slow"})
    if mode == "401":
        return httpx.Response(401, json={"message": "unauthorized"})
    if p == "/v1/hosts":
        tok = req.url.params.get("nextToken")
        if not tok:
            return httpx.Response(200, json={"data": HOSTS[:1], "nextToken": "PAGE2"})
        return httpx.Response(200, json={"data": HOSTS[1:]})
    if p == "/v1/hosts/H1":
        return httpx.Response(200, json={"data": HOSTS[0]})
    if p == "/v1/sites":
        return httpx.Response(200, json={"data": SITES})
    if p == "/v1/devices":
        ids = req.url.params.get_list("hostIds[]")
        return httpx.Response(200, json={"data": [g for g in DEVS if not ids or g["hostId"] in ids]})
    if p.startswith("/v1/isp-metrics/"):
        return httpx.Response(200, json={"data": [{"siteId": "S1", "hostId": "H1", "periods": [
            {"metricTime": "t1", "data": {"wan": {"avgLatency": 10, "maxLatency": 20, "packetLoss": 0, "uptime": 100, "downtime": 0, "ispName": "Comcast"}}},
            {"metricTime": "t2", "data": {"wan": {"avgLatency": 30, "maxLatency": 50, "packetLoss": 1, "uptime": 90, "downtime": 5, "ispName": "Comcast"}}}]}]})
    if p == "/v1/sd-wan-configs":
        return httpx.Response(200, json={"data": [{"id": "c1", "token": "tok-secret", "big": "x" * 50000}]})
    return httpx.Response(404, json={"message": "not found"})


sleeps = []
async def fake_sleep(s):
    sleeps.append(s)

S._transport = httpx.MockTransport(handler)
S._sleep = fake_sleep


def call(name, args=None):
    async def go():
        async with Client(S.mcp) as c:
            return await c.call_tool(name, args or {}, raise_on_error=False)
    return asyncio.run(go())


def data(r):
    return json.loads(r.content[0].text)


def setup_function(_):
    calls.clear(); state.clear(); sleeps.clear()


def test_tools_list():
    async def go():
        async with Client(S.mcp) as c:
            return sorted(t.name for t in await c.list_tools())
    assert asyncio.run(go()) == sorted(["list_hosts", "get_host", "list_sites", "list_devices", "list_isp_metrics", "debug_config", "unifi_get"])


def test_only_get_and_key_header():
    call("list_hosts"); call("list_sites"); call("list_devices"); call("list_isp_metrics")
    assert calls and all(c.method == "GET" for c in calls)
    assert all(c.headers["x-api-key"] == os.environ["UNIFI_API_KEY"] for c in calls)


def test_non_get_refused_in_client():
    for m in ("POST", "PUT", "PATCH", "DELETE", "get", "HEAD"):
        with pytest.raises(S.UnifiError):
            asyncio.run(S._unifi_request(m, "/v1/hosts"))
    assert not calls


def test_list_hosts_pagination_and_redaction():
    r = call("list_hosts"); d = data(r)
    assert not r.is_error and d["total"] == 2 and d["pagination_complete"]
    assert [h["name"] for h in d["hosts"]] == ["Carico FTL GW", "AF_FarmB"]
    assert "leak-me" not in r.content[0].text and "x@y" not in r.content[0].text


def test_get_host_full_redacts():
    r = call("get_host", {"host_id": "H1", "full": True}); t = r.content[0].text
    assert not r.is_error and "pppoe-secret" not in t and "leak-me" not in t and "[REDACTED]" in t
    r2 = call("get_host", {"host_id": "../etc"}); assert r2.is_error


def test_sites_with_host_names_and_filter():
    d = data(call("list_sites", {"name_contains": "carico"}))
    assert d["total"] == 1 and d["sites"][0]["name"] == "Carico FTL" and d["sites"][0]["host_name"] == "Carico FTL GW"


def test_devices_filters():
    d = data(call("list_devices"))
    assert d["total"] == 3 and d["by_status"] == {"online": 2, "offline": 1}
    d = data(call("list_devices", {"host_name": "farmb"}))
    assert d["total"] == 1 and any(c.url.params.get_list("hostIds[]") == ["H2"] for c in calls)
    d = data(call("list_devices", {"site_id": "S1", "status": "offline"}))
    assert d["total"] == 1 and d["devices"][0]["name"] == "ap1"
    assert call("list_devices", {"host_name": "nope"}).is_error


def test_isp_metrics_summary_and_validation():
    d = data(call("list_isp_metrics"))
    m = d["metrics"][0]
    assert d["query"] == {"duration": "7d"} and m["avg_latency_ms"] == 20 and m["max_latency_ms"] == 50 and m["min_uptime_pct"] == 90
    assert m["site_name"] == "Carico FTL" and m["isp"] == "Comcast"
    assert call("list_isp_metrics", {"interval": "5m", "duration": "7d"}).is_error
    assert call("list_isp_metrics", {"interval": "10m"}).is_error


def test_unifi_get_path_rules():
    bad = ["https://api.ui.com/v1/hosts", "//evil/v1", "/v2/hosts", "/v1/../x", "/v1//hosts", "/v1/hosts?x=1",
           "/v1/%2e%2e/x", "/v1/connector/consoles/a/proxy/network", "v1/hosts", "/v1/a\\b"]
    for p in bad:
        r = call("unifi_get", {"path": p}); assert r.is_error, p
    assert not calls


def test_unifi_get_caps_and_redacts():
    r = call("unifi_get", {"path": "/v1/sd-wan-configs"}); t = r.content[0].text; d = data(r)
    assert not r.is_error and d["truncated"] and "tok-secret" not in t and len(t) < 30000
    r = call("unifi_get", {"path": "/v1/sd-wan-configs", "max_chars": 10**9}); assert len(r.content[0].text) < 200000


def test_errors_3xx_html_nonjson_401():
    for mode in ("redirect", "html", "text", "401"):
        state.clear(); state["/v1/hosts"] = mode
        r = call("list_hosts"); assert r.is_error, mode
        assert os.environ["UNIFI_API_KEY"] not in r.content[0].text


def test_429_backoff_honours_retry_after():
    state["/v1/sites"] = "429once"
    r = call("list_sites"); assert not r.is_error and 3.0 in sleeps


def test_debug_config_no_secrets():
    r = call("debug_config"); t = r.content[0].text; d = data(r)
    assert d["unifi_api_key_set"] is True and d["mcp_bearer_auth_set"] is True
    assert os.environ["UNIFI_API_KEY"] not in t and os.environ["MCP_API_KEY"] not in t


def test_asgi_auth():
    from starlette.testclient import TestClient
    import asgi
    with TestClient(asgi.app) as c:
        assert c.get("/healthz").status_code == 200
        assert c.post("/mcp", json={}).status_code == 401
        assert c.post("/mcp", json={}, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert c.post("/mcp", json={}, headers={"Authorization": "Basic x"}).status_code == 401
        r = c.post("/mcp", headers={"Authorization": "Bearer " + os.environ["MCP_API_KEY"], "Accept": "application/json, text/event-stream"},
                   json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
        assert r.status_code == 200
