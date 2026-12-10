"""Unifi MCP Read - read-only UniFi Site Manager (https://api.ui.com) access for Claude.

Auth to UniFi: header X-API-KEY from env UNIFI_API_KEY (Container App secret). Never logged, never returned.
Auth for Claude: static Bearer (env MCP_API_KEY), raw token compared in constant time (see asgi.py).
Safety: GET only (enforced in _unifi_request), paths under /v1/ only, no redirects followed, 3xx/HTML/non-JSON = error,
429 retried with backoff honouring Retry-After, secret-looking fields redacted, compact output by default.
Endpoints confirmed against https://developer.ui.com/site-manager/v1.0.0/openapi.json (Site Manager API v1.0.0).
"""
import asyncio
import json
import logging
import os
import re
import urllib.parse
from typing import Any, Optional

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

VERSION = "1.0.0"
UNIFI_BASE = os.environ.get("UNIFI_BASE_URL", "https://api.ui.com").strip().rstrip("/")
UNIFI_API_KEY = os.environ.get("UNIFI_API_KEY", "").strip()
MCP_API_KEY = os.environ.get("MCP_API_KEY", "").strip()

ALLOWED_METHODS = frozenset({"GET"})
TIMEOUT = float(os.environ.get("UNIFI_TIMEOUT", "30"))
MAX_RETRIES = 4            # attempts on 429 / 502 / 503 / 504
MAX_RETRY_WAIT = 30.0      # seconds, cap for Retry-After
PAGE_SIZE = 100
MAX_PAGES = 50
DEFAULT_MAX_CHARS = 20000
HARD_MAX_CHARS = 150000

log = logging.getLogger("unifi-mcp-read")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

mcp = FastMCP("Unifi MCP Read")

# Test hook: unit tests set this to an httpx.MockTransport.
_transport: Optional[httpx.AsyncBaseTransport] = None
_sleep = asyncio.sleep


class UnifiError(Exception):
    pass


# ---------------------------------------------------------------- redaction
_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|apikey|x-api-key|private[_-]?key|credential|auth(orization)?|"
    r"psk|x_passphrase|wpa|bearer|cookie|session|signature)", re.I)
_SAFE_KEYS = {"nexttoken", "authmethod"}  # pagination cursor is needed by the caller; not a credential


def _scrub_str(s: str) -> str:
    for sec in (UNIFI_API_KEY, MCP_API_KEY):
        if sec and len(sec) >= 8 and sec in s:
            s = s.replace(sec, "[REDACTED]")
    return s


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ks = str(k)
            if ks.lower() not in _SAFE_KEYS and _SECRET_KEY_RE.search(ks) and not isinstance(v, (dict, list, bool)) and v not in (None, ""):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    if isinstance(obj, str):
        return _scrub_str(obj)
    return obj


# ---------------------------------------------------------------- path validation
_ID_RE = re.compile(r"^[A-Za-z0-9:_\-\.]{1,200}$")


def validate_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise UnifiError("path is required")
    p = path.strip()
    low = urllib.parse.unquote(urllib.parse.unquote(p)).lower()
    if "://" in low or low.startswith("http") or low.startswith("//"):
        raise UnifiError("Full URLs are not allowed; pass a path under /v1/")
    if not p.startswith("/v1/"):
        raise UnifiError("Only paths under /v1/ are allowed")
    if ".." in low or "//" in low or "\\" in low:
        raise UnifiError("Path must not contain '..', '//' or backslashes")
    if any(c in p for c in "?#") or any(ord(c) < 33 for c in p):
        raise UnifiError("Pass query parameters via 'query', not in the path; no whitespace/control characters")
    if low.startswith("/v1/connector/"):
        raise UnifiError("/v1/connector/ (console proxy) is blocked: this MCP is Site Manager inventory/health only")
    return p


def _check_id(name: str, v: str) -> str:
    v = (v or "").strip()
    if not _ID_RE.match(v):
        raise UnifiError(f"Invalid {name}")
    return urllib.parse.quote(v, safe=":-_.")


# ---------------------------------------------------------------- HTTP (GET only)
def _err_message(resp: httpx.Response) -> str:
    try:
        j = resp.json()
        msg = j.get("message") or j.get("error") or j.get("code") or ""
        return _scrub_str(str(msg))[:300]
    except Exception:
        return _scrub_str(resp.text[:200])


async def _unifi_request(method: str, path: str, params: Any = None) -> dict:
    """The only function that talks to UniFi. Refuses any method other than GET."""
    if str(method).upper() not in ALLOWED_METHODS or str(method) != "GET":
        raise UnifiError(f"Method {method} refused: this MCP is read-only (GET only)")
    if not UNIFI_API_KEY:
        raise UnifiError("UNIFI_API_KEY is not configured on the server")
    path = validate_path(path)
    headers = {"X-API-KEY": UNIFI_API_KEY, "Accept": "application/json", "User-Agent": f"trisian-unifi-mcp-read/{VERSION}"}
    kw = {"timeout": TIMEOUT, "follow_redirects": False}
    if _transport is not None:
        kw["transport"] = _transport
    async with httpx.AsyncClient(**kw) as client:
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                resp = await client.request("GET", UNIFI_BASE + path, params=params, headers=headers)
            except httpx.HTTPError as e:
                if attempt == MAX_RETRIES:
                    raise UnifiError(f"UniFi request failed: {type(e).__name__}")
                await _sleep(min(2 ** attempt, MAX_RETRY_WAIT))
                continue
            st = resp.status_code
            log.info("GET %s status=%s attempt=%d", path, st, attempt)
            if st in (429, 502, 503, 504) and attempt < MAX_RETRIES:
                wait = None
                ra = resp.headers.get("retry-after")
                if ra:
                    try:
                        wait = float(ra)
                    except ValueError:
                        wait = None
                if wait is None:
                    wait = float(2 ** attempt)
                await _sleep(max(0.0, min(wait, MAX_RETRY_WAIT)))
                continue
            if 300 <= st < 400:
                raise UnifiError(f"UniFi returned redirect {st} for {path}; treated as an error")
            ct = (resp.headers.get("content-type") or "").lower()
            body = resp.text
            if "html" in ct or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
                raise UnifiError(f"UniFi returned HTML (status {st}) for {path}; treated as an error")
            if st == 429:
                raise UnifiError("UniFi rate limit (429) persisted after retries")
            if st < 200 or st >= 300:
                raise UnifiError(f"UniFi error {st} for {path}: {_err_message(resp)}")
            if "json" not in ct:
                raise UnifiError(f"UniFi returned non-JSON content-type '{ct[:60]}' for {path}; treated as an error")
            try:
                data = resp.json()
            except Exception:
                raise UnifiError(f"UniFi returned an unparseable JSON body for {path}")
            if not isinstance(data, dict):
                raise UnifiError(f"Unexpected UniFi response shape for {path}")
            return data
    raise UnifiError("UniFi request failed")


async def _get_all(path: str, params: Optional[list] = None, max_pages: int = MAX_PAGES) -> tuple[list, bool]:
    """Follow nextToken pagination. Returns (items, complete)."""
    items: list = []
    token = None
    for _ in range(max_pages):
        q = list(params or []) + [("pageSize", str(PAGE_SIZE))]
        if token:
            q.append(("nextToken", token))
        data = await _unifi_request("GET", path, q)
        d = data.get("data") or []
        if not isinstance(d, list):
            raise UnifiError(f"Unexpected 'data' shape for {path}")
        items.extend(d)
        token = data.get("nextToken")
        if not token:
            return items, True
    return items, False


async def _guard(coro):
    try:
        return await coro
    except UnifiError as e:
        raise ToolError(str(e))


def _cap(obj: Any, max_chars: int) -> Any:
    max_chars = max(1000, min(int(max_chars or DEFAULT_MAX_CHARS), HARD_MAX_CHARS))
    s = json.dumps(obj, default=str)
    if len(s) <= max_chars:
        return obj
    return {"truncated": True, "original_chars": len(s), "max_chars": max_chars,
            "note": "Response truncated; narrow the query or raise max_chars (hard cap %d)." % HARD_MAX_CHARS,
            "partial_json": s[:max_chars]}


def _limit(items: list, limit: int) -> tuple[list, dict]:
    limit = max(1, min(int(limit or 100), 1000))
    return items[:limit], {"total": len(items), "returned": min(len(items), limit), "truncated": len(items) > limit}


# ---------------------------------------------------------------- summarizers
def _host_summary(h: dict) -> dict:
    rs = h.get("reportedState") or {}
    hw = rs.get("hardware") or {}
    wans = rs.get("wans") or []
    return redact({
        "id": h.get("id"),
        "name": rs.get("name") or rs.get("hostname"),
        "type": h.get("type"),
        "state": rs.get("state"),
        "public_ip": h.get("ipAddress"),
        "model": hw.get("shortname") or hw.get("name"),
        "firmware_version": rs.get("version") or hw.get("firmwareVersion"),
        "firmware_update": (rs.get("firmwareUpdate") or {}).get("latestAvailableVersion") if isinstance(rs.get("firmwareUpdate"), dict) else None,
        "device_state": rs.get("deviceState"),
        "is_blocked": h.get("isBlocked"),
        "owner": h.get("owner"),
        "timezone": rs.get("timezone"),
        "last_connection_state_change": h.get("lastConnectionStateChange"),
        "latest_backup_time": h.get("latestBackupTime") or None,
        "wan_count": len(wans) if isinstance(wans, list) else None,
        "internet_issues_5min": len((rs.get("internetIssues5min") or {}).get("periods") or []) if isinstance(rs.get("internetIssues5min"), dict) else None,
    })


def _wan_summary(w: dict) -> dict:
    return {k: w.get(k) for k in ("type", "interface", "enabled", "plugged", "ipv4", "ipv6", "mac", "port", "isp", "wanUptime") if k in w}


def _site_summary(s: dict, host_names: dict) -> dict:
    meta = s.get("meta") or {}
    stats = s.get("statistics") or {}
    counts = stats.get("counts") or {}
    gw = stats.get("gateway") or {}
    isp = stats.get("ispInfo") or {}
    return redact({
        "site_id": s.get("siteId"),
        "name": meta.get("desc") or meta.get("name"),
        "internal_name": meta.get("name"),
        "host_id": s.get("hostId"),
        "host_name": host_names.get(s.get("hostId")),
        "timezone": meta.get("timezone"),
        "permission": s.get("permission"),
        "counts": {k: counts.get(k) for k in ("totalDevice", "offlineDevice", "offlineGatewayDevice", "offlineWifiDevice",
                                              "offlineWiredDevice", "pendingUpdateDevice", "criticalNotification",
                                              "wifiClient", "wiredClient", "guestClient") if k in counts},
        "gateway": gw.get("shortname"),
        "isp": isp.get("name"),
        "wan_uptime_pct": (stats.get("percentages") or {}).get("wanUptime"),
        "internet_issues": len(stats.get("internetIssues") or []),
    })


def _device_summary(d: dict) -> dict:
    return redact({k: d.get(k) for k in ("id", "name", "model", "shortname", "mac", "ip", "productLine", "status", "version",
                                         "firmwareStatus", "updateAvailable", "isConsole", "isManaged", "startupTime")})


async def _host_names() -> dict:
    hosts, _ = await _get_all("/v1/hosts")
    return {h.get("id"): ((h.get("reportedState") or {}).get("name") or (h.get("reportedState") or {}).get("hostname")) for h in hosts}


def _match(text: Optional[str], needle: Optional[str]) -> bool:
    return not needle or (needle.strip().lower() in (text or "").lower())


# ---------------------------------------------------------------- tools
@mcp.tool()
async def list_hosts(name_contains: Optional[str] = None, limit: int = 100) -> dict:
    """List UniFi hosts (consoles / gateways / self-hosted servers) on the UI.com account: id, name, state, model,
    firmware, public IP, last connection change. GET /v1/hosts (all pages). Optional case-insensitive name filter."""
    async def go():
        hosts, complete = await _get_all("/v1/hosts")
        rows = [_host_summary(h) for h in hosts]
        rows = [r for r in rows if _match(r.get("name"), name_contains)]
        items, meta = _limit(rows, limit)
        return {**meta, "pagination_complete": complete, "hosts": items}
    return await _guard(go())


@mcp.tool()
async def get_host(host_id: str, full: bool = False, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Get one host by id (GET /v1/hosts/{id}). Default: compact summary plus WAN list and controllers.
    full=true returns the redacted raw record, capped at max_chars (hard cap 150000)."""
    async def go():
        hid = _check_id("host_id", host_id)
        data = await _unifi_request("GET", f"/v1/hosts/{hid}")
        h = data.get("data") or {}
        if full:
            return _cap({"host": redact(h)}, max_chars)
        rs = h.get("reportedState") or {}
        out = _host_summary(h)
        out["wans"] = [redact(_wan_summary(w)) for w in (rs.get("wans") or []) if isinstance(w, dict)]
        out["controllers"] = [redact({k: c.get(k) for k in ("name", "type", "state", "status", "version", "isRunning", "updateAvailable") if k in c})
                              for c in (rs.get("controllers") or []) if isinstance(c, dict)]
        return _cap({"host": out}, max_chars)
    return await _guard(go())


@mcp.tool()
async def list_sites(host_id: Optional[str] = None, name_contains: Optional[str] = None, site_id: Optional[str] = None,
                     limit: int = 200) -> dict:
    """List UniFi sites with health counts (devices, offline devices, clients, critical notifications, WAN uptime, ISP).
    GET /v1/sites (all pages). Filters (applied server-side here): host_id, site_id, name_contains.
    The API has no get-site endpoint; use site_id here to fetch one site."""
    async def go():
        sites, complete = await _get_all("/v1/sites")
        names = await _host_names()
        rows = [_site_summary(s, names) for s in sites]
        rows = [r for r in rows if (not host_id or r["host_id"] == host_id.strip()) and (not site_id or r["site_id"] == site_id.strip())
                and (_match(r.get("name"), name_contains) or _match(r.get("host_name"), name_contains) if name_contains else True)]
        items, meta = _limit(rows, limit)
        return {**meta, "pagination_complete": complete, "sites": items}
    return await _guard(go())


@mcp.tool()
async def list_devices(host_ids: Optional[list[str]] = None, host_name: Optional[str] = None, site_id: Optional[str] = None,
                       status: Optional[str] = None, name_contains: Optional[str] = None, limit: int = 200) -> dict:
    """List UniFi devices grouped by host: name, model, MAC, IP, status, firmware. GET /v1/devices (all pages).
    Filters: host_ids (sent to the API as hostIds[]), host_name (resolved to host ids, case-insensitive contains),
    site_id (resolved to its host; the API only filters by host, so all devices of that host are returned),
    status (e.g. online/offline) and name_contains (applied here). limit caps the total devices returned."""
    async def go():
        ids = [i.strip() for i in (host_ids or []) if i and i.strip()]
        notes = []
        if host_name:
            names = await _host_names()
            matched = [h for h, n in names.items() if _match(n, host_name)]
            if not matched:
                raise UnifiError(f"No host name contains '{host_name}'. Hosts: " + "; ".join(sorted(str(n) for n in names.values())))
            ids += matched
        if site_id:
            sites, _ = await _get_all("/v1/sites")
            s = [x for x in sites if x.get("siteId") == site_id.strip()]
            if not s:
                raise UnifiError(f"Site {site_id} not found")
            ids.append(s[0].get("hostId"))
            notes.append("Site Manager API filters devices by host only; all devices of the site's host are returned.")
        for i in ids:
            _check_id("host id", i)
        params = [("hostIds[]", i) for i in dict.fromkeys(ids)]
        groups, complete = await _get_all("/v1/devices", params)
        rows = []
        for g in groups:
            for d in (g.get("devices") or []):
                r = _device_summary(d)
                r["host_id"] = g.get("hostId")
                r["host_name"] = g.get("hostName")
                if status and (r.get("status") or "").lower() != status.strip().lower():
                    continue
                if not _match(r.get("name"), name_contains):
                    continue
                rows.append(r)
        by_status: dict = {}
        for r in rows:
            by_status[r.get("status") or "unknown"] = by_status.get(r.get("status") or "unknown", 0) + 1
        items, meta = _limit(rows, limit)
        return {**meta, "pagination_complete": complete, "host_groups": len(groups), "by_status": by_status,
                "notes": notes, "devices": items}
    return await _guard(go())


@mcp.tool()
async def list_isp_metrics(interval: str = "1h", duration: Optional[str] = None, begin_timestamp: Optional[str] = None,
                           end_timestamp: Optional[str] = None, site_id: Optional[str] = None, host_id: Optional[str] = None,
                           include_periods: bool = False, max_periods: int = 24) -> dict:
    """WAN/ISP health per site from GET /v1/isp-metrics/{interval}. interval '5m' (duration 24h) or '1h' (duration 7d or 30d).
    Use duration OR begin/end RFC3339 timestamps (not both). Default: 1h over 7d.
    Returns a per-site summary (ISP, avg/max latency, avg packet loss, min uptime, total downtime, latest period).
    include_periods=true adds the most recent max_periods periods per site."""
    async def go():
        iv = (interval or "").strip()
        if iv not in ("5m", "1h"):
            raise UnifiError("interval must be '5m' or '1h'")
        q = []
        if duration and (begin_timestamp or end_timestamp):
            raise UnifiError("Use duration OR begin/end timestamps, not both")
        if begin_timestamp or end_timestamp:
            if begin_timestamp:
                q.append(("beginTimestamp", begin_timestamp.strip()))
            if end_timestamp:
                q.append(("endTimestamp", end_timestamp.strip()))
        else:
            dur = (duration or ("24h" if iv == "5m" else "7d")).strip()
            allowed = {"5m": ("24h",), "1h": ("7d", "30d")}[iv]
            if dur not in allowed:
                raise UnifiError(f"duration for interval {iv} must be one of {allowed}")
            q.append(("duration", dur))
        data = await _unifi_request("GET", f"/v1/isp-metrics/{iv}", q)
        rows = data.get("data") or []
        out = []
        for r in rows:
            if site_id and r.get("siteId") != site_id.strip():
                continue
            if host_id and r.get("hostId") != host_id.strip():
                continue
            periods = r.get("periods") or []
            wans = [((p.get("data") or {}).get("wan") or {}) for p in periods]
            def vals(k):
                return [w.get(k) for w in wans if isinstance(w.get(k), (int, float))]
            lat, mlat, loss, up, down = vals("avgLatency"), vals("maxLatency"), vals("packetLoss"), vals("uptime"), vals("downtime")
            last = periods[-1] if periods else {}
            item = {
                "site_id": r.get("siteId"), "host_id": r.get("hostId"), "periods": len(periods),
                "isp": next((w.get("ispName") for w in reversed(wans) if w.get("ispName")), None),
                "avg_latency_ms": round(sum(lat) / len(lat), 1) if lat else None,
                "max_latency_ms": max(mlat) if mlat else None,
                "avg_packet_loss": round(sum(loss) / len(loss), 3) if loss else None,
                "min_uptime_pct": min(up) if up else None,
                "total_downtime": sum(down) if down else None,
                "latest": {"time": last.get("metricTime"), "wan": ((last.get("data") or {}).get("wan"))} if last else None,
            }
            if include_periods:
                n = max(1, min(int(max_periods or 24), 1000))
                item["recent_periods"] = [{"time": p.get("metricTime"), "wan": (p.get("data") or {}).get("wan")} for p in periods[-n:]]
            out.append(redact(item))
        # attach site names
        try:
            sites, _ = await _get_all("/v1/sites")
            sn = {s.get("siteId"): ((s.get("meta") or {}).get("desc") or (s.get("meta") or {}).get("name")) for s in sites}
            hn = await _host_names()
            for o in out:
                o["site_name"] = sn.get(o["site_id"])
                o["host_name"] = hn.get(o["host_id"])
        except UnifiError:
            pass
        return _cap({"interval": iv, "query": dict(q), "sites": len(out), "metrics": out}, HARD_MAX_CHARS if include_periods else DEFAULT_MAX_CHARS * 3)
    return await _guard(go())


@mcp.tool()
async def debug_config() -> dict:
    """Show server configuration without secrets: UniFi base URL, whether the UniFi key and MCP auth are set (booleans only)."""
    return {"server": "Unifi MCP Read", "version": VERSION, "unifi_base_url": UNIFI_BASE,
            "unifi_api_key_set": bool(UNIFI_API_KEY), "mcp_bearer_auth_set": bool(MCP_API_KEY),
            "allowed_methods": sorted(ALLOWED_METHODS), "allowed_paths": "/v1/* except /v1/connector/*",
            "page_size": PAGE_SIZE, "max_pages": MAX_PAGES, "default_max_chars": DEFAULT_MAX_CHARS, "hard_max_chars": HARD_MAX_CHARS}


@mcp.tool()
async def unifi_get(path: str, query: Optional[dict[str, Any]] = None, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
    """Generic read-only GET against the UniFi Site Manager API. path must start with /v1/ (e.g. /v1/sd-wan-configs);
    no full URLs, no '..', no '//', no query string in path (use 'query'; list values repeat the key, e.g. {"hostIds[]": ["a","b"]}).
    /v1/connector/* is blocked. Output is redacted and capped at max_chars (default 20000, hard cap 150000)."""
    async def go():
        p = validate_path(path)
        q = []
        for k, v in (query or {}).items():
            if not isinstance(k, str) or not re.match(r"^[A-Za-z0-9_\-\[\]\.]{1,64}$", k):
                raise UnifiError("Invalid query parameter name")
            for x in (v if isinstance(v, list) else [v]):
                if isinstance(x, (dict, list)):
                    raise UnifiError("Query values must be scalars or lists of scalars")
                q.append((k, "true" if x is True else "false" if x is False else str(x)))
        data = await _unifi_request("GET", p, q or None)
        return _cap({"path": p, "response": redact(data)}, max_chars)
    return await _guard(go())
