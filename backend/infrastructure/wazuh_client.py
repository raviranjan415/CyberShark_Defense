"""
Canonical Async Wazuh Manager REST API Client (:55000).
Provides JWT authentication, TTL response caching, silent 401 token refresh,
bounded transient retries, and typed methods across all Wazuh Manager modules.
"""

import asyncio
import logging
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx

from backend.config import settings

logger = logging.getLogger("cybershark.wazuh_client")


class WazuhAPIError(Exception):
    """Raised when Wazuh Manager REST API returns an error or cannot be reached."""

    def __init__(self, message: str, status_code: Optional[int] = None, payload: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.detail = message
        self.payload = payload


class WazuhClient:
    """Async HTTPX client for Wazuh Manager API v4.x (:55000)."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: Optional[bool] = None,
        timeout: float = 15.0,
        max_retries: int = 2,
        token_ttl_seconds: float = 840.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self._explicit_base_url = base_url
        self._explicit_username = username
        self._explicit_password = password
        self._explicit_verify_ssl = verify_ssl
        self.timeout = timeout
        self.max_retries = max_retries
        self.token_ttl_seconds = token_ttl_seconds
        self._transport = transport

        self._client: Optional[httpx.AsyncClient] = None
        self._token: Optional[str] = None
        self._token_expires_at: float = 0.0
        self._auth_lock: Optional[asyncio.Lock] = None
        self._cache: Dict[str, Tuple[float, Any]] = {}

    @property
    def base_url(self) -> str:
        raw = self._explicit_base_url if self._explicit_base_url is not None else settings.WAZUH_API_URL
        return (raw or "https://127.0.0.1:55000").strip().rstrip("/")

    @property
    def username(self) -> str:
        return self._explicit_username if self._explicit_username is not None else settings.WAZUH_API_USER

    @property
    def password(self) -> str:
        return self._explicit_password if self._explicit_password is not None else settings.WAZUH_API_PASSWORD

    @property
    def verify_ssl(self) -> bool:
        return self._explicit_verify_ssl if self._explicit_verify_ssl is not None else settings.WAZUH_VERIFY_SSL

    def _get_auth_lock(self) -> asyncio.Lock:
        if self._auth_lock is None:
            self._auth_lock = asyncio.Lock()
        return self._auth_lock

    async def _get_http_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                verify=self.verify_ssl,
                timeout=self.timeout,
                transport=self._transport,
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    def invalidate_cache(self, prefix: Optional[str] = None) -> None:
        if prefix is None:
            self._cache.clear()
        else:
            for k in [key for key in self._cache if key.startswith(prefix)]:
                del self._cache[k]

    async def authenticate(self, force: bool = False) -> str:
        """Obtain or return cached JWT bearer token from POST /security/user/authenticate."""
        now = time.monotonic()
        if not force and self._token and now < self._token_expires_at:
            return self._token

        lock = self._get_auth_lock()
        async with lock:
            now = time.monotonic()
            if not force and self._token and now < self._token_expires_at:
                return self._token

            if not self.username or not self.password:
                raise WazuhAPIError(
                    "Wazuh Manager API credentials (WAZUH_API_USER / WAZUH_API_PASSWORD) are not configured.",
                    status_code=401,
                )

            http = await self._get_http_client()
            try:
                resp = await http.post(
                    "/security/user/authenticate",
                    auth=(self.username, self.password),
                )
            except httpx.HTTPError as exc:
                raise WazuhAPIError(f"Failed connecting to Wazuh Manager API at {self.base_url}: {exc}") from exc

            if resp.status_code >= 400:
                raise WazuhAPIError(
                    f"Wazuh API authentication failed (HTTP {resp.status_code}): {resp.text}",
                    status_code=resp.status_code,
                )

            token: Optional[str] = None
            ctype = resp.headers.get("content-type", "")
            if "application/json" in ctype or resp.text.strip().startswith("{"):
                body = resp.json()
                token = (body.get("data") or {}).get("token") or body.get("token")
            if not token:
                token = resp.text.strip().strip('"')
            if not token:
                raise WazuhAPIError("Wazuh API authentication returned an empty JWT token.", status_code=502)

            self._token = token
            self._token_expires_at = time.monotonic() + self.token_ttl_seconds
            return token

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Any = None,
        cache_ttl: float = 0.0,
    ) -> Dict[str, Any]:
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}
        cache_key = f"{method.upper()}:{path}:{tuple(sorted(clean_params.items()))}"
        if method.upper() == "GET" and cache_ttl > 0:
            cached = self._cache.get(cache_key)
            if cached and time.monotonic() < cached[0]:
                return cached[1]

        http = await self._get_http_client()
        reauthed = False
        attempt = 0

        while True:
            token = await self.authenticate(force=False)
            headers = {"Authorization": f"Bearer {token}"}
            try:
                resp = await http.request(
                    method.upper(),
                    path,
                    params=clean_params or None,
                    json=json_body,
                    headers=headers,
                )
            except httpx.HTTPError as exc:
                if attempt < self.max_retries:
                    attempt += 1
                    await asyncio.sleep(0.2 * attempt)
                    continue
                raise WazuhAPIError(f"Wazuh API request error ({method} {path}): {exc}") from exc

            if resp.status_code == 401 and not reauthed:
                logger.info("Wazuh JWT returned 401 on %s %s; silently re-authenticating.", method, path)
                self._token = None
                self._token_expires_at = 0.0
                await self.authenticate(force=True)
                reauthed = True
                continue

            if resp.status_code in (502, 503, 504) and attempt < self.max_retries:
                attempt += 1
                await asyncio.sleep(0.2 * attempt)
                continue

            if resp.status_code >= 400:
                detail = resp.text
                payload = None
                try:
                    payload = resp.json()
                    detail = payload.get("detail") or payload.get("message") or payload.get("title") or resp.text
                except Exception:
                    pass
                raise WazuhAPIError(
                    f"Wazuh API HTTP {resp.status_code} on {method} {path}: {detail}",
                    status_code=resp.status_code,
                    payload=payload,
                )

            data = resp.json()
            if isinstance(data, dict) and data.get("error") not in (None, 0):
                err_msg = data.get("message") or str(data.get("data") or data)
                raise WazuhAPIError(f"Wazuh API error code {data.get('error')}: {err_msg}", status_code=400, payload=data)

            if method.upper() == "GET" and cache_ttl > 0:
                self._cache[cache_key] = (time.monotonic() + cache_ttl, data)
            return data

    # ------------------------------------------------------------------
    # Manager Status, Stats, Logs, Cluster & Security Info
    # ------------------------------------------------------------------
    async def get_api_info(self) -> Dict[str, Any]:
        return await self._request("GET", "/", cache_ttl=30.0)

    async def get_manager_info(self) -> Dict[str, Any]:
        return await self._request("GET", "/manager/info", cache_ttl=30.0)

    async def get_manager_status(self) -> Dict[str, Any]:
        return await self._request("GET", "/manager/status")

    async def get_manager_stats(self, date: Optional[str] = None) -> Dict[str, Any]:
        return await self._request("GET", "/manager/stats", params={"date": date})

    async def get_manager_stats_hourly(self) -> Dict[str, Any]:
        return await self._request("GET", "/manager/stats/hourly")

    async def get_manager_stats_remoted(self) -> Dict[str, Any]:
        return await self._request("GET", "/manager/stats/remoted")

    async def get_manager_stats_analysisd(self) -> Dict[str, Any]:
        return await self._request("GET", "/manager/stats/analysisd")

    async def get_manager_logs(
        self,
        limit: int = 100,
        offset: int = 0,
        level: Optional[str] = None,
        category: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            "/manager/logs",
            params={"limit": limit, "offset": offset, "level": level, "category": category},
        )

    async def get_cluster_status(self) -> Dict[str, Any]:
        return await self._request("GET", "/cluster/status", cache_ttl=15.0)

    async def get_security_info(self) -> Dict[str, Any]:
        return await self._request("GET", "/security/config", cache_ttl=30.0)

    async def health_check(self) -> Dict[str, Any]:
        if not self.password:
            return {"enabled": False, "connected": False, "status": "unconfigured", "url": self.base_url}
        try:
            info = await self.get_manager_info()
            status_res = await self.get_manager_status()
            return {
                "enabled": True,
                "connected": True,
                "status": "healthy",
                "url": self.base_url,
                "info": info.get("data", info),
                "daemons": status_res.get("data", status_res),
            }
        except Exception as exc:
            return {
                "enabled": True,
                "connected": False,
                "status": "unreachable",
                "url": self.base_url,
                "error": str(exc),
            }

    # ------------------------------------------------------------------
    # Agents & Groups
    # ------------------------------------------------------------------
    async def list_agents(
        self,
        limit: int = 500,
        offset: int = 0,
        status: Optional[str] = None,
        group: Optional[str] = None,
        q: Optional[str] = None,
        search: Optional[str] = None,
        sort: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            "/agents",
            params={
                "limit": limit,
                "offset": offset,
                "status": status,
                "group": group,
                "q": q,
                "search": search,
                "sort": sort,
            },
        )

    async def get_agent(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("GET", "/agents", params={"agents_list": agent_id})

    async def add_agent(self, name: str, ip: str = "any") -> Dict[str, Any]:
        self.invalidate_cache("GET:/agents")
        return await self._request("POST", "/agents", json_body={"name": name, "ip": ip})

    async def restart_agent(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("PUT", f"/agents/{agent_id}/restart")

    async def restart_all_agents(self) -> Dict[str, Any]:
        return await self._request("PUT", "/agents/restart")

    async def remove_agents(self, agent_ids: List[str], status: str = "all", purge: bool = False) -> Dict[str, Any]:
        self.invalidate_cache("GET:/agents")
        return await self._request(
            "DELETE",
            "/agents",
            params={"agents_list": ",".join(agent_ids), "status": status, "purge": str(purge).lower()},
        )

    async def list_groups(self, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", "/groups", params={"limit": limit, "offset": offset}, cache_ttl=15.0)

    async def get_group_agents(self, group_id: str, limit: int = 500, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", f"/groups/{group_id}/agents", params={"limit": limit, "offset": offset})

    async def assign_agent_to_group(self, agent_id: str, group_id: str, force_single_group: bool = False) -> Dict[str, Any]:
        return await self._request(
            "PUT",
            f"/agents/{agent_id}/group/{group_id}",
            params={"force_single_group": str(force_single_group).lower()},
        )

    async def remove_agent_from_group(self, agent_id: str, group_id: str) -> Dict[str, Any]:
        return await self._request("DELETE", f"/agents/{agent_id}/group/{group_id}")

    # ------------------------------------------------------------------
    # Syscollector (Live Endpoint Inventory)
    # ------------------------------------------------------------------
    async def get_agent_os(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("GET", f"/syscollector/{agent_id}/os")

    async def get_agent_hardware(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("GET", f"/syscollector/{agent_id}/hardware")

    async def get_agent_packages(
        self,
        agent_id: str,
        limit: int = 500,
        offset: int = 0,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            f"/syscollector/{agent_id}/packages",
            params={"limit": limit, "offset": offset, "search": search},
        )

    async def get_agent_ports(self, agent_id: str, limit: int = 500, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", f"/syscollector/{agent_id}/ports", params={"limit": limit, "offset": offset})

    async def get_agent_processes(
        self,
        agent_id: str,
        limit: int = 500,
        offset: int = 0,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            f"/syscollector/{agent_id}/processes",
            params={"limit": limit, "offset": offset, "search": search},
        )

    async def get_agent_netiface(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("GET", f"/syscollector/{agent_id}/netiface")

    async def get_agent_netaddr(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("GET", f"/syscollector/{agent_id}/netaddr")

    async def get_agent_netproto(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("GET", f"/syscollector/{agent_id}/netproto")

    async def get_agent_hotfixes(self, agent_id: str, limit: int = 500, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", f"/syscollector/{agent_id}/hotfixes", params={"limit": limit, "offset": offset})

    # ------------------------------------------------------------------
    # Syscheck (File Integrity Monitoring)
    # ------------------------------------------------------------------
    async def get_syscheck_files(
        self,
        agent_id: str,
        limit: int = 500,
        offset: int = 0,
        search: Optional[str] = None,
        file_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            f"/syscheck/{agent_id}",
            params={"limit": limit, "offset": offset, "search": search, "type": file_type},
        )

    async def run_syscheck_scan(self, agent_ids: Optional[List[str]] = None) -> Dict[str, Any]:
        params = {"agents_list": ",".join(agent_ids)} if agent_ids else None
        return await self._request("PUT", "/syscheck", params=params)

    async def clear_syscheck(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("DELETE", f"/syscheck/{agent_id}")

    # ------------------------------------------------------------------
    # SCA (Security Configuration Assessment)
    # ------------------------------------------------------------------
    async def get_sca_policies(self, agent_id: str) -> Dict[str, Any]:
        return await self._request("GET", f"/sca/{agent_id}")

    async def get_sca_checks(
        self,
        agent_id: str,
        policy_id: str,
        limit: int = 500,
        offset: int = 0,
        result: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            f"/sca/{agent_id}/checks/{policy_id}",
            params={"limit": limit, "offset": offset, "result": result},
        )

    # ------------------------------------------------------------------
    # Rules, Decoders, CDB Lists & Logtest
    # ------------------------------------------------------------------
    async def list_rules(
        self,
        limit: int = 500,
        offset: int = 0,
        search: Optional[str] = None,
        status: Optional[str] = None,
        group: Optional[str] = None,
        level: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            "/rules",
            params={
                "limit": limit,
                "offset": offset,
                "search": search,
                "status": status,
                "group": group,
                "level": level,
                "filename": filename,
            },
            cache_ttl=30.0,
        )

    async def list_decoders(
        self,
        limit: int = 500,
        offset: int = 0,
        search: Optional[str] = None,
        status: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            "/decoders",
            params={"limit": limit, "offset": offset, "search": search, "status": status, "filename": filename},
            cache_ttl=30.0,
        )

    async def list_cdb_lists(self, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", "/lists", params={"limit": limit, "offset": offset}, cache_ttl=15.0)

    async def get_cdb_list_file(self, filename: str) -> Dict[str, Any]:
        return await self._request("GET", f"/lists/files/{filename}")

    async def run_logtest(
        self,
        event: str,
        token: Optional[str] = None,
        log_format: str = "syslog",
        location: str = "stdin",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "event": event,
            "log_format": log_format,
            "location": location,
        }
        if token:
            body["token"] = token
        return await self._request("PUT", "/logtest", json_body=body)

    # ------------------------------------------------------------------
    # MITRE ATT&CK
    # ------------------------------------------------------------------
    async def get_mitre_tactics(self, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", "/mitre/tactics", params={"limit": limit, "offset": offset}, cache_ttl=60.0)

    async def get_mitre_techniques(
        self,
        limit: int = 500,
        offset: int = 0,
        q: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await self._request(
            "GET",
            "/mitre/techniques",
            params={"limit": limit, "offset": offset, "q": q},
            cache_ttl=60.0,
        )

    async def get_mitre_groups(self, limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", "/mitre/groups", params={"limit": limit, "offset": offset}, cache_ttl=60.0)

    async def get_mitre_software(self, limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        return await self._request("GET", "/mitre/software", params={"limit": limit, "offset": offset}, cache_ttl=60.0)

    # ------------------------------------------------------------------
    # Active Response (SOAR Engine Hook)
    # ------------------------------------------------------------------
    async def run_active_response(
        self,
        agent_ids: List[str],
        command: str,
        arguments: Optional[List[str]] = None,
        alert: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "command": command,
            "arguments": arguments or [],
        }
        if alert is not None:
            payload["alert"] = alert
        return await self._request(
            "PUT",
            "/active-response",
            params={"agents_list": ",".join(agent_ids)},
            json_body=payload,
        )


wazuh_client = WazuhClient()
