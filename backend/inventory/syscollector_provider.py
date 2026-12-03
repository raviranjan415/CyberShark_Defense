"""
Syscollector-Backed Live Endpoint Inventory Provider for CyberShark Defense.
Fetches real OS, hardware (CPU/RAM), installed packages, listening ports,
running processes, network interfaces/addresses, and OS hotfixes via `wazuh_client`.
Zero mock fallbacks; reports explicit connectivity diagnostics if engine is unreachable.
"""

import asyncio
from typing import Any, Dict, List, Optional

from backend.infrastructure.wazuh_client import WazuhAPIError, WazuhClient, wazuh_client
from backend.inventory.base import InventoryProvider, sanitize_engine_brand


def _extract_items(resp: Any) -> List[Dict[str, Any]]:
    if not isinstance(resp, dict):
        return []
    data = resp.get("data")
    if isinstance(data, dict) and isinstance(data.get("affected_items"), list):
        return data["affected_items"]
    return []


class SyscollectorInventoryProvider(InventoryProvider):
    """Default core inventory provider backed by live CyberShark Engine telemetry."""

    module_id = "core-endpoint-hygiene"
    display_name = "Endpoint System & Hygiene Inventory"
    description = (
        "Live OS profile, CPU/RAM hardware specs, installed software packages, "
        "listening ports, running processes, network interfaces/addresses, and Windows hotfixes."
    )
    version = "1.0.0"
    capabilities = (
        "os",
        "hardware",
        "packages",
        "ports",
        "processes",
        "netiface",
        "netaddr",
        "hotfixes",
    )

    def __init__(self, client: Optional[WazuhClient] = None):
        self._client = client or wazuh_client

    async def collect_agent_inventory(self, agent_id: str) -> Dict[str, Any]:
        clean_id = (agent_id or "").strip()
        if not clean_id:
            return {
                "moduleId": self.module_id,
                "engine_connected": False,
                "engine_error": "Agent ID is required to collect live endpoint inventory.",
                "os": None,
                "hardware": None,
                "packages": [],
                "ports": [],
                "processes": [],
                "netiface": [],
                "netaddr": [],
                "hotfixes": [],
            }

        results = await asyncio.gather(
            self._client.get_agent_os(clean_id),
            self._client.get_agent_hardware(clean_id),
            self._client.get_agent_packages(clean_id, limit=500),
            self._client.get_agent_ports(clean_id, limit=500),
            self._client.get_agent_processes(clean_id, limit=500),
            self._client.get_agent_netiface(clean_id),
            self._client.get_agent_netaddr(clean_id),
            self._client.get_agent_hotfixes(clean_id, limit=500),
            return_exceptions=True,
        )

        keys = ("os", "hardware", "packages", "ports", "processes", "netiface", "netaddr", "hotfixes")
        errors: List[str] = []
        parsed: Dict[str, List[Dict[str, Any]]] = {}

        for key, res in zip(keys, results):
            if isinstance(res, Exception):
                errors.append(f"{key}: {sanitize_engine_brand(res)}")
                parsed[key] = []
            else:
                parsed[key] = _extract_items(res)

        all_failed = len(errors) == len(keys)
        os_info = parsed["os"][0] if parsed["os"] else None
        hw_info = parsed["hardware"][0] if parsed["hardware"] else None

        if os_info and isinstance(os_info, dict) and os_info.get("architecture"):
            os_info = {**os_info}

        ports = parsed["ports"]
        open_ports_nums = []
        for p in ports:
            local = p.get("local") if isinstance(p.get("local"), dict) else {}
            port_val = local.get("port") or p.get("port")
            if port_val is not None:
                try:
                    open_ports_nums.append(int(port_val))
                except (TypeError, ValueError):
                    pass

        high_risk_ports = {21, 23, 445, 3389, 5900, 6379, 9200}
        exposed_risk_ports = sorted({p for p in open_ports_nums if p in high_risk_ports})

        return {
            "moduleId": self.module_id,
            "displayName": self.display_name,
            "agentId": clean_id,
            "engine_connected": not all_failed,
            "engine_error": errors[0] if all_failed else ("; ".join(errors) if errors else None),
            "os": os_info,
            "hardware": hw_info,
            "packages": parsed["packages"],
            "ports": ports,
            "processes": parsed["processes"],
            "netiface": parsed["netiface"],
            "netaddr": parsed["netaddr"],
            "hotfixes": parsed["hotfixes"],
            "summary": {
                "packagesCount": len(parsed["packages"]),
                "portsCount": len(ports),
                "processesCount": len(parsed["processes"]),
                "netifaceCount": len(parsed["netiface"]),
                "netaddrCount": len(parsed["netaddr"]),
                "hotfixesCount": len(parsed["hotfixes"]),
                "exposedRiskPorts": exposed_risk_ports,
            },
        }
