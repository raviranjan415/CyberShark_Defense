"""
Abstract Base Class and Brand-Sanitization Utilities for CyberShark Pluggable Inventory Providers.
"""

from abc import ABC, abstractmethod
import re
from typing import Any, Dict, Tuple


def sanitize_engine_brand(text: Any) -> str:
    """Scrub third-party engine branding from user-facing display labels and error diagnostics."""
    if text is None:
        return ""
    s = str(text)
    s = re.sub(r"wazuh_api_user\s*/\s*wazuh_api_password", "CyberShark Engine API credentials", s, flags=re.IGNORECASE)
    s = re.sub(r"\bwazuh_[a-z0-9_]+\b", "CYBERSHARK_ENGINE_SETTING", s, flags=re.IGNORECASE)
    s = re.sub(r"\bwazuh-wui\b", "cybershark-engine", s, flags=re.IGNORECASE)
    s = re.sub(r"wazuh", "CyberShark Engine", s, flags=re.IGNORECASE)
    return s


class InventoryProvider(ABC):
    """Base interface that custom proprietary CyberShark Inventory extensions must implement."""

    module_id: str = "base-inventory"
    display_name: str = "Base Inventory Provider"
    description: str = "Pluggable CyberShark endpoint inventory provider."
    version: str = "1.0.0"
    capabilities: Tuple[str, ...] = ()

    def descriptor(self) -> Dict[str, Any]:
        return {
            "moduleId": self.module_id,
            "displayName": self.display_name,
            "description": self.description,
            "version": self.version,
            "capabilities": list(self.capabilities),
        }

    @abstractmethod
    async def collect_agent_inventory(self, agent_id: str) -> Dict[str, Any]:
        """Collect normalized inventory telemetry for the given enrolled agent/forwarder ID."""
        raise NotImplementedError
