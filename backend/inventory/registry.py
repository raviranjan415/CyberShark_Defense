"""
Pluggable Inventory Module Registry for CyberShark Defense.
Supports dynamic registration and execution of built-in and custom proprietary inventory providers.
"""

from typing import Any, Dict, List, Optional

from backend.inventory.base import InventoryProvider, sanitize_engine_brand
from backend.inventory.syscollector_provider import SyscollectorInventoryProvider


class InventoryRegistry:
    """Thread/async-safe registry holding pluggable InventoryProvider instances."""

    def __init__(self):
        self._providers: Dict[str, InventoryProvider] = {}

    def register(self, provider: InventoryProvider) -> None:
        if not getattr(provider, "module_id", None):
            raise ValueError("InventoryProvider must define a non-empty module_id")
        self._providers[provider.module_id] = provider

    def unregister(self, module_id: str) -> bool:
        return self._providers.pop(module_id, None) is not None

    def get(self, module_id: str) -> Optional[InventoryProvider]:
        return self._providers.get(module_id)

    def list_providers(self) -> List[InventoryProvider]:
        return list(self._providers.values())

    def list_descriptors(self) -> List[Dict[str, Any]]:
        return [p.descriptor() for p in self._providers.values()]

    async def collect_all(self, agent_id: str) -> Dict[str, Any]:
        """Execute all registered providers for a given agent ID without crashing on single-provider failure."""
        modules_output: Dict[str, Dict[str, Any]] = {}
        for module_id, provider in self._providers.items():
            try:
                modules_output[module_id] = await provider.collect_agent_inventory(agent_id)
            except Exception as exc:
                modules_output[module_id] = {
                    "moduleId": module_id,
                    "displayName": provider.display_name,
                    "engine_connected": False,
                    "engine_error": sanitize_engine_brand(exc),
                }
        return modules_output


inventory_registry = InventoryRegistry()
inventory_registry.register(SyscollectorInventoryProvider())
