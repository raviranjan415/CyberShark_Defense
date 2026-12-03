"""
CyberShark Defense — Modular Pluggable Inventory Layer (`backend/inventory/`)
Allows custom proprietary endpoint/asset inventory collectors to register
without modifying core CyberShark Engine or Agent protocols.
"""

from backend.inventory.base import InventoryProvider, sanitize_engine_brand
from backend.inventory.registry import InventoryRegistry, inventory_registry
from backend.inventory.syscollector_provider import SyscollectorInventoryProvider

__all__ = [
    "InventoryProvider",
    "InventoryRegistry",
    "SyscollectorInventoryProvider",
    "inventory_registry",
    "sanitize_engine_brand",
]
