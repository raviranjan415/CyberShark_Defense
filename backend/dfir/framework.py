"""
CyberShark Defense AI — Modular DFIR Integration Framework
Defines standard forensic adapter contracts, capabilities discovery, and execution life cycle.
"""

from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
import datetime

@dataclass
class AdapterMetadata:
    identifier: str
    name: str
    version: str
    license_info: str
    supported_os: List[str]
    supported_artefacts: List[str]
    required_permissions: List[str]
    input_schema: Dict[str, Any]
    output_schema: Dict[str, Any]
    resource_requirements: Dict[str, Any]
    security_restrictions: List[str]
    test_status: str  # "VERIFIED", "PENDING_VERIFICATION", "UNAVAILABLE"

class ForensicAdapter(ABC):
    """
    Standardized Abstract Base Class for Forensic Integration Adapters.
    Every forensic tool/engine adheres to this 10-method contract.
    """

    @property
    @abstractmethod
    def metadata(self) -> AdapterMetadata:
        """Returns the full metadata specification of the adapter."""
        pass

    @abstractmethod
    def discover_capabilities(self) -> Dict[str, Any]:
        """Discovers and returns live operational capabilities and plugin configurations."""
        pass

    @abstractmethod
    def validate_configuration(self, config: Dict[str, Any]) -> bool:
        """Validates tool parameters, paths, and required system configurations."""
        pass

    @abstractmethod
    def validate_permissions(self, user_role: str, target_scope: str) -> bool:
        """Enforces customer-authorized target scope and required analyst privileges."""
        pass

    @abstractmethod
    def submit_job(self, job_id: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Submits an asynchronous forensic job for execution."""
        pass

    @abstractmethod
    def get_job_status(self, job_id: str) -> Dict[str, Any]:
        """Retrieves real-time execution status and progress (0-100%)."""
        pass

    @abstractmethod
    def cancel_job(self, job_id: str) -> bool:
        """Safely terminates in-flight forensic analysis without evidence corruption."""
        pass

    @abstractmethod
    def collect_results(self, job_id: str) -> Dict[str, Any]:
        """Collects structured analysis results, extracted artefacts, and findings."""
        pass

    @abstractmethod
    def validate_results(self, results: Dict[str, Any]) -> bool:
        """Validates output integrity, schema compliance, and cryptographic checksums."""
        pass

    @abstractmethod
    def export_report(self, job_id: str) -> Dict[str, Any]:
        """Exports a standardized forensic report summary."""
        pass

    @abstractmethod
    def health_check(self) -> Dict[str, Any]:
        """Performs live health check on tool binary/runtime."""
        pass

class AdapterRegistry:
    """
    Central registry for all active, verified forensic adapters.
    Never reports an adapter as available until its dependencies and configuration are verified.
    """
    _adapters: Dict[str, ForensicAdapter] = {}

    @classmethod
    def register(cls, adapter: ForensicAdapter):
        health = adapter.health_check()
        if health.get("status") == "HEALTHY":
            cls._adapters[adapter.metadata.identifier] = adapter
            print(f"[AdapterRegistry] Registered verified adapter: {adapter.metadata.name} ({adapter.metadata.identifier})")
        else:
            print(f"[AdapterRegistry] Skipping unverified adapter: {adapter.metadata.identifier} (Health: {health})")

    @classmethod
    def get(cls, identifier: str) -> Optional[ForensicAdapter]:
        return cls._adapters.get(identifier)

    @classmethod
    def list_all(cls) -> List[Dict[str, Any]]:
        out = []
        for a in cls._adapters.values():
            m = a.metadata
            out.append({
                "identifier": m.identifier,
                "adapterId": m.identifier,
                "name": m.name,
                "version": m.version,
                "licenseInfo": m.license_info,
                "supportedOS": m.supported_os,
                "supportedArtefacts": m.supported_artefacts,
                "requiredPermissions": m.required_permissions,
                "resourceRequirements": m.resource_requirements,
                "securityRestrictions": m.security_restrictions,
                "testStatus": m.test_status,
                "health": a.health_check(),
            })
        return out
