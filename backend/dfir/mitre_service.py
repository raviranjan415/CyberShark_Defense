"""
CyberShark Defense AI — MITRE ATT&CK Knowledge & Mapping Service
Updatable STIX-compliant enterprise ATT&CK framework with grounded evidence mappings and coverage metrics.
"""

import json
import uuid
import datetime
from typing import Dict, List, Any, Optional
from sqlalchemy.orm import Session
from backend.database.models import (
    DetectionRuleModel,
    MITRETechniqueModel,
    MITREMappingModel,
    IncidentModel,
    EvidenceModel,
    AlertModel,
    DetectionAlertModel,
)
from backend.dfir.frameworks_catalog import CATALOG_PROVENANCE

CORE_ATTACK_TECHNIQUES = [
    {
        "id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution.",
        "platforms": ["Windows"],
        "mitigations": ["M1038: Execution Prevention", "M1026: Privileged Account Management"],
        "data_components": ["Process: Process Creation", "Script: Script Execution"],
    },
    {
        "id": "T1055.002",
        "name": "Process Injection: Portable Executable Injection",
        "tactic": "Defense Evasion",
        "description": "Adversaries may inject code into hollowed or running processes to evade process-based defenses.",
        "platforms": ["Windows"],
        "mitigations": ["M1040: Behavior Prevention on Endpoint"],
        "data_components": ["Process: OS API Execution", "Memory: Memory Modification"],
    },
    {
        "id": "T1078.002",
        "name": "Valid Accounts: Domain Accounts",
        "tactic": "Initial Access",
        "description": "Adversaries may obtain and abuse credentials of a domain account to gain initial access.",
        "platforms": ["Windows", "Active Directory"],
        "mitigations": ["M1032: Multi-factor Authentication", "M1027: Password Policies"],
        "data_components": ["Logon Session: Logon Session Creation", "User Account: User Account Authentication"],
    },
    {
        "id": "T1547.001",
        "name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "description": "Adversaries may achieve persistence by adding an autostart program to Windows Registry Run keys.",
        "platforms": ["Windows"],
        "mitigations": ["M1047: Audit", "M1024: Restrict Registry Permissions"],
        "data_components": ["Windows Registry: Windows Registry Key Modification"],
    },
    {
        "id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols (HTTP/HTTPS) to avoid detection.",
        "platforms": ["Windows", "Linux", "macOS"],
        "mitigations": ["M1031: Network Intrusion Prevention", "M1037: Filter Network Traffic"],
        "data_components": ["Network Traffic: Network Traffic Flow", "Network Traffic: Network Connection Creation"],
    },
    {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "description": "Adversaries may systematically guess passwords to acquire valid user credentials.",
        "platforms": ["Windows", "Linux", "Cloud"],
        "mitigations": ["M1036: Account Lockout Policies", "M1032: Multi-factor Authentication"],
        "data_components": ["User Account: User Account Authentication"],
    },
    {
        "id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to dump credentials from the Local Security Authority Subsystem Service (LSASS) process.",
        "platforms": ["Windows"],
        "mitigations": ["M1043: Credential Guard", "M1026: Privileged Account Management"],
        "data_components": ["Process: Process Access", "Process: OS API Execution"],
    },
]

class MITREService:
    @staticmethod
    def initialize_knowledge_base(db: Session, force_reload: bool = False):
        """Seeds or updates the canonical MITRE ATT&CK knowledge base."""
        existing_count = db.query(MITRETechniqueModel).count()
        if existing_count > 0 and not force_reload:
            return

        now = datetime.datetime.now(datetime.timezone.utc)
        for t in CORE_ATTACK_TECHNIQUES:
            model = db.query(MITRETechniqueModel).filter(MITRETechniqueModel.id == t["id"]).first()
            if not model:
                model = MITRETechniqueModel(
                    id=t["id"],
                    name=t["name"],
                    tactic=t["tactic"],
                    description=t["description"],
                    platforms_json=json.dumps(t["platforms"]),
                    mitigations_json=json.dumps(t["mitigations"]),
                    data_components_json=json.dumps(t["data_components"]),
                    version="v15.1",
                    last_imported_at=now,
                )
                db.add(model)
        db.commit()

    @staticmethod
    def map_finding(
        db: Session,
        org_id: str,
        technique_id: str,
        entity_type: str,
        entity_id: str,
        evidence_refs: List[str],
        rationale: str,
        confidence: float = 90.0,
        validated_by: Optional[str] = None,
    ) -> MITREMappingModel:
        """Grounds a security finding to an ATT&CK technique with mandatory evidence references."""
        if not evidence_refs:
            raise ValueError("Evidence reference required to map finding to MITRE ATT&CK. No speculative mappings permitted.")

        mapping_id = f"MAP-{uuid.uuid4().hex[:8].upper()}"
        mapping = MITREMappingModel(
            id=mapping_id,
            org_id=org_id,
            technique_id=technique_id,
            entity_type=entity_type,
            entity_id=entity_id,
            evidence_refs_json=json.dumps(evidence_refs),
            mapping_rationale=rationale,
            confidence=confidence,
            analyst_validation_status="VALIDATED" if validated_by else "PROPOSED",
            validated_by=validated_by,
            created_at=datetime.datetime.now(datetime.timezone.utc),
        )
        db.add(mapping)
        db.commit()
        db.refresh(mapping)
        return mapping

    @staticmethod
    def get_coverage_metrics(db: Session, org_id: str) -> Dict[str, Any]:
        """Calculates defensive coverage separating mapped, tested, available telemetry, and observed detections."""
        techniques = db.query(MITRETechniqueModel).all()
        mappings = db.query(MITREMappingModel).filter(MITREMappingModel.org_id == org_id).all()
        rules = db.query(DetectionRuleModel).filter(DetectionRuleModel.org_id == org_id).all()
        alerts = db.query(AlertModel).filter(AlertModel.org_id == org_id).all()

        mapped_technique_ids = set(m.technique_id for m in mappings)
        for r in rules:
            for m_id in json.loads(r.mitre_techniques or "[]"):
                mapped_technique_ids.add(str(m_id))

        tested_technique_ids = set()
        for r in rules:
            if (r.true_positives or 0) > 0 or (r.false_positives or 0) > 0:
                for m_id in json.loads(r.mitre_techniques or "[]"):
                    tested_technique_ids.add(str(m_id))

        observed_technique_ids = set(a.technique_id for a in alerts if a.technique_id)
        unclassified_alerts = sum(1 for a in alerts if not a.technique_id)

        tactic_coverage: Dict[str, Dict[str, int]] = {}
        for t in techniques:
            if t.tactic not in tactic_coverage:
                tactic_coverage[t.tactic] = {"total": 0, "covered": 0, "tested": 0, "observed": 0}
            tactic_coverage[t.tactic]["total"] += 1
            if t.id in mapped_technique_ids:
                tactic_coverage[t.tactic]["covered"] += 1
            if t.id in tested_technique_ids:
                tactic_coverage[t.tactic]["tested"] += 1
            if t.id in observed_technique_ids:
                tactic_coverage[t.tactic]["observed"] += 1

        visibility_gaps = [
            {"techniqueId": t.id, "name": t.name, "tactic": t.tactic, "status": "NO_EVIDENCE_OBSERVED"}
            for t in techniques if t.id not in mapped_technique_ids
        ]

        from backend.database.models import MITRECatalogSnapshotModel
        active_snap = (
            db.query(MITRECatalogSnapshotModel)
            .filter(MITRECatalogSnapshotModel.is_active.is_(True))
            .order_by(MITRECatalogSnapshotModel.activated_at.desc())
            .first()
        )
        if active_snap:
            CATALOG_PROVENANCE["mitre_attack"]["releaseVersion"] = active_snap.version
            if active_snap.source_url:
                CATALOG_PROVENANCE["mitre_attack"]["sourceUrl"] = active_snap.source_url

        return {
            "totalCatalogTechniques": len(techniques),
            "activelyMappedTechniques": len(mapped_technique_ids & {t.id for t in techniques}),
            "testedTechniques": len(tested_technique_ids & {t.id for t in techniques}),
            "availableTelemetryTechniques": len([t for t in techniques if json.loads(t.data_components_json or "[]")]),
            "observedDetectionsCount": len(observed_technique_ids & {t.id for t in techniques}),
            "unclassifiedFindings": unclassified_alerts,
            "coveragePercentage": round((len(mapped_technique_ids & {t.id for t in techniques}) / len(techniques) * 100) if techniques else 0, 1),
            "tacticBreakdown": tactic_coverage,
            "visibilityGaps": visibility_gaps,
            "frameworkVersion": f"MITRE ATT&CK Enterprise {CATALOG_PROVENANCE['mitre_attack']['releaseVersion']}",
            "provenance": CATALOG_PROVENANCE["mitre_attack"],
        }

mitre_service = MITREService()
