from fastapi import APIRouter, HTTPException, status
from typing import List, Dict, Any

router = APIRouter(tags=["Threat Intelligence"])

THREAT_INDICATORS: List[Dict[str, Any]] = [
    {
        "id": "THREAT-001",
        "type": "IP",
        "value": "198.51.100.24",
        "name": "Cobalt Strike TeamServer C2 Node",
        "threatActor": "APT-29 (Cozy Bear)",
        "campaign": "Operation GhostNet 2026",
        "confidence": 98,
        "severity": "critical",
        "firstSeen": "2026-08-01T00:00:00Z",
        "lastSeen": "2026-10-25T21:14:00Z",
        "description": "Observed initiating credential attacks and hosting malicious staging scripts for PowerShell payloads.",
        "relatedAssetIds": ["AST-002"],
        "relatedIncidentIds": ["INC-2026-0881"],
        "evidenceIds": ["EV-10234"],
        "mitreTechniques": ["T1110.001", "T1071.001"],
        "iocCount": 14,
        "tags": ["C2", "Scanner", "Known Malicious"],
    },
    {
        "id": "THREAT-002",
        "type": "HASH_SHA256",
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "name": "Obfuscated Stager Payload",
        "threatActor": "FIN7",
        "confidence": 92,
        "severity": "high",
        "firstSeen": "2026-08-15T00:00:00Z",
        "lastSeen": "2026-10-25T21:18:22Z",
        "description": "Base64 encoded dropper payload identified in Sysmon process execution telemetry.",
        "relatedAssetIds": ["AST-002"],
        "relatedIncidentIds": ["INC-2026-0881"],
        "evidenceIds": ["EV-10235"],
        "mitreTechniques": ["T1059.001", "T1027"],
        "iocCount": 3,
        "tags": ["Trojan", "Dropper"],
    },
]

@router.get("/threats")
@router.get("/threat-intelligence")
def get_threats():
    return THREAT_INDICATORS

@router.get("/threats/{threat_id}")
@router.get("/threat-intelligence/{threat_id}")
def get_threat_by_id(threat_id: str):
    found = next((t for t in THREAT_INDICATORS if t["id"] == threat_id), None)
    if not found:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
    return found
