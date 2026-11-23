from fastapi import APIRouter, HTTPException, status
from typing import List, Dict, Any

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])

VULNERABILITIES: List[Dict[str, Any]] = [
    {
        "id": "VULN-001",
        "cveId": "CVE-2023-44487",
        "title": "HTTP/2 Rapid Reset DDoS Anomaly",
        "description": "The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly.",
        "cvssScore": 7.5,
        "severity": "high",
        "exploitAvailable": True,
        "firstSeen": "2026-08-10T14:22:00Z",
        "status": "IN_REMEDIATION",
        "affectedAssetIds": ["AST-001"],
        "affectedAssetNames": ["WEB-SRV-01"],
        "mitreTechniques": ["T1498 - Network Denial of Service"],
        "evidenceIds": ["EV-10234"],
        "remediationPlan": "Apply Nginx rate-limiting directive limit_req and patch to upstream version.",
        "aiAssessment": {
            "riskSummary": "High likelihood of exploitation against public web services lacking rate-limiting.",
            "confidence": 92,
            "exploitProbability": "High",
            "evidenceIds": ["EV-10234"],
        },
    },
    {
        "id": "VULN-002",
        "cveId": "CVE-2023-38831",
        "title": "WinRAR Remote Code Execution Vulnerability",
        "description": "Processing specially crafted ZIP archives allows attackers to execute arbitrary code when user attempts to view benign file inside archive.",
        "cvssScore": 7.8,
        "severity": "high",
        "exploitAvailable": True,
        "firstSeen": "2026-08-20T09:15:00Z",
        "status": "UNPATCHED",
        "affectedAssetIds": ["AST-002"],
        "affectedAssetNames": ["DESKTOP-001"],
        "mitreTechniques": ["T1204.002 - User Execution: Malicious File"],
        "evidenceIds": ["EV-10235"],
        "remediationPlan": "Deploy WinRAR 6.23+ update via Group Policy or Microsoft Intune.",
        "aiAssessment": {
            "riskSummary": "Known exploited in the wild targeting financial and administrative personnel.",
            "confidence": 95,
            "exploitProbability": "Critical",
            "evidenceIds": ["EV-10235"],
        },
    },
]

@router.get("")
def get_vulnerabilities():
    return VULNERABILITIES

@router.get("/{vuln_id}")
def get_vulnerability_by_id(vuln_id: str):
    found = next((v for v in VULNERABILITIES if v["id"] == vuln_id), None)
    if not found:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    return found
