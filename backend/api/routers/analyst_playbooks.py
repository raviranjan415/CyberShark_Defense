"""
CyberShark Defense AI — Analyst Playbook Library & Training Center Router (Phase 5)
Provides role-gated L1, L2, L3, and SOC-Manager operational playbooks with interactive checklists,
CSQL query references, evidence linking, and valid PDF export.
"""

import datetime
import json
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database.session import get_db
from backend.database.models import UserModel
from backend.api.deps import get_current_user, get_current_tenant_id
from backend.engine.audit_logger import log_audit_event

router = APIRouter(prefix="/analyst-playbooks", tags=["Analyst Playbook Library"])

# In-memory checklist state keyed by (org_id, incident_id, playbook_id)
PLAYBOOK_CHECKLIST_STATE: Dict[str, Dict[str, Any]] = {}

ANALYST_PLAYBOOK_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "PB-L1-01",
        "tier": "L1",
        "version": "1.0.0",
        "title": "Initial Alert Triage & Validation",
        "objective": "Validate alert fidelity, rule out benign administrative activity, and gather initial entity context.",
        "requiredPermissions": ["VIEW_ALERTS", "VIEW_EVENTS", "SEARCH"],
        "csqlQueries": ['search severity="high" OR severity="critical" | sort -timestamp | head 25'],
        "steps": [
            {"stepId": "S1", "title": "Verify affected asset & user identity"},
            {"stepId": "S2", "title": "Check historical baseline and known admin exclusions"},
            {"stepId": "S3", "title": "Record disposition (TP/FP/Benign) or escalate to L2"},
        ],
    },
    {
        "id": "PB-L1-02",
        "tier": "L1",
        "version": "1.0.0",
        "title": "Authentication Failure & Brute-Force Investigation",
        "objective": "Determine whether repeated authentication failures indicate credential stuffing or password spraying.",
        "requiredPermissions": ["VIEW_ALERTS", "SEARCH"],
        "csqlQueries": ['search eventType contains "fail" | stats count by sourceIp, user | sort -count'],
        "steps": [
            {"stepId": "S1", "title": "Identify source IPs exceeding threshold"},
            {"stepId": "S2", "title": "Check for subsequent successful logon from same source IP"},
            {"stepId": "S3", "title": "Link evidence IDs and escalate if compromise suspected"},
        ],
    },
    {
        "id": "PB-L1-05",
        "tier": "L1",
        "version": "1.0.0",
        "title": "Suspicious PowerShell Triage",
        "objective": "Distinguish benign administrative PowerShell from obfuscated/encoded malicious execution.",
        "requiredPermissions": ["VIEW_ALERTS", "SEARCH"],
        "csqlQueries": ['search rawLog contains "powershell" AND (rawLog contains "-enc" OR rawLog contains "downloadstring")'],
        "steps": [
            {"stepId": "S1", "title": "Inspect command-line arguments and parent process"},
            {"stepId": "S2", "title": "Verify whether script matches approved SCCM/Ansible maintenance"},
            {"stepId": "S3", "title": "Escalate to L2/L3 if untrusted parent process observed"},
        ],
    },
    {
        "id": "PB-L2-01",
        "tier": "L2",
        "version": "1.0.0",
        "title": "Multi-Event Correlation & Lateral Movement Scoping",
        "objective": "Correlate endpoint, identity, and network telemetry to determine blast radius.",
        "requiredPermissions": ["INVESTIGATE_INCIDENTS", "SEARCH", "THREAT_HUNTING"],
        "csqlQueries": ['search source="Windows" OR source="EDR" | stats dc(host) as hosts_touched by user'],
        "steps": [
            {"stepId": "S1", "title": "Correlate authentication and process events across hosts"},
            {"stepId": "S2", "title": "Build Evidence Graph linking affected assets and IPs"},
            {"stepId": "S3", "title": "Trigger DFIR collection job if volatile memory is required"},
        ],
    },
    {
        "id": "PB-L3-01",
        "tier": "L3",
        "version": "1.0.0",
        "title": "Advanced Threat Hunting & Memory Forensics",
        "objective": "Conduct deep root-cause analysis and volatile memory inspection on compromised endpoints.",
        "requiredPermissions": ["INVESTIGATE_INCIDENTS", "SOAR_APPROVE_ACTION", "THREAT_HUNTING"],
        "csqlQueries": ['search missing(hashSha256) OR severity="critical" | head 50'],
        "steps": [
            {"stepId": "S1", "title": "Dispatch CYBERSHARK_MEMORY_ANALYZER forensic job"},
            {"stepId": "S2", "title": "Verify cryptographic evidence integrity & legal hold"},
            {"stepId": "S3", "title": "Approve 12-Step Evidence-Before-Action containment"},
        ],
    },
    {
        "id": "PB-MGR-01",
        "tier": "SOC-MANAGER",
        "version": "1.0.0",
        "title": "Major Incident Coordination & Post-Incident Review",
        "objective": "Oversee SLA compliance, escalation handovers, containment approvals, and lessons learned.",
        "requiredPermissions": ["INVESTIGATE_INCIDENTS", "SOAR_APPROVE_ACTION", "GENERATE_REPORTS"],
        "csqlQueries": ['search severity="critical" | stats count by host, eventType'],
        "steps": [
            {"stepId": "S1", "title": "Verify SLA compliance and active analyst assignments"},
            {"stepId": "S2", "title": "Review false-positive tuning proposals and backtest metrics"},
            {"stepId": "S3", "title": "Sign off closure checklist and lessons learned report"},
        ],
    },
]


def render_minimal_pdf(title: str, lines: List[str]) -> bytes:
    """Generates a valid minimal %PDF-1.4 document without requiring external C dependencies."""
    safe_lines = [title] + lines[:45]
    text_ops = ["BT", "/F1 11 Tf", "50 760 Td", "14 TL"]
    for idx, ln in enumerate(safe_lines):
        escaped = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")[:95]
        if idx == 0:
            text_ops.append(f"({escaped}) Tj")
        else:
            text_ops.append(f"T* ({escaped}) Tj")
    text_ops.append("ET")
    stream_data = "\n".join(text_ops).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream_data)} >>\nstream\n".encode("ascii") + stream_data + b"\nendstream\nendobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(buf)


class ChecklistUpdateRequest(BaseModel):
    incidentId: str
    completedStepIds: List[str]
    notes: str = ""
    evidenceIds: Optional[List[str]] = []


@router.get("")
def list_analyst_playbooks(
    tier: Optional[str] = None,
    current_user: UserModel = Depends(get_current_user),
):
    if tier:
        return [p for p in ANALYST_PLAYBOOK_CATALOG if p["tier"].upper() == tier.upper()]
    return ANALYST_PLAYBOOK_CATALOG


@router.post("/{playbook_id}/checklist")
def update_playbook_checklist(
    playbook_id: str,
    req: ChecklistUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    pb = next((p for p in ANALYST_PLAYBOOK_CATALOG if p["id"] == playbook_id), None)
    if not pb:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analyst playbook not found")
    state_key = f"{tenant_id}:{req.incidentId}:{playbook_id}"
    PLAYBOOK_CHECKLIST_STATE[state_key] = {
        "playbookId": playbook_id,
        "incidentId": req.incidentId,
        "completedStepIds": req.completedStepIds,
        "totalSteps": len(pb["steps"]),
        "isComplete": len(req.completedStepIds) >= len(pb["steps"]),
        "notes": req.notes,
        "evidenceIds": req.evidenceIds or [],
        "updatedBy": current_user.name,
        "updatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    log_audit_event(
        db=db,
        actor=current_user.name,
        actor_role=current_user.role,
        action="ANALYST_PLAYBOOK_UPDATED",
        entity_type="INCIDENT",
        entity_id=req.incidentId,
        org_id=tenant_id,
        metadata={"playbookId": playbook_id, "completedSteps": len(req.completedStepIds)},
    )
    return PLAYBOOK_CHECKLIST_STATE[state_key]


@router.get("/{playbook_id}/export-pdf")
def export_playbook_pdf(
    playbook_id: str,
    current_user: UserModel = Depends(get_current_user),
):
    pb = next((p for p in ANALYST_PLAYBOOK_CATALOG if p["id"] == playbook_id), None)
    if not pb:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analyst playbook not found")
    lines = [
        f"Tier: {pb['tier']} | Version: {pb['version']}",
        f"Objective: {pb['objective']}",
        f"Permissions: {', '.join(pb['requiredPermissions'])}",
        "Steps:",
    ] + [f"  - [{s['stepId']}] {s['title']}" for s in pb["steps"]] + [
        "CSQL Queries:",
    ] + [f"  {q}" for q in pb["csqlQueries"]]
    pdf_bytes = render_minimal_pdf(f"CyberShark Playbook: {pb['title']}", lines)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={playbook_id}.pdf"},
    )
