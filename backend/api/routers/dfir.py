"""
CyberShark Defense AI — DFIR (Digital Forensics & Incident Response) Router
Provides asynchronous forensic job submission, adapter capability discovery, and 22-section report generation.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import UserModel, ForensicReportModel, ForensicJobModel
from backend.api.deps import get_current_user, get_current_tenant_id, require_role, require_permission
from backend.dfir.orchestrator import forensic_orchestrator
from backend.dfir.framework import AdapterRegistry
from backend.dfir.report_service import forensic_report_service

router = APIRouter(prefix="/dfir", tags=["Digital Forensics & Incident Response"])

class CreateJobRequest(BaseModel):
    moduleType: str  # ENDPOINT_COLLECTION, MEMORY_FORENSICS, DISK_FILE_FORENSICS, etc.
    toolAdapter: str  # CYBERSHARK_ENDPOINT_COLLECTOR, CYBERSHARK_MEMORY_ANALYZER, etc.
    caseId: Optional[str] = None
    endpointId: Optional[str] = None
    evidenceId: Optional[str] = None
    parameters: Optional[Dict[str, Any]] = None
    requiresApproval: bool = False

class ApproveJobRequest(BaseModel):
    approverName: Optional[str] = None

class CreateReportRequest(BaseModel):
    caseId: str
    investigationObjective: str
    jobId: Optional[str] = None
    analystConclusion: Optional[str] = None
    recommendedActions: Optional[List[str]] = None

@router.get("/adapters")
def list_adapters(current_user: UserModel = Depends(get_current_user)):
    """Lists all verified, production-ready forensic integration adapters."""
    return AdapterRegistry.list_all()

@router.post("/jobs")
def create_forensic_job(
    req: CreateJobRequest,
    current_user: UserModel = Depends(get_current_user),
):
    """Submits an asynchronous forensic job for worker execution."""
    try:
        res = forensic_orchestrator.create_job(
            org_id=current_user.org_id,
            initiating_user=current_user.name or current_user.email,
            user_role=current_user.role,
            module_type=req.moduleType,
            tool_adapter=req.toolAdapter,
            case_id=req.caseId,
            endpoint_id=req.endpointId,
            evidence_id=req.evidenceId,
            parameters=req.parameters,
            requires_approval=req.requiresApproval,
        )
        if isinstance(res, dict) and "job" in res:
            out = dict(res["job"])
            out["isDuplicate"] = res.get("isDuplicate", False)
            out["message"] = res.get("message", "")
            return out
        return res
    except PermissionError as pe:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

@router.get("/jobs")
def list_forensic_jobs(
    caseId: Optional[str] = None,
    current_user: UserModel = Depends(get_current_user),
):
    """Lists recent forensic jobs for the authenticated organization."""
    return forensic_orchestrator.list_jobs(org_id=current_user.org_id, case_id=caseId)

def own_job(job_id: str, db: Session = Depends(get_db), actor: UserModel = Depends(get_current_user)):
    if not db.query(ForensicJobModel.id).filter_by(id=job_id, org_id=actor.org_id).first():
        raise HTTPException(404, "Forensic job not found")


@router.get("/jobs/{job_id}", dependencies=[Depends(own_job)])
def get_forensic_job(
    job_id: str,
    current_user: UserModel = Depends(get_current_user),
):
    """Retrieves status, progress, and extracted evidence for a forensic job."""
    job = forensic_orchestrator.get_job(job_id)
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forensic job not found.")
    return job

@router.post("/jobs/{job_id}/approve", dependencies=[Depends(own_job), Depends(require_permission("SOAR_APPROVE_ACTION"))])
def approve_forensic_job(
    job_id: str,
    req: ApproveJobRequest,
    current_user: UserModel = Depends(get_current_user),
):
    """Authorizes and queues a high-impact or scoped forensic job."""
    approver = current_user.name
    res = forensic_orchestrator.approve_job(job_id, approver, current_user.role)
    if not res:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Job not found or not in AWAITING_APPROVAL state.")
    return res

@router.post("/jobs/{job_id}/cancel", dependencies=[Depends(own_job)])
def cancel_forensic_job(
    job_id: str,
    current_user: UserModel = Depends(get_current_user),
):
    """Safely cancels an in-flight forensic job."""
    ok = forensic_orchestrator.cancel_job(job_id, current_user.name)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Job could not be cancelled or already finished.")
    return {"jobId": job_id, "status": "CANCELLED"}

@router.post("/jobs/{job_id}/retry", dependencies=[Depends(own_job)])
def retry_forensic_job(
    job_id: str,
    current_user: UserModel = Depends(get_current_user),
):
    """Idempotently retries a failed or cancelled forensic job."""
    res = forensic_orchestrator.retry_job(job_id, current_user.name, current_user.role)
    if not res:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Job cannot be retried.")
    return res

@router.post("/reports")
def generate_forensic_report(
    req: CreateReportRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    """Generates a comprehensive 22-section digital forensic report."""
    if req.jobId:
        own_job(req.jobId, db, current_user)
    report = forensic_report_service.generate_report(
        db=db,
        org_id=current_user.org_id,
        case_id=req.caseId,
        lead_analyst=current_user.name or current_user.email,
        analyst_role=current_user.role,
        investigation_objective=req.investigationObjective,
        job_id=req.jobId,
        analyst_conclusion=req.analystConclusion,
        recommended_actions=req.recommendedActions,
    )
    return report.to_dict()

@router.get("/reports")
def list_forensic_reports(
    caseId: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    q = db.query(ForensicReportModel).filter(ForensicReportModel.org_id == current_user.org_id)
    if caseId:
        q = q.filter(ForensicReportModel.case_id == caseId)
    reports = q.order_by(ForensicReportModel.created_at.desc()).all()
    return [r.to_dict() for r in reports]

@router.get("/reports/{report_id}")
def get_forensic_report(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    report = db.query(ForensicReportModel).filter(
        ForensicReportModel.id == report_id,
        ForensicReportModel.org_id == current_user.org_id,
    ).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forensic report not found.")
    return report.to_dict()

@router.get("/reports/{report_id}/export/markdown")
def export_report_markdown(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    report = db.query(ForensicReportModel).filter(
        ForensicReportModel.id == report_id,
        ForensicReportModel.org_id == current_user.org_id,
    ).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forensic report not found.")
    md_content = forensic_report_service.export_as_markdown(report)
    return {"reportId": report.id, "markdown": md_content}

class CreateGraphNodeRequest(BaseModel):
    incidentId: Optional[str] = None
    entityType: str
    entityKey: Optional[str] = None
    entityValue: Optional[str] = None
    label: str
    metadata: Optional[Dict[str, Any]] = None
    riskScore: int = 50
    trustScore: int = 95
    evidenceId: Optional[str] = None
    confidenceScore: float = 95.0

class CreateGraphEdgeRequest(BaseModel):
    sourceNodeId: str
    targetNodeId: str
    relationshipType: str
    evidenceReference: str
    confidence: float = 95.0

@router.post("/graph/nodes")
def add_graph_node(
    req: CreateGraphNodeRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    from backend.dfir.graph_service import evidence_graph_service
    org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
    key = req.entityKey or req.entityValue or req.label
    node = evidence_graph_service.get_or_create_node(
        db=db,
        org_id=org_id,
        entity_type=req.entityType,
        entity_key=key,
        label=req.label,
        metadata=req.metadata or {"evidenceId": req.evidenceId},
        risk_score=req.riskScore,
        trust_score=req.trustScore,
    )
    if req.incidentId and req.evidenceId:
        try:
            evidence_graph_service.add_relationship(
                db=db,
                org_id=org_id,
                source_node_id=f"INCIDENT_{req.incidentId}",
                target_node_id=node.id,
                relationship_type="INVOLVES_ENTITY",
                evidence_reference=req.evidenceId,
                confidence=req.confidenceScore,
            )
        except Exception:
            pass
    return node.to_dict()

class ExpandGraphRequest(BaseModel):
    nodeId: Optional[str] = None
    entityType: Optional[str] = None
    entityValue: Optional[str] = None
    severity: Optional[str] = None
    startTime: Optional[str] = None
    endTime: Optional[str] = None


@router.get("/graph")
async def get_dfir_attack_graph(
    caseId: Optional[str] = None,
    incidentId: Optional[str] = None,
    severity: Optional[str] = None,
    startTime: Optional[str] = None,
    endTime: Optional[str] = None,
    minConfidence: float = 0.0,
    includeLive: bool = True,
    maxNodes: int = Query(150, ge=10, le=500),
    maxEdges: int = Query(300, ge=10, le=1000),
    maxDepth: int = Query(3, ge=1, le=5),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Build correlated investigation Attack Graph with bounded limits, epistemic categories, and CSQL pivots."""
    from backend.dfir.graph_service import evidence_graph_service
    target_case = caseId or incidentId
    return await evidence_graph_service.build_attack_graph(
        db=db,
        org_id=tenant_id,
        case_id=target_case,
        severity=severity,
        start_time=startTime,
        end_time=endTime,
        min_confidence=minConfidence,
        include_live=includeLive,
        max_nodes=maxNodes,
        max_edges=maxEdges,
        max_depth=maxDepth,
    )


@router.get("/graph/expand")
async def expand_dfir_graph_node_get(
    nodeId: Optional[str] = None,
    entityType: Optional[str] = None,
    entityValue: Optional[str] = None,
    severity: Optional[str] = None,
    startTime: Optional[str] = None,
    endTime: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Expand 1-hop neighbors for a graph node via live telemetry, FIM, Syscollector, CVEs, and DB links."""
    from backend.dfir.graph_service import evidence_graph_service
    try:
        return await evidence_graph_service.expand_node(
            db=db,
            org_id=tenant_id,
            node_id=nodeId,
            entity_type=entityType,
            entity_value=entityValue,
            severity=severity,
            start_time=startTime,
            end_time=endTime,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.post("/graph/expand")
async def expand_dfir_graph_node_post(
    req: ExpandGraphRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Expand 1-hop neighbors for a graph node via live telemetry, FIM, Syscollector, CVEs, and DB links."""
    from backend.dfir.graph_service import evidence_graph_service
    try:
        return await evidence_graph_service.expand_node(
            db=db,
            org_id=tenant_id,
            node_id=req.nodeId,
            entity_type=req.entityType,
            entity_value=req.entityValue,
            severity=req.severity,
            start_time=req.startTime,
            end_time=req.endTime,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.post("/graph/edges")
def add_graph_edge(
    req: CreateGraphEdgeRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    from backend.dfir.graph_service import evidence_graph_service
    org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
    edge = evidence_graph_service.add_relationship(
        db=db,
        org_id=org_id,
        source_node_id=req.sourceNodeId,
        target_node_id=req.targetNodeId,
        relationship_type=req.relationshipType,
        evidence_reference=req.evidenceReference,
        confidence=req.confidence,
    )
    return edge.to_dict()
