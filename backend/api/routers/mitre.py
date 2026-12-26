"""
CyberShark Defense AI — MITRE ATT&CK & OWASP Intelligence Router
Provides versioned ATT&CK + OWASP Web + OWASP LLM catalogs, provenance metadata,
separated coverage dimensions (mapped/tested/telemetry/observed), and PDF/CSV export.
"""

import csv
import io
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import AlertModel, DetectionRuleModel, MITRECatalogSnapshotModel, MITRETechniqueModel, MITREMappingModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, require_permission
from backend.config import settings
from backend.dfir.mitre_service import mitre_service
from backend.dfir.frameworks_catalog import CATALOG_PROVENANCE, evaluate_owasp_coverage
from backend.engine.audit_logger import log_audit_event
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK Intelligence"])

class MapFindingRequest(BaseModel):
    techniqueId: str
    entityType: Optional[str] = "INCIDENT"
    entityId: Optional[str] = None
    incidentId: Optional[str] = None
    evidenceId: Optional[str] = None
    evidenceRefs: Optional[List[str]] = None
    rationale: Optional[str] = None
    findingDescription: Optional[str] = None
    confidence: Optional[float] = 90.0
    confidenceScore: Optional[float] = None
    detectionContext: Optional[Dict[str, Any]] = None

@router.get("/techniques")
def list_techniques(tactic: Optional[str] = None, db: Session = Depends(get_db)):
    mitre_service.initialize_knowledge_base(db)
    q = db.query(MITRETechniqueModel)
    if tactic:
        q = q.filter(MITRETechniqueModel.tactic == tactic)
    techs = q.all()
    return [t.to_dict() for t in techs]

@router.get("/coverage")
def get_attack_coverage(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    mitre_service.initialize_knowledge_base(db)
    org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
    return mitre_service.get_coverage_metrics(db, org_id)


@router.get("/live-matrix")
async def get_live_mitre_matrix(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Merge CyberShark Engine MITRE catalog with live indexed alert hits and DB detections."""
    mitre_service.initialize_knowledge_base(db)
    hit_counts: Dict[str, int] = {}

    for al in db.query(AlertModel).filter(AlertModel.org_id == tenant_id).all():
        if al.technique_id:
            hit_counts[al.technique_id] = hit_counts.get(al.technique_id, 0) + 1

    indexer_connected = False
    indexer_error = None
    if settings.OPENSEARCH_ENABLED or settings.WAZUH_INDEXER_URL.strip():
        try:
            client = opensearch_service.get_client()
            if client:
                agg_res = opensearch_service.execute_dsl_search(
                    body={
                        "size": 0,
                        "aggs": {"by_mitre": {"terms": {"field": "rule.mitre.id", "size": 200}}},
                    },
                    index="wazuh-alerts-*,cybershark-logs-*",
                )
                indexer_connected = True
                for b in ((agg_res.get("aggregations") or {}).get("by_mitre") or {}).get("buckets", []):
                    tid = str(b.get("key") or "")
                    if tid:
                        hit_counts[tid] = hit_counts.get(tid, 0) + int(b.get("doc_count") or 0)
        except Exception as exc:
            indexer_error = sanitize_engine_brand(exc)

    engine_connected = False
    engine_error = None
    tactics: List[Dict[str, Any]] = []
    techniques: List[Dict[str, Any]] = []
    try:
        tac_res = await wazuh_client.get_mitre_tactics(limit=100)
        tech_res = await wazuh_client.get_mitre_techniques(limit=500)
        engine_connected = True
        tactics = (tac_res.get("data") or {}).get("affected_items", [])
        for t in (tech_res.get("data") or {}).get("affected_items", []):
            ext_id = t.get("external_id") or t.get("id")
            techniques.append({
                "id": ext_id,
                "name": sanitize_engine_brand(t.get("name") or ""),
                "tactics": t.get("tactics") or [],
                "hitCount": hit_counts.get(ext_id, 0),
                "url": t.get("url"),
            })
    except Exception as exc:
        engine_error = sanitize_engine_brand(exc)
        for t in db.query(MITRETechniqueModel).all():
            td = t.to_dict()
            tid = td.get("techniqueId") or td.get("id")
            td["hitCount"] = hit_counts.get(tid, 0)
            techniques.append(td)

    coverage_summary = mitre_service.get_coverage_metrics(db, tenant_id)
    return {
        "orgId": tenant_id,
        "engine_connected": engine_connected,
        "engine_error": engine_error,
        "indexer_connected": indexer_connected,
        "indexer_error": indexer_error,
        "provenance": CATALOG_PROVENANCE["mitre_attack"],
        "coverage": coverage_summary,
        "tactics": tactics,
        "techniques": techniques,
        "hitCounts": hit_counts,
    }


@router.get("/owasp")
def get_owasp_catalogs(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Return versioned OWASP Top 10 (Web Applications) and OWASP Top 10 for LLM Applications catalogs with mapped controls."""
    rules = [r.to_dict() for r in db.query(DetectionRuleModel).filter(DetectionRuleModel.org_id == tenant_id).all()]
    alerts = [a.to_dict() for a in db.query(AlertModel).filter(AlertModel.org_id == tenant_id).all()]
    mappings = [m.to_dict() for m in db.query(MITREMappingModel).filter(MITREMappingModel.org_id == tenant_id).all()]
    res = evaluate_owasp_coverage(rules, alerts, mappings)
    res["orgId"] = tenant_id
    return res


@router.get("/frameworks/export")
def export_frameworks_report(
    format: str = Query(default="csv"),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Export MITRE ATT&CK + OWASP Web + OWASP LLM catalogs and coverage as CSV or PDF."""
    mitre_service.initialize_knowledge_base(db)
    mitre_cov = mitre_service.get_coverage_metrics(db, tenant_id)
    rules = [r.to_dict() for r in db.query(DetectionRuleModel).filter(DetectionRuleModel.org_id == tenant_id).all()]
    alerts = [a.to_dict() for a in db.query(AlertModel).filter(AlertModel.org_id == tenant_id).all()]
    mappings = [m.to_dict() for m in db.query(MITREMappingModel).filter(MITREMappingModel.org_id == tenant_id).all()]
    owasp_cov = evaluate_owasp_coverage(rules, alerts, mappings)
    techs = [t.to_dict() for t in db.query(MITRETechniqueModel).all()]
    fmt = (format or "csv").strip().lower()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="FRAMEWORK_COVERAGE_EXPORTED",
        entity_type="FRAMEWORK_CATALOG",
        entity_id=tenant_id,
        org_id=tenant_id,
        metadata={"format": fmt, "mitreCount": len(techs)},
    )
    if fmt == "pdf":
        from backend.api.routers.reports import _render_report_pdf_bytes
        sections = [
            ("Framework Provenance & Metadata", [
                f"MITRE ATT&CK Enterprise {CATALOG_PROVENANCE['mitre_attack']['releaseVersion']} ({CATALOG_PROVENANCE['mitre_attack']['sourceUrl']}, retrieved {CATALOG_PROVENANCE['mitre_attack']['retrievedAt']})",
                f"OWASP Web Top 10 {CATALOG_PROVENANCE['owasp_web']['releaseVersion']} ({CATALOG_PROVENANCE['owasp_web']['sourceUrl']})",
                f"OWASP LLM Top 10 {CATALOG_PROVENANCE['owasp_llm']['releaseVersion']} ({CATALOG_PROVENANCE['owasp_llm']['sourceUrl']})",
            ]),
            ("MITRE Coverage Breakdown (Separated Metrics)", [
                f"Mapped Techniques: {mitre_cov['activelyMappedTechniques']} / {mitre_cov['totalCatalogTechniques']}",
                f"Tested Techniques (validated rules): {mitre_cov['testedTechniques']}",
                f"Available Telemetry Coverage: {mitre_cov['availableTelemetryTechniques']}",
                f"Observed Detections: {mitre_cov['observedDetectionsCount']} | Unclassified Findings: {mitre_cov['unclassifiedFindings']}",
            ]),
            ("OWASP Top 10 Web Applications", [f"{row['id']} {row['name']} — {row['coverageStatus']} (rules={row['mappedRulesCount']}, alerts={row['observedDetectionsCount']})" for row in owasp_cov["owaspWeb"]]),
            ("OWASP Top 10 for LLM Applications", [f"{row['id']} {row['name']} — {row['coverageStatus']} (rules={row['mappedRulesCount']}, alerts={row['observedDetectionsCount']})" for row in owasp_cov["owaspLlm"]]),
        ]
        pdf_bytes = _render_report_pdf_bytes(
            "CyberShark Defense — MITRE ATT&CK & OWASP Coverage Report",
            "FW-EXPORT",
            tenant_id,
            current_user.name or current_user.email,
            sections,
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=cybershark-frameworks-{tenant_id}.pdf"},
        )

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["framework", "version", "sourceUrl", "itemId", "name", "categoryOrTactic", "status", "mappedCount", "observedCount"])
    for t in techs:
        w.writerow([
            "MITRE_ATTACK", CATALOG_PROVENANCE["mitre_attack"]["releaseVersion"],
            CATALOG_PROVENANCE["mitre_attack"]["sourceUrl"], t.get("techniqueId") or t.get("id"),
            t.get("name"), t.get("tactic"), "CATALOGED", "", "",
        ])
    for row in owasp_cov["owaspWeb"]:
        w.writerow(["OWASP_WEB", CATALOG_PROVENANCE["owasp_web"]["releaseVersion"], CATALOG_PROVENANCE["owasp_web"]["sourceUrl"], row["id"], row["name"], "WEB", row["coverageStatus"], row["mappedRulesCount"], row["observedDetectionsCount"]])
    for row in owasp_cov["owaspLlm"]:
        w.writerow(["OWASP_LLM", CATALOG_PROVENANCE["owasp_llm"]["releaseVersion"], CATALOG_PROVENANCE["owasp_llm"]["sourceUrl"], row["id"], row["name"], "LLM", row["coverageStatus"], row["mappedRulesCount"], row["observedDetectionsCount"]])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=cybershark-frameworks-{tenant_id}.csv"},
    )

@router.post("/mappings")
@router.post("/map")
def map_finding_to_technique(
    req: MapFindingRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    try:
        mitre_service.initialize_knowledge_base(db)
        org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
        validator = current_user.name if current_user else "System Detection Engine"
        
        entity_id = req.entityId or req.incidentId or "INC-UNKNOWN"
        entity_type = req.entityType or ("INCIDENT" if req.incidentId else "FORENSIC_ARTEFACT")
        evidence_refs = req.evidenceRefs or ([req.evidenceId] if req.evidenceId else []) or ["EVD-UNKNOWN"]
        rationale = req.rationale or req.findingDescription or f"Mapped technique {req.techniqueId}"
        confidence = req.confidenceScore if req.confidenceScore is not None else (req.confidence or 90.0)

        mapping = mitre_service.map_finding(
            db=db,
            org_id=org_id,
            technique_id=req.techniqueId,
            entity_type=entity_type,
            entity_id=entity_id,
            evidence_refs=evidence_refs,
            rationale=rationale,
            confidence=confidence,
            validated_by=validator,
        )
        return mapping.to_dict()
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

class MITREUpgradeRequest(BaseModel):
    indexUrl: Optional[str] = None
    targetVersion: Optional[str] = None
    maxTechniques: int = 250
    stixBundleOverride: Optional[Dict[str, Any]] = None


class MITRERollbackRequest(BaseModel):
    snapshotId: Optional[str] = None


@router.get("/snapshots")
def list_mitre_catalog_snapshots(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    """List MITRE ATT&CK catalog upgrade/rollback snapshots and current active release version."""
    mitre_service.initialize_knowledge_base(db)
    snaps = (
        db.query(MITRECatalogSnapshotModel)
        .order_by(MITRECatalogSnapshotModel.activated_at.desc())
        .all()
    )
    active = next((s for s in snaps if s.is_active), None)
    return {
        "activeVersion": active.version if active else CATALOG_PROVENANCE["mitre_attack"]["releaseVersion"],
        "totalTechniques": db.query(MITRETechniqueModel).count(),
        "totalMappingsPreserved": db.query(MITREMappingModel).count(),
        "snapshots": [s.to_dict() for s in snaps],
    }


@router.post("/upgrade-live")
def upgrade_mitre_catalog_live(
    req: Optional[MITREUpgradeRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Upgrade MITRE ATT&CK catalog from live STIX index while keeping historical mappings & rollback snapshot."""
    from backend.engine.cti_sync import MITRE_INDEX_URL, cti_sync_service

    body = req or MITREUpgradeRequest()
    return cti_sync_service.sync_mitre_attack_live(
        db,
        org_id=tenant_id,
        index_url=body.indexUrl or MITRE_INDEX_URL,
        stix_bundle_override=body.stixBundleOverride,
        target_version=body.targetVersion,
        max_techniques=body.maxTechniques,
        actor=current_user.name or current_user.id,
    )


@router.post("/rollback")
def rollback_mitre_catalog(
    req: Optional[MITRERollbackRequest] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("APPROVE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Roll back active MITRE ATT&CK catalog to a previous snapshot without breaking historical mappings."""
    from backend.engine.cti_sync import cti_sync_service

    try:
        return cti_sync_service.rollback_mitre_catalog(
            db,
            org_id=tenant_id,
            snapshot_id=req.snapshotId if req else None,
            actor=current_user.name or current_user.id,
        )
    except ValueError as ve:
        raise HTTPException(400, str(ve))


@router.get("/mappings")
def list_mappings(
    entityId: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
):
    org_id = current_user.org_id if current_user else "ORG-CYBERSHARK"
    q = db.query(MITREMappingModel).filter(MITREMappingModel.org_id == org_id)
    if entityId:
        q = q.filter(MITREMappingModel.entity_id == entityId)
    mappings = q.all()
    return [m.to_dict() for m in mappings]
