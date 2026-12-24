import datetime as dt
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, require_permission, verify_tenant_access
from backend.database.models import (
    AIProviderConfigModel,
    AIUsageMetricModel,
    EvaluationSampleModel,
    UserModel,
)
from backend.database.session import get_db
from backend.engine.ai_analyst import ai_analyst_engine
from backend.engine.ai_evaluation import (
    compute_ai_performance_dashboard,
    record_evaluation_sample,
)
from backend.engine.ai_providers import (
    SUPPORTED_PROVIDERS,
    decrypt_ai_secret,
    encrypt_ai_secret,
    get_provider_adapter,
    list_tenant_providers,
    redact_for_ai,
)
from backend.engine.audit_logger import log_audit_event
from backend.engine.nl_search import nl_search_engine

router = APIRouter(prefix="/ai", tags=["AI SOC Analyst & Grounded Search"])


class QueryRequest(BaseModel):
    query: str
    preferLocal: Optional[bool] = None


class ProviderCreateRequest(BaseModel):
    providerType: str
    displayName: str = Field(min_length=2, max_length=128)
    modelName: str = Field(min_length=1, max_length=128)
    modelVersion: Optional[str] = "default"
    endpointUrl: Optional[str] = None
    apiKey: Optional[str] = None
    priority: int = Field(default=10, ge=1, le=999)
    isEnabled: bool = True
    isLocal: Optional[bool] = None
    timeoutSeconds: float = Field(default=15.0, ge=1.0, le=120.0)
    maxTokens: int = Field(default=1024, ge=64, le=32768)


class ProviderUpdateRequest(BaseModel):
    displayName: Optional[str] = None
    modelName: Optional[str] = None
    modelVersion: Optional[str] = None
    endpointUrl: Optional[str] = None
    apiKey: Optional[str] = None
    priority: Optional[int] = Field(default=None, ge=1, le=999)
    isEnabled: Optional[bool] = None
    timeoutSeconds: Optional[float] = Field(default=None, ge=1.0, le=120.0)
    maxTokens: Optional[int] = Field(default=None, ge=64, le=32768)


class EvaluationSampleRequest(BaseModel):
    datasetSplit: str = "holdout"
    eventId: Optional[str] = None
    alertId: Optional[str] = None
    groundTruthLabel: str  # MALICIOUS | BENIGN | UNCERTAIN
    predictedLabel: str    # ALERT_POSITIVE | NO_ALERT_NEGATIVE | INSUFFICIENT_EVIDENCE | REQUIRES_HUMAN_REVIEW
    evaluationCategory: Optional[str] = None
    analystTimeSeconds: Optional[float] = Field(default=None, ge=0.0)
    aiTimeSeconds: Optional[float] = Field(default=None, ge=0.0)
    modelVersion: Optional[str] = "2.0.0"
    notes: Optional[str] = None


class RedactPreviewRequest(BaseModel):
    payload: Any


@router.post("/search", dependencies=[Depends(require_permission("SEARCH")), Depends(require_permission("VIEW_EVENTS"))])
def execute_ai_search(
    req: QueryRequest,
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    res = nl_search_engine.parse_and_execute(req.query, org_id=tenant_id)
    if isinstance(res, dict) and "results" in res:
        res["results"] = [
            r for r in res["results"]
            if (r.get("orgId") or r.get("org_id") or "ORG-CYBERSHARK") == tenant_id
        ]
    return res


@router.post("/investigate", dependencies=[Depends(require_permission("VIEW_EVENTS"))])
def ask_ai_analyst(
    req: QueryRequest,
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return ai_analyst_engine.investigate(req.query, org_id=tenant_id, prefer_local=req.preferLocal)


@router.get("/providers")
def list_ai_providers(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return {
        "orgId": tenant_id,
        "supportedProviders": list(SUPPORTED_PROVIDERS),
        "providers": [p.to_dict() for p in list_tenant_providers(db, tenant_id)],
    }


@router.post("/providers", status_code=status.HTTP_201_CREATED)
def create_ai_provider(
    req: ProviderCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_SETTINGS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    ptype = req.providerType.strip().lower()
    if ptype not in SUPPORTED_PROVIDERS:
        raise HTTPException(400, f"Unsupported providerType '{req.providerType}'")
    adapter = get_provider_adapter(ptype)
    is_local = req.isLocal if req.isLocal is not None else (ptype in ("ollama", "local"))
    hc = adapter.health_check(
        model_name=req.modelName,
        api_key=req.apiKey or "",
        endpoint_url=req.endpointUrl,
        timeout_seconds=3.0,
    )
    row = AIProviderConfigModel(
        id=f"AIP-{uuid.uuid4().hex[:8].upper()}",
        org_id=tenant_id,
        provider_type=ptype,
        display_name=req.displayName.strip(),
        model_name=req.modelName.strip(),
        model_version=(req.modelVersion or "default").strip(),
        endpoint_url=req.endpointUrl.strip() if req.endpointUrl else None,
        api_key_encrypted=encrypt_ai_secret(req.apiKey) if req.apiKey else None,
        priority=req.priority,
        is_enabled=req.isEnabled,
        is_local=is_local,
        timeout_seconds=req.timeoutSeconds,
        max_tokens=req.maxTokens,
        health_status=hc.get("status", "UNCONFIGURED"),
        last_latency_ms=hc.get("latencyMs"),
        last_error=hc.get("error"),
        last_checked_at=dt.datetime.now(dt.timezone.utc),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_audit_event(
        db,
        current_user.name or current_user.id,
        current_user.role,
        "AI_PROVIDER_CONFIGURED",
        "AI_PROVIDER",
        row.id,
        org_id=tenant_id,
        metadata={"providerType": ptype, "modelName": row.model_name, "isLocal": is_local},
    )
    return row.to_dict()


@router.patch("/providers/{provider_id}")
def update_ai_provider(
    provider_id: str,
    req: ProviderUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_SETTINGS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    row = db.query(AIProviderConfigModel).filter(AIProviderConfigModel.id == provider_id).first()
    if not row:
        raise HTTPException(404, "AI provider configuration not found")
    verify_tenant_access(row.org_id, tenant_id)
    if req.displayName is not None:
        row.display_name = req.displayName.strip()
    if req.modelName is not None:
        row.model_name = req.modelName.strip()
    if req.modelVersion is not None:
        row.model_version = req.modelVersion.strip()
    if req.endpointUrl is not None:
        row.endpoint_url = req.endpointUrl.strip() or None
    if req.apiKey is not None:
        row.api_key_encrypted = encrypt_ai_secret(req.apiKey) if req.apiKey else None
    if req.priority is not None:
        row.priority = req.priority
    if req.isEnabled is not None:
        row.is_enabled = req.isEnabled
    if req.timeoutSeconds is not None:
        row.timeout_seconds = req.timeoutSeconds
    if req.maxTokens is not None:
        row.max_tokens = req.maxTokens
    db.commit()
    db.refresh(row)
    log_audit_event(
        db,
        current_user.name or current_user.id,
        current_user.role,
        "AI_PROVIDER_UPDATED",
        "AI_PROVIDER",
        row.id,
        org_id=tenant_id,
        metadata={"modelName": row.model_name, "isEnabled": row.is_enabled},
    )
    return row.to_dict()


@router.delete("/providers/{provider_id}")
def delete_ai_provider(
    provider_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_SETTINGS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    row = db.query(AIProviderConfigModel).filter(AIProviderConfigModel.id == provider_id).first()
    if not row:
        raise HTTPException(404, "AI provider configuration not found")
    verify_tenant_access(row.org_id, tenant_id)
    if row.provider_type == "local":
        raise HTTPException(400, "Built-in local deterministic fallback provider cannot be deleted")
    db.delete(row)
    db.commit()
    return {"deleted": True, "providerId": provider_id}


@router.post("/providers/{provider_id}/health")
def check_ai_provider_health(
    provider_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    row = db.query(AIProviderConfigModel).filter(AIProviderConfigModel.id == provider_id).first()
    if not row:
        raise HTTPException(404, "AI provider configuration not found")
    verify_tenant_access(row.org_id, tenant_id)
    adapter = get_provider_adapter(row.provider_type)
    hc = adapter.health_check(
        model_name=row.model_name,
        api_key=decrypt_ai_secret(row.api_key_encrypted),
        endpoint_url=row.endpoint_url,
        timeout_seconds=min(5.0, float(row.timeout_seconds or 5.0)),
    )
    row.health_status = hc.get("status", "OFFLINE")
    row.last_latency_ms = hc.get("latencyMs")
    row.last_error = hc.get("error")
    row.last_checked_at = dt.datetime.now(dt.timezone.utc)
    db.commit()
    db.refresh(row)
    return {"provider": row.to_dict(), "health": hc}


@router.post("/redact-preview")
def preview_ai_redaction(
    req: RedactPreviewRequest,
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
):
    return {"redacted": redact_for_ai(req.payload)}


@router.get("/usage")
def get_ai_usage_metrics(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("BASIC_AI_QUERY")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rows = db.query(AIUsageMetricModel).filter(AIUsageMetricModel.org_id == tenant_id).all()
    by_provider: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        b = by_provider.setdefault(r.provider_type, {"calls": 0, "tokens": 0, "costUsd": 0.0, "fallbacks": 0, "cacheHits": 0})
        b["calls"] += 1
        b["tokens"] += int(r.total_tokens or 0)
        b["costUsd"] = round(b["costUsd"] + float(r.estimated_cost_usd or 0.0), 6)
        if r.fallback_used:
            b["fallbacks"] += 1
        if r.cache_hit:
            b["cacheHits"] += 1
    return {
        "orgId": tenant_id,
        "totalCalls": len(rows),
        "totalTokens": sum(int(r.total_tokens or 0) for r in rows),
        "totalCostUsd": round(sum(float(r.estimated_cost_usd or 0.0) for r in rows), 6),
        "cacheHits": sum(1 for r in rows if r.cache_hit),
        "fallbacks": sum(1 for r in rows if r.fallback_used),
        "byProvider": by_provider,
    }


@router.get("/evaluation")
def list_evaluation_samples(
    datasetSplit: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    q = db.query(EvaluationSampleModel).filter(EvaluationSampleModel.org_id == tenant_id)
    if datasetSplit and datasetSplit.lower() in ("tuning", "holdout"):
        q = q.filter(EvaluationSampleModel.dataset_split == datasetSplit.lower())
    rows = q.order_by(EvaluationSampleModel.created_at.desc()).limit(500).all()
    return {
        "orgId": tenant_id,
        "samples": [r.to_dict() for r in rows],
        "metrics": compute_ai_performance_dashboard(db, tenant_id, dataset_split=datasetSplit),
    }


@router.post("/evaluation/samples", status_code=status.HTTP_201_CREATED)
def add_evaluation_sample(
    req: EvaluationSampleRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("REVIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    try:
        row = record_evaluation_sample(
            db,
            tenant_id,
            dataset_split=req.datasetSplit,
            ground_truth_label=req.groundTruthLabel,
            predicted_label=req.predictedLabel,
            evaluation_category=req.evaluationCategory,
            event_id=req.eventId,
            alert_id=req.alertId,
            analyst_time_seconds=req.analystTimeSeconds,
            ai_time_seconds=req.aiTimeSeconds,
            model_version=req.modelVersion or "2.0.0",
            reviewed_by=current_user.name or current_user.id,
            notes=req.notes,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    log_audit_event(
        db,
        current_user.id,
        current_user.role,
        "AI_EVALUATION_SAMPLE_RECORDED",
        "AI_EVALUATION",
        row.id,
        org_id=tenant_id,
        metadata={"split": row.dataset_split, "category": row.evaluation_category},
    )
    return row.to_dict()


@router.get("/performance")
def get_ai_performance_metrics(
    datasetSplit: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return compute_ai_performance_dashboard(db, tenant_id, dataset_split=datasetSplit)
