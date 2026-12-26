"""
CyberShark Defense — Detection Engineering & Alerts Router
Supports 4 rule types (SINGLE_EVENT, THRESHOLD, SEQUENCE, WATCHLIST), live Rule Test / Dry-Run
against OpenSearch/EventStore, enable/disable toggles, cooldowns, allowlists, and RBA metrics.
"""

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional
from fastapi import Query, APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.deps import get_current_tenant_id, get_current_user, require_permission, verify_tenant_access
from backend.database.models import AlertModel, AssetModel, DetectionRuleModel, ModelFeedbackModel, UserModel
from backend.database.session import get_db
from backend.engine.audit_logger import log_audit_event
from backend.engine.csql_engine import csql_engine, eval_bool_ast
from backend.engine.detection_engine import detection_engine
from backend.engine.event_store import event_store
from backend.engine.ueba import UEBA_ANOMALY_RISK, analyze_user_behaviour, compute_entity_risk, risk_level, utc_window_start
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand

router = APIRouter(tags=["Detections & Detection Engineering"])


class RuleCreateRequest(BaseModel):
    name: str
    description: str
    severity: str = "high"
    ruleType: str = "SINGLE_EVENT"  # SINGLE_EVENT, THRESHOLD, SEQUENCE, WATCHLIST, CSQL, SIGMA
    logic: str
    schedule: str = "*/5 * * * *"
    cooldownSeconds: int = 180
    allowlist: Optional[List[Any]] = []
    ruleConfig: Optional[Dict[str, Any]] = {}
    techniqueId: Optional[str] = "T1059.001"
    mitreTactics: Optional[List[str]] = ["Execution"]
    mitreTechniques: Optional[List[str]] = ["PowerShell"]
    falsePositiveGuidance: Optional[str] = "Legitimate administrative automation scripts."
    investigationSteps: Optional[List[str]] = ["Verify process tree", "Check parent process"]


class RuleUpdateRequest(BaseModel):
    status: Optional[str] = None
    logic: Optional[str] = None
    severity: Optional[str] = None
    schedule: Optional[str] = None
    cooldownSeconds: Optional[int] = None
    allowlist: Optional[List[Any]] = None
    ruleConfig: Optional[Dict[str, Any]] = None


class DryRunRuleRequest(BaseModel):
    logic: str
    ruleType: str = "SINGLE_EVENT"
    timeRange: str = "Last 24 Hours"
    allowlist: Optional[List[Any]] = []


class FeedbackSubmitRequest(BaseModel):
    ruleId: Optional[str] = None
    incidentId: Optional[str] = None
    feedbackType: str
    comment: Optional[str] = ""
    notes: Optional[str] = None


@router.get("/detections")
@router.get("/alerts")
def get_alerts(
    limit: int | None = Query(None, ge=1, le=1000),
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    alerts = db.query(AlertModel).filter(AlertModel.org_id == tenant_id).order_by(AlertModel.timestamp.desc()).limit(limit).all()
    return [a.to_dict() for a in alerts]


@router.get("/alerts/{alert_id}")
def get_alert_by_id(
    alert_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    alert = db.query(AlertModel).filter(AlertModel.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    verify_tenant_access(alert.org_id, tenant_id)
    return alert.to_dict()


@router.get("/detection-engine/rules")
@router.get("/detections/rules")
def get_detection_rules(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rules = db.query(DetectionRuleModel).filter(DetectionRuleModel.org_id == tenant_id).all()
    return [r.to_dict() for r in rules]


@router.post("/detection-engine/rules")
def create_detection_rule(
    req: RuleCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rid = f"DET-{uuid.uuid4().hex[:6].upper()}"
    new_r = DetectionRuleModel(
        id=rid,
        org_id=tenant_id,
        name=req.name,
        description=req.description,
        author=current_user.name,
        severity=req.severity,
        confidence=0.0,
        mitre_tactics=json.dumps(req.mitreTactics or []),
        mitre_techniques=json.dumps(req.mitreTechniques or []),
        technique_id=req.techniqueId or "T1059",
        rule_type=req.ruleType.upper(),
        logic=req.logic,
        schedule=req.schedule,
        cooldown_seconds=req.cooldownSeconds,
        allowlist_json=json.dumps(req.allowlist or []),
        rule_config_json=json.dumps(req.ruleConfig or {}),
        status="ENABLED",
        false_positive_guidance=req.falsePositiveGuidance or "",
        investigation_steps=json.dumps(req.investigationSteps or []),
        version="1.0.0",
        true_positives=0,
        false_positives=0,
        alert_count=0,
    )
    db.add(new_r)
    db.commit()
    db.refresh(new_r)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="DETECTION_RULE_CREATED",
        entity_type="DETECTION_RULE",
        entity_id=rid,
        org_id=tenant_id,
        metadata={"name": req.name, "ruleType": req.ruleType, "severity": req.severity},
    )
    return new_r.to_dict()


@router.put("/detection-engine/rules/{rule_id}")
def update_detection_rule(
    rule_id: str,
    req: RuleUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    verify_tenant_access(rule.org_id, tenant_id)

    if req.status:
        rule.status = req.status.upper()
    if req.logic:
        rule.logic = req.logic
    if req.severity:
        rule.severity = req.severity.lower()
    if req.schedule:
        rule.schedule = req.schedule
    if req.cooldownSeconds is not None:
        rule.cooldown_seconds = req.cooldownSeconds
    if req.allowlist is not None:
        rule.allowlist_json = json.dumps(req.allowlist)
    if req.ruleConfig is not None:
        rule.rule_config_json = json.dumps(req.ruleConfig)

    # Bump semantic patch version & record change history (B08)
    parts = (rule.version or "1.0.0").split(".")
    try:
        rule.version = f"{parts[0]}.{parts[1]}.{int(parts[2]) + 1}" if len(parts) == 3 else f"{rule.version or '1.0'}.1"
    except Exception:
        rule.version = f"{rule.version or '1.0.0'}.1"
    try:
        hist = json.loads(rule.approval_history or "[]")
    except Exception:
        hist = []
    hist.append({
        "version": rule.version,
        "updatedBy": current_user.name or current_user.email,
        "at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    })
    rule.approval_history = json.dumps(hist[-25:])

    db.commit()
    db.refresh(rule)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="DETECTION_RULE_UPDATED",
        entity_type="DETECTION_RULE",
        entity_id=rule_id,
        org_id=tenant_id,
        metadata={"status": rule.status, "severity": rule.severity, "version": rule.version},
    )
    return rule.to_dict()


@router.patch("/detection-engine/rules/{rule_id}/toggle")
def toggle_detection_rule(
    rule_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    verify_tenant_access(rule.org_id, tenant_id)
    rule.status = "DISABLED" if (rule.status or "ENABLED").upper() == "ENABLED" else "ENABLED"
    db.commit()
    db.refresh(rule)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="DETECTION_RULE_TOGGLED",
        entity_type="DETECTION_RULE",
        entity_id=rule_id,
        org_id=tenant_id,
        metadata={"status": rule.status},
    )
    return rule.to_dict()


def _legacy_expr_to_csql(logic: str) -> str:
    import re as _re
    s = (logic or "search *").strip()
    s = _re.sub(r"\b([A-Za-z0-9_.]+)\s+contains\s+'([^']*)'", r'\1="*\2*"', s, flags=_re.I)
    s = _re.sub(r'\b([A-Za-z0-9_.]+)\s+contains\s+"([^"]*)"', r'\1="*\2*"', s, flags=_re.I)
    s = s.replace(" == ", "=").replace("==", "=")
    s = _re.sub(r"\band\b", "AND", s, flags=_re.I)
    s = _re.sub(r"\bor\b", "OR", s, flags=_re.I)
    s = _re.sub(r"\bnot\b", "NOT", s, flags=_re.I)
    return s


def _run_dry_run_query(logic: str, rule_type: str, tenant_id: str, time_range: str, allowlist: List[Any]) -> Dict[str, Any]:
    r_type = (rule_type or "CSQL").upper()
    raw_logic = logic or ""
    if r_type == "SIGMA":
        if "detection:" in raw_logic or "title:" in raw_logic:
            from backend.engine.sigma_compiler import validate_and_compile_sigma
            sig = validate_and_compile_sigma(raw_logic)
            if not sig.get("valid"):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=sig.get("error", "Invalid Sigma rule YAML"))
            query_str = sig["compiledCsql"]
        else:
            query_str = _legacy_expr_to_csql(raw_logic)
    else:
        query_str = 'search exists(watchlist_hits)' if r_type == "WATCHLIST" else (raw_logic or "search *")
    res = csql_engine.execute(query_str, org_id=tenant_id, time_range=time_range)
    if not res.get("success"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res.get("error", "Invalid rule logic"))
    matches = res.get("results", [])
    if allowlist:
        filtered = []
        for m in matches:
            excluded = False
            for al in allowlist:
                if isinstance(al, dict) and al.get("field") and str(al.get("value", "")).lower() in str(m.get(al["field"], "")).lower():
                    excluded = True
                    break
            if not excluded:
                filtered.append(m)
        matches = filtered
    return {"matches": matches, "took_ms": res.get("took_ms", 0.0)}


@router.post("/detection-engine/rules/dry-run")
def dry_run_unsaved_rule(
    req: DryRunRuleRequest,
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Dry-run unsaved detection logic against historical OpenSearch/EventStore logs without emitting alerts."""
    out = _run_dry_run_query(req.logic, req.ruleType, tenant_id, req.timeRange, req.allowlist or [])
    return {
        "success": True,
        "matchedCount": len(out["matches"]),
        "matches": out["matches"][:25],
        "executionTimeMs": out["took_ms"],
    }


@router.post("/detection-engine/rules/{rule_id}/test")
def test_detection_rule(
    rule_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Real dry-run evaluation of persisted rule against indexed logs (no simulated responses)."""
    rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    verify_tenant_access(rule.org_id, tenant_id)
    allowlist = json.loads(getattr(rule, "allowlist_json", "[]") or "[]")
    out = _run_dry_run_query(rule.logic, rule.rule_type, tenant_id, "Last 24 Hours", allowlist)
    return {
        "success": True,
        "ruleId": rule_id,
        "ruleName": rule.name,
        "matchedCount": len(out["matches"]),
        "matches": out["matches"][:20],
        "precisionEstimated": rule.precision_score,
        "executionTimeMs": out["took_ms"],
    }


class SigmaImportRequest(BaseModel):
    yamlContent: str
    autoActivate: bool = False  # Unvalidated external content MUST remain DISABLED unless validated & explicitly approved


@router.post("/detection-engine/sigma/import")
def import_sigma_rule(
    req: SigmaImportRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Parse & validate Sigma YAML; quarantined as DISABLED unless validated AND caller holds APPROVE_RULES."""
    from backend.engine.sigma_compiler import validate_and_compile_sigma
    compiled = validate_and_compile_sigma(req.yamlContent)
    if not compiled.get("valid"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=compiled.get("error", "Invalid Sigma rule"))
    from backend.api.deps import effective_permissions
    can_approve = "APPROVE_RULES" in effective_permissions(current_user)
    desired_status = "ENABLED" if (req.autoActivate and can_approve) else "DISABLED"
    rid = f"SIG-{uuid.uuid4().hex[:6].upper()}"
    rule = DetectionRuleModel(
        id=rid,
        org_id=tenant_id,
        name=compiled["title"][:256],
        description=compiled["description"],
        author=current_user.name or current_user.email,
        severity=compiled["severity"],
        rule_type="SIGMA",
        logic=req.yamlContent,
        technique_id=compiled["techniqueId"],
        mitre_tactics=json.dumps(compiled["mitreTactics"]),
        mitre_techniques=json.dumps(compiled["mitreTechniques"]),
        rule_config_json=json.dumps({"compiledCsql": compiled["compiledCsql"], "validationState": "VALIDATED", "logsource": compiled["logsource"]}),
        status=desired_status,
        version="1.0.0",
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="SIGMA_RULE_IMPORTED",
        entity_type="DETECTION_RULE",
        entity_id=rid,
        org_id=tenant_id,
        metadata={"title": rule.name, "status": desired_status, "compiledCsql": compiled["compiledCsql"]},
    )
    out = rule.to_dict()
    out["compiledCsql"] = compiled["compiledCsql"]
    return out


@router.post("/detection-engine/evaluate-scheduled")
def run_scheduled_detections(
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    return detection_engine.evaluate_scheduled_rules(org_id=tenant_id)


@router.post("/detections/feedback")
def submit_detection_feedback(
    req: FeedbackSubmitRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    fb_id = f"FB-{uuid.uuid4().hex[:6].upper()}"
    rule = None
    if req.ruleId:
        rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == req.ruleId, DetectionRuleModel.org_id == tenant_id).first()
    fb_text = (req.comment if req.comment is not None and req.comment != "" else (req.notes or "")).strip()
    proposal = {
        "suggestedFilter": f"review allowlist/threshold for rule {req.ruleId or 'general'}",
        "targetRuleId": req.ruleId,
        "allowlistCandidate": fb_text if req.feedbackType == "FALSE_POSITIVE" else "",
        "reasoning": f"Analyst {current_user.name} submitted {req.feedbackType} disposition: {fb_text or 'manual review'}.",
    }
    fb = ModelFeedbackModel(
        id=fb_id,
        org_id=tenant_id,
        rule_id=req.ruleId,
        incident_id=req.incidentId,
        feedback_type=req.feedbackType,
        analyst_id=current_user.id,
        proposal_json=json.dumps(proposal),
        status="PENDING_REVIEW",
        backtest_metrics_json=json.dumps({"recorded": True, "backtestCompleted": False}),
    )
    db.add(fb)
    if rule:
        if req.feedbackType == "TRUE_POSITIVE":
            rule.true_positives = (rule.true_positives or 0) + 1
        elif req.feedbackType == "FALSE_POSITIVE":
            rule.false_positives = (rule.false_positives or 0) + 1
        total = (rule.true_positives or 0) + (rule.false_positives or 0)
        if total > 0:
            rule.precision_score = round((rule.true_positives / total) * 100, 1)
    db.commit()
    db.refresh(fb)
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="DETECTION_FEEDBACK_SUBMITTED",
        entity_type="MODEL_FEEDBACK",
        entity_id=fb_id,
        org_id=tenant_id,
        metadata={"ruleId": req.ruleId, "feedbackType": req.feedbackType},
    )
    return fb.to_dict()


@router.get("/detection-engine/proposals")
def get_self_learning_proposals(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    proposals = db.query(ModelFeedbackModel).filter(ModelFeedbackModel.org_id == tenant_id).all()
    return [p.to_dict() for p in proposals]


@router.post("/detection-engine/proposals/{proposal_id}/backtest", dependencies=[Depends(require_permission("MANAGE_RULES"))])
def run_proposal_backtest(
    proposal_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    proposal = db.query(ModelFeedbackModel).filter(ModelFeedbackModel.id == proposal_id).first()
    if not proposal:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Proposal not found")
    verify_tenant_access(proposal.org_id, tenant_id)
    events, total_ev = event_store.query_events(org_id=tenant_id, limit=5000)
    prop_data = json.loads(proposal.proposal_json or "{}")
    candidate = str(prop_data.get("allowlistCandidate") or "").strip().lower()
    rule_id = proposal.rule_id
    rule_obj = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == rule_id, DetectionRuleModel.org_id == tenant_id).first() if rule_id else None
    all_alerts = db.query(AlertModel).filter(AlertModel.org_id == tenant_id).order_by(AlertModel.timestamp.desc()).limit(1000).all()
    if rule_obj:
        rname_l = (rule_obj.name or "").lower()
        rule_alerts = [a for a in all_alerts if rname_l in (a.title or "").lower() or rname_l in (a.description or "").lower()]
    else:
        rule_alerts = all_alerts
    suppressed = sum(
        1 for a in rule_alerts
        if candidate and candidate in f"{a.title or ''} {a.description or ''} {a.asset_hostname or ''} {a.source or ''}".lower()
    )
    fp_red = f"{round((suppressed / max(len(rule_alerts), 1)) * 100, 1)}%" if rule_alerts else "0.0%"
    metrics = {
        "historicalEventsEvaluated": total_ev,
        "historicalEventsTested": len(events),
        "baselineAlerts": len(rule_alerts),
        "matchedSuppressed": suppressed,
        "falsePositiveReduction": fp_red,
        "backtestCompleted": True,
        "status": "BACKTEST_COMPLETED",
    }
    proposal.backtest_metrics_json = json.dumps(metrics)
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="DETECTION_PROPOSAL_BACKTESTED",
        entity_type="MODEL_FEEDBACK",
        entity_id=proposal_id,
        org_id=tenant_id,
        metadata=metrics,
    )
    return metrics


@router.post("/detection-engine/proposals/{proposal_id}/apply", dependencies=[Depends(require_permission("APPROVE_RULES"))])
def apply_proposal(
    proposal_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("APPROVE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    proposal = db.query(ModelFeedbackModel).filter(ModelFeedbackModel.id == proposal_id).first()
    if not proposal:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Proposal not found")
    verify_tenant_access(proposal.org_id, tenant_id)
    bt = json.loads(proposal.backtest_metrics_json or "{}")
    if bt.get("status") != "BACKTEST_COMPLETED":
        raise HTTPException(status_code=400, detail="Run backtest evaluation before approving & deploying proposal.")
    prop_data = json.loads(proposal.proposal_json or "{}")
    if proposal.rule_id and prop_data.get("allowlistCandidate"):
        rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == proposal.rule_id, DetectionRuleModel.org_id == tenant_id).first()
        if rule:
            allow = json.loads(rule.allowlist_json or "[]")
            prop_data["previousAllowlist"] = list(allow)
            if prop_data["allowlistCandidate"] not in allow:
                allow.append(prop_data["allowlistCandidate"])
                rule.allowlist_json = json.dumps(allow)
            proposal.proposal_json = json.dumps(prop_data)
    proposal.status = "APPLIED"
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="DETECTION_PROPOSAL_APPLIED",
        entity_type="MODEL_FEEDBACK",
        entity_id=proposal_id,
        org_id=tenant_id,
        metadata={"ruleId": proposal.rule_id},
    )
    return {"success": True, "status": "APPLIED"}


@router.post("/detection-engine/proposals/{proposal_id}/rollback", dependencies=[Depends(require_permission("APPROVE_RULES"))])
def rollback_proposal(
    proposal_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("APPROVE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    proposal = db.query(ModelFeedbackModel).filter(ModelFeedbackModel.id == proposal_id).first()
    if not proposal:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Proposal not found")
    verify_tenant_access(proposal.org_id, tenant_id)
    prop_data = json.loads(proposal.proposal_json or "{}")
    if proposal.rule_id and "previousAllowlist" in prop_data:
        rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == proposal.rule_id, DetectionRuleModel.org_id == tenant_id).first()
        if rule:
            rule.allowlist_json = json.dumps(prop_data["previousAllowlist"])
    proposal.status = "ROLLED_BACK"
    db.commit()
    log_audit_event(
        db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="DETECTION_PROPOSAL_ROLLED_BACK",
        entity_type="MODEL_FEEDBACK",
        entity_id=proposal_id,
        org_id=tenant_id,
        metadata={"ruleId": proposal.rule_id},
    )
    return {"success": True, "status": "ROLLED_BACK"}


@router.get("/detection-engine/entity-risk")
def get_entity_risk_scores(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    from collections import defaultdict
    weights = {"critical": 40, "high": 25, "medium": 10, "low": 5, "info": 1}
    alerts = db.query(AlertModel).filter(AlertModel.org_id == tenant_id, AlertModel.status == "OPEN").all()
    entity_scores = defaultdict(lambda: {"riskPoints": 0, "alertCount": 0, "techniques": set()})
    for a in alerts:
        host = a.asset_hostname or "unknown"
        entity_scores[host]["riskPoints"] += weights.get((a.severity or "info").lower(), 5)
        entity_scores[host]["alertCount"] += 1
        if a.technique_id:
            entity_scores[host]["techniques"].add(a.technique_id)

    results = []
    for host, info in sorted(entity_scores.items(), key=lambda kv: kv[1]["riskPoints"], reverse=True):
        score = min(100.0, float(info["riskPoints"]))
        asset = db.query(AssetModel).filter(AssetModel.org_id == tenant_id, AssetModel.hostname == host).first()
        if asset:
            asset.risk_score = score
        results.append({
            "entity": host,
            "riskScore": score,
            "openAlertCount": info["alertCount"],
            "mitreTechniques": sorted(info["techniques"]),
            "type": "host",
            "riskLevel": risk_level(score),
        })
    db.commit()
    # UEBA: users with explainable behavioural anomalies also carry risk (last 24h of telemetry).
    for an in analyze_user_behaviour(_org_events(tenant_id, 24)):
        score = min(100.0, UEBA_ANOMALY_RISK)
        results.append({
            "entity": an["user"], "riskScore": score, "openAlertCount": 1, "mitreTechniques": [an["techniqueId"]],
            "type": "user", "riskLevel": risk_level(score), "uebaAnomaly": an["type"],
        })
    results.sort(key=lambda r: r["riskScore"], reverse=True)
    return {"orgId": tenant_id, "entities": results}


class LogtestRequest(BaseModel):
    event: str
    logFormat: str = "syslog"
    location: str = "stdin"
    token: Optional[str] = None


@router.get("/detection-engine/engine/rules")
async def get_live_engine_rules(
    limit: int = 200,
    offset: int = 0,
    search: Optional[str] = None,
    group: Optional[str] = None,
    level: Optional[str] = None,
    status_filter: Optional[str] = None,
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
):
    """Fetch live detection rules from CyberShark Engine."""
    try:
        res = await wazuh_client.list_rules(
            limit=limit,
            offset=offset,
            search=search,
            group=group,
            level=level,
            status=status_filter,
        )
        data = res.get("data") or {}
        rules = []
        for r in data.get("affected_items", []):
            rules.append({
                "id": r.get("id"),
                "description": sanitize_engine_brand(r.get("description") or ""),
                "level": r.get("level"),
                "groups": r.get("groups") or [],
                "mitre": r.get("mitre") or {},
                "filename": sanitize_engine_brand(r.get("filename") or ""),
                "status": r.get("status") or "enabled",
                "compliance": {
                    "pci_dss": r.get("pci_dss") or [],
                    "gdpr": r.get("gdpr") or [],
                    "hipaa": r.get("hipaa") or [],
                    "nist_800_53": r.get("nist_800_53") or [],
                    "tsc": r.get("tsc") or [],
                },
            })
        return {
            "engine_connected": True,
            "engine_error": None,
            "total": data.get("total_affected_items", len(rules)),
            "rules": rules,
        }
    except Exception as exc:
        return {"engine_connected": False, "engine_error": sanitize_engine_brand(exc), "total": 0, "rules": []}


@router.get("/detection-engine/engine/decoders")
async def get_live_engine_decoders(
    limit: int = 200,
    offset: int = 0,
    search: Optional[str] = None,
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
):
    """Fetch live log decoders from CyberShark Engine."""
    try:
        res = await wazuh_client.list_decoders(limit=limit, offset=offset, search=search)
        data = res.get("data") or {}
        decoders = [
            {
                "name": sanitize_engine_brand(d.get("name") or ""),
                "filename": sanitize_engine_brand(d.get("filename") or ""),
                "position": d.get("position"),
                "status": d.get("status") or "enabled",
                "details": d.get("details") or {},
            }
            for d in data.get("affected_items", [])
        ]
        return {
            "engine_connected": True,
            "engine_error": None,
            "total": data.get("total_affected_items", len(decoders)),
            "decoders": decoders,
        }
    except Exception as exc:
        return {"engine_connected": False, "engine_error": sanitize_engine_brand(exc), "total": 0, "decoders": []}


@router.get("/detection-engine/engine/lists")
async def get_live_engine_cdb_lists(
    filename: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
):
    """Fetch CDB indicator lists from CyberShark Engine."""
    try:
        if filename:
            res = await wazuh_client.get_cdb_list_file(filename)
            return {
                "engine_connected": True,
                "engine_error": None,
                "filename": filename,
                "content": res.get("data"),
            }
        res = await wazuh_client.list_cdb_lists(limit=limit, offset=offset)
        data = res.get("data") or {}
        items = data.get("affected_items", [])
        return {"engine_connected": True, "engine_error": None, "total": data.get("total_affected_items", len(items)), "lists": items}
    except Exception as exc:
        return {"engine_connected": False, "engine_error": sanitize_engine_brand(exc), "total": 0, "lists": []}


@router.post("/detection-engine/logtest")
async def run_engine_logtest(
    req: LogtestRequest,
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
):
    """Execute live raw-log parser & rule matching test against CyberShark Engine."""
    try:
        res = await wazuh_client.run_logtest(
            event=req.event,
            token=req.token,
            log_format=req.logFormat,
            location=req.location,
        )
        data = res.get("data") or {}
        output = data.get("output") if isinstance(data.get("output"), dict) else {}
        rule = output.get("rule") if isinstance(output.get("rule"), dict) else {}
        decoder = output.get("decoder") if isinstance(output.get("decoder"), dict) else {}
        return {
            "engine_connected": True,
            "engine_error": None,
            "token": data.get("token"),
            "alert": data.get("alert", False),
            "decoder": {"name": sanitize_engine_brand(decoder.get("name") or "")} if decoder else None,
            "rule": {
                "id": rule.get("id"),
                "level": rule.get("level"),
                "description": sanitize_engine_brand(rule.get("description") or ""),
                "groups": rule.get("groups") or [],
            } if rule else None,
            "decodedFields": output.get("data") or {},
            "messages": [sanitize_engine_brand(m) for m in (data.get("messages") or [])],
        }
    except Exception as exc:
        return {
            "engine_connected": False,
            "engine_error": sanitize_engine_brand(exc),
            "alert": False,
            "rule": None,
            "decodedFields": {},
        }


class LabelledBacktestSample(BaseModel):
    event: Dict[str, Any]
    isMalicious: bool


class RuleBacktestRequest(BaseModel):
    samples: List[LabelledBacktestSample]
    proposedLogic: Optional[str] = None


@router.get("/detection-engine/metrics")
def get_detection_quality_metrics(
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("VIEW_ALERTS")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rules = db.query(DetectionRuleModel).filter(DetectionRuleModel.org_id == tenant_id).all()
    alerts = db.query(AlertModel).filter(AlertModel.org_id == tenant_id).all()
    feedbacks = db.query(ModelFeedbackModel).filter(ModelFeedbackModel.org_id == tenant_id).all()
    tp = sum(1 for f in feedbacks if f.feedback_type == "TRUE_POSITIVE")
    fp = sum(1 for f in feedbacks if f.feedback_type in ("FALSE_POSITIVE", "BENIGN_POSITIVE"))
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    return {
        "orgId": tenant_id,
        "totalRules": len(rules),
        "totalAlerts": len(alerts),
        "totalDispositions": len(feedbacks),
        "truePositives": tp,
        "falsePositives": fp,
        "precision": precision,
        "latency": detection_engine.get_latency_metrics(),
    }


@router.post("/detection-engine/rules/{rule_id}/backtest")
def backtest_rule_with_labelled_data(
    rule_id: str,
    req: RuleBacktestRequest,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_permission("MANAGE_RULES")),
    tenant_id: str = Depends(get_current_tenant_id),
):
    rule = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
    verify_tenant_access(rule.org_id, tenant_id)
    logic = (req.proposedLogic or rule.logic or "").strip()
    ast = csql_engine.parse(logic)
    if not ast.get("valid") or not ast.get("stages"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid CSQL backtest rule syntax")
    expr = ast["stages"][0]["expr"]

    tp = fp = fn = tn = 0
    for sample in req.samples:
        matched = eval_bool_ast(expr, sample.event)
        if matched and sample.isMalicious:
            tp += 1
        elif matched and not sample.isMalicious:
            fp += 1
        elif not matched and sample.isMalicious:
            fn += 1
        else:
            tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0

    rule.precision_score = round(precision * 100, 2)
    rule.recall_score = round(recall * 100, 2)
    rule.true_positives = tp
    rule.false_positives = fp
    db.commit()
    return {"ruleId": rule_id, "samplesEvaluated": len(req.samples), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall, "f1Score": f1}


def _org_events(tenant_id: str, hours: int) -> List[Dict[str, Any]]:
    evs = event_store.get_events_in_range(start_epoch=utc_window_start(hours), limit=20000)
    return [e for e in evs if (e.get("orgId") or e.get("org_id") or "ORG-CYBERSHARK") == tenant_id]


@router.post("/detection-engine/ueba/analyze")
def run_ueba_analysis(
    hours: int = 24,
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Deterministic, explainable user-behaviour analytics over the last `hours` (1-168) of telemetry."""
    hours = max(1, min(168, hours))
    events = _org_events(tenant_id, hours)
    anomalies = analyze_user_behaviour(events)
    return {"windowHours": hours, "eventsAnalyzed": len(events), "anomaliesDetected": len(anomalies), "anomalies": anomalies}
