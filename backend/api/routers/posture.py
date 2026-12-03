import datetime
import json
from typing import Dict, List, Any, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import (
    AlertModel,
    IncidentModel,
    AssetModel,
    ConnectorModel,
    DetectionRuleModel,
    ForwarderModel,
    UserModel,
)
from backend.api.deps import get_current_user, get_current_tenant_id
from backend.engine.event_store import event_store
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand

router = APIRouter(prefix="/posture", tags=["Security Posture"])

@router.get("")
@router.get("/metrics")
def get_security_posture_metrics(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Splunk Enterprise Security inspired Security Posture Key Indicators & Visualizations.
    100% database & engine backed - zero fabricated counts.
    """
    # 1. Alerts & Notables Breakdown
    alerts_query = db.query(AlertModel).filter(AlertModel.org_id == tenant_id)
    all_alerts = alerts_query.all()
    
    # Urgent / Severity breakdown
    urgency_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for a in all_alerts:
        sev = (a.severity or "medium").lower()
        if sev in urgency_counts:
            urgency_counts[sev] += 1

    # Domain Notables
    domain_counts = {
        "access": sum(1 for a in all_alerts if "access" in (a.category or "").lower() or "auth" in (a.category or "").lower()),
        "endpoint": sum(1 for a in all_alerts if "endpoint" in (a.category or "").lower() or "process" in (a.category or "").lower() or "powershell" in (a.title or "").lower()),
        "network": sum(1 for a in all_alerts if "network" in (a.category or "").lower() or "c2" in (a.category or "").lower() or "firewall" in (a.source or "").lower()),
        "identity": sum(1 for a in all_alerts if "identity" in (a.category or "").lower() or "credential" in (a.category or "").lower()),
        "audit": sum(1 for a in all_alerts if "audit" in (a.category or "").lower() or "policy" in (a.category or "").lower()),
        "threat": sum(1 for a in all_alerts if "threat" in (a.category or "").lower() or "c2" in (a.category or "").lower()),
        "uba": sum(1 for a in all_alerts if "behavior" in (a.category or "").lower() or "anomaly" in (a.category or "").lower()),
    }

    # 2. Critical Open Incidents
    critical_open_incidents = db.query(IncidentModel).filter(
        IncidentModel.org_id == tenant_id,
        IncidentModel.status != "CLOSED",
        IncidentModel.severity.in_(["critical", "high"])
    ).count()

    # 3. Active Assets
    active_assets = db.query(AssetModel).filter(
        AssetModel.org_id == tenant_id,
        AssetModel.status == "ONLINE"
    ).count()

    # 4. Connected Data Sources (Connectors + Genuine Enrolled Forwarders)
    connectors = db.query(ConnectorModel).filter(ConnectorModel.org_id == tenant_id).all()
    forwarders = db.query(ForwarderModel).filter(ForwarderModel.org_id == tenant_id).all()
    connected_forwarders = sum(1 for f in forwarders if f.status in ("CONNECTED", "TELEMETRY_ACTIVE", "ACTIVE", "ENROLLED"))
    connected_sources = sum(1 for c in connectors if c.status == "CONNECTED") + connected_forwarders
    total_eps = event_store.get_real_eps()

    # 5. Detection Rule Health (guard against None precision_score)
    rules = db.query(DetectionRuleModel).filter(DetectionRuleModel.org_id == tenant_id).all()
    enabled_rules = sum(1 for r in rules if r.status == "ENABLED")
    scored_rules = [r.precision_score for r in rules if r.precision_score is not None]
    avg_precision = round(sum(scored_rules) / len(scored_rules), 1) if scored_rules else 0.0

    # 6. Top Notable Events
    notable_event_map = {}
    for a in all_alerts:
        notable_event_map[a.title] = notable_event_map.get(a.title, 0) + 1
    top_notable_events = [
        {"title": k, "count": v, "severity": next((a.severity for a in all_alerts if a.title == k), "high")}
        for k, v in sorted(notable_event_map.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    # 7. Top Notable Sources
    source_map = {}
    for a in all_alerts:
        source_map[a.source] = source_map.get(a.source, 0) + 1
    top_notable_sources = [
        {"source": k, "count": v}
        for k, v in sorted(source_map.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    # 8. MITRE ATT&CK Matrix Coverage (computed strictly from real rules & alerts in DB)
    tactic_map: Dict[str, set] = {}
    for r in rules:
        if r.status == "ENABLED":
            try:
                tactics = json.loads(r.mitre_tactics) if r.mitre_tactics else []
            except Exception:
                tactics = []
            try:
                techs = json.loads(r.mitre_techniques) if r.mitre_techniques else []
            except Exception:
                techs = []
            if not techs and r.technique_id:
                techs = [r.technique_id]
            for tactic in tactics:
                for tech in techs:
                    tactic_map.setdefault(tactic, set()).add(tech)
    for a in all_alerts:
        if a.mitre_tactic and a.technique_id:
            label = f"{a.technique_id} - {a.mitre_technique}" if a.mitre_technique else a.technique_id
            tactic_map.setdefault(a.mitre_tactic, set()).add(label)

    mitre_coverage = [
        {
            "tactic": tactic,
            "coverageCount": len(techniques),
            "techniques": sorted(techniques),
        }
        for tactic, techniques in sorted(tactic_map.items())
    ]

    # 9. Time Trend (Notables over past 6 hours from actual alerts)
    now = datetime.datetime.now(datetime.timezone.utc)
    notables_over_time = []
    for h in range(6, -1, -1):
        bucket_start = now - datetime.timedelta(hours=h)
        bucket_end = bucket_start + datetime.timedelta(hours=1)
        bucket_time = bucket_start.strftime("%H:00")
        
        crit = 0
        high = 0
        med = 0
        low = 0
        for a in all_alerts:
            a_ts = a.timestamp
            if a_ts:
                if a_ts.tzinfo is None:
                    a_ts = a_ts.replace(tzinfo=datetime.timezone.utc)
                if bucket_start <= a_ts < bucket_end:
                    s = (a.severity or "").lower()
                    if s == "critical":
                        crit += 1
                    elif s == "high":
                        high += 1
                    elif s == "medium":
                        med += 1
                    elif s == "low":
                        low += 1
        notables_over_time.append({
            "time": bucket_time,
            "critical": crit,
            "high": high,
            "medium": med,
            "low": low,
        })

    _, total_tenant_events = event_store.query_events(org_id=tenant_id, limit=1)
    _, endpoint_event_count = event_store.query_events(source_type="ENDPOINT_FORWARDER", org_id=tenant_id, limit=1)
    _, platform_audit_count = event_store.query_events(source_type="INTERNAL_PLATFORM_AUDIT", org_id=tenant_id, limit=1)
    quarantined_count = len(event_store.get_quarantined_events(org_id=tenant_id))

    return {
        "success": True,
        "tenantId": tenant_id,
        "keyIndicators": {
            "accessNotables": domain_counts["access"],
            "endpointNotables": domain_counts["endpoint"],
            "networkNotables": domain_counts["network"],
            "identityNotables": domain_counts["identity"],
            "auditNotables": domain_counts["audit"],
            "threatNotables": domain_counts["threat"],
            "ubaNotables": domain_counts["uba"],
            "criticalOpenIncidents": critical_open_incidents,
            "activeAssets": active_assets,
            "connectedDataSources": connected_sources,
            "connectedForwarders": connected_forwarders,
            "ingestionEventsPerSecond": total_eps,
            "detectionRuleHealth": {
                "totalRules": len(rules),
                "enabledRules": enabled_rules,
                "averagePrecision": avg_precision,
            },
        },
        "notablesByUrgency": urgency_counts,
        "notablesOverTime": notables_over_time,
        "topNotableEvents": top_notable_events,
        "topNotableSources": top_notable_sources,
        "mitreCoverage": mitre_coverage,
        "totalIndexedEvents": total_tenant_events,
        "endpointEventCount": endpoint_event_count,
        "platformAuditEventCount": platform_audit_count,
        "quarantinedEventCount": quarantined_count,
    }


@router.get("/sca/{agent_id}")
async def get_agent_sca_policies(
    agent_id: str,
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Fetch live Security Configuration Assessment (CIS Benchmark) policy summaries from CyberShark Engine."""
    try:
        res = await wazuh_client.get_sca_policies(agent_id)
        data = res.get("data") or {}
        policies = []
        for p in data.get("affected_items", []):
            policies.append({
                "policyId": p.get("policy_id"),
                "name": sanitize_engine_brand(p.get("name") or p.get("policy_id")),
                "description": sanitize_engine_brand(p.get("description") or ""),
                "score": p.get("score"),
                "pass": p.get("pass", 0),
                "fail": p.get("fail", 0),
                "invalid": p.get("invalid", 0),
                "totalChecks": p.get("total_checks", 0),
                "endScan": p.get("end_scan"),
                "hashFile": p.get("hash_file"),
            })
        return {
            "orgId": tenant_id,
            "agentId": agent_id,
            "engine_connected": True,
            "engine_error": None,
            "policies": policies,
        }
    except Exception as exc:
        return {
            "orgId": tenant_id,
            "agentId": agent_id,
            "engine_connected": False,
            "engine_error": sanitize_engine_brand(exc),
            "policies": [],
        }


@router.get("/sca/{agent_id}/checks/{policy_id}")
async def get_agent_sca_checks(
    agent_id: str,
    policy_id: str,
    result: Optional[str] = None,
    limit: int = 500,
    offset: int = 0,
    current_user: UserModel = Depends(get_current_user),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """Fetch individual pass/fail/not-applicable CIS checks for a policy and endpoint."""
    try:
        res = await wazuh_client.get_sca_checks(agent_id, policy_id, limit=limit, offset=offset, result=result)
        data = res.get("data") or {}
        checks = []
        for c in data.get("affected_items", []):
            checks.append({
                "id": c.get("id"),
                "policyId": c.get("policy_id") or policy_id,
                "title": sanitize_engine_brand(c.get("title") or ""),
                "description": sanitize_engine_brand(c.get("description") or ""),
                "rationale": sanitize_engine_brand(c.get("rationale") or ""),
                "remediation": sanitize_engine_brand(c.get("remediation") or ""),
                "command": c.get("command"),
                "result": str(c.get("result") or "not applicable").lower(),
                "compliance": c.get("compliance") or [],
            })
        return {
            "orgId": tenant_id,
            "agentId": agent_id,
            "policyId": policy_id,
            "engine_connected": True,
            "engine_error": None,
            "total": data.get("total_affected_items", len(checks)),
            "checks": checks,
        }
    except Exception as exc:
        return {
            "orgId": tenant_id,
            "agentId": agent_id,
            "policyId": policy_id,
            "engine_connected": False,
            "engine_error": sanitize_engine_brand(exc),
            "total": 0,
            "checks": [],
        }
