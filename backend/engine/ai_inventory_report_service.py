"""
CyberShark Defense — Per-Investigation AI Inventory Report Service (Level-Gated).
Synthesizes executive & technical investigation reports grounded strictly in verified
tenant database history, live CyberShark Engine SysCollector inventory, CVE exposure,
DFIR SHA-256 evidence records, and SOAR response actions.
"""

import datetime
import hashlib
import io
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.api.deps import canonical_role, verify_tenant_access
from backend.config import settings
from backend.database.models import (
    AlertModel,
    AssetModel,
    EvidenceModel,
    ForwarderModel,
    IncidentModel,
    InvestigationInventoryReportModel,
    InvestigationModel,
    SOARActionModel,
    UserModel,
    VulnerabilityModel,
)
from backend.engine.audit_logger import log_audit_event
from backend.engine.event_store import event_store
from backend.infrastructure.opensearch import opensearch_service
from backend.inventory.base import sanitize_engine_brand
from backend.inventory.registry import inventory_registry


SOC_TIER_RANK: Dict[str, int] = {
    "AUDITOR": 0,
    "READ_ONLY": 0,
    "READ_ONLY_AUDITOR": 0,
    "EMPLOYEE": 0,
    "L1_ANALYST": 1,
    "SOC_ANALYST_L1": 1,
    "L2_ANALYST": 2,
    "SOC_ANALYST_L2": 2,
    "INCIDENT_RESPONDER": 2,
    "THREAT_HUNTER": 2,
    "DETECTION_ENGINEER": 2,
    "L3_ANALYST": 3,
    "SOC_LEAD": 3,
    "SOC_MANAGER": 4,
    "ORG_ADMIN": 5,
    "SECURITY_ADMINISTRATOR": 5,
    "SUPER_ADMIN": 6,
}

LEVEL_NORMALIZATION: Dict[str, str] = {
    "L1": "L1_ANALYST",
    "L1_ANALYST": "L1_ANALYST",
    "SOC_ANALYST_L1": "L1_ANALYST",
    "L2": "L2_ANALYST",
    "L2_ANALYST": "L2_ANALYST",
    "SOC_ANALYST_L2": "L2_ANALYST",
    "L3": "L3_ANALYST",
    "L3_ANALYST": "L3_ANALYST",
    "SOC_LEAD": "L3_ANALYST",
    "SOC_MANAGER": "SOC_MANAGER",
    "MANAGER": "SOC_MANAGER",
}


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _as_utc(dt: Optional[datetime.datetime]) -> Optional[datetime.datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _deep_sanitize(obj: Any) -> Any:
    if isinstance(obj, str):
        return sanitize_engine_brand(obj)
    if isinstance(obj, list):
        return [_deep_sanitize(i) for i in obj]
    if isinstance(obj, dict):
        return {sanitize_engine_brand(str(k)): _deep_sanitize(v) for k, v in obj.items()}
    return obj


def normalize_required_level(raw_level: str) -> str:
    key = (raw_level or "L2_ANALYST").strip().upper().replace("-", "_").replace(" ", "_")
    norm = LEVEL_NORMALIZATION.get(key)
    if not norm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid required_level '{raw_level}'. Must be one of L1_ANALYST, L2_ANALYST, L3_ANALYST, or SOC_MANAGER.",
        )
    return norm


def get_role_rank(role: str) -> int:
    norm = canonical_role(role or "")
    if norm in SOC_TIER_RANK:
        return SOC_TIER_RANK[norm]
    raw_up = (role or "").strip().upper().replace("-", "_").replace(" ", "_")
    return SOC_TIER_RANK.get(raw_up, 0)


def verify_tier_allowance(user: UserModel, required_level: str) -> Tuple[int, int]:
    norm_level = normalize_required_level(required_level)
    req_rank = SOC_TIER_RANK[norm_level]
    caller_rank = get_role_rank(user.role)
    if caller_rank < 1 or caller_rank < req_rank:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Forbidden: Analyst role '{user.role}' (tier {caller_rank}) lacks authorization to allow or "
                f"generate a report gated at '{norm_level}' (tier {req_rank})."
            ),
        )
    return caller_rank, req_rank


def resolve_investigation_scope(
    db: Session,
    investigation_id: str,
    tenant_id: str,
) -> Dict[str, Any]:
    """Resolve InvestigationModel (or fallback IncidentModel) enforcing tenant access."""
    inv = db.query(InvestigationModel).filter(InvestigationModel.id == investigation_id).first()
    if inv:
        verify_tenant_access(inv.org_id, tenant_id)
        inv_dict = inv.to_dict()
        return {
            "sourceType": "INVESTIGATION",
            "investigation": inv_dict,
            "incidentIds": list(inv_dict.get("incidentIds") or []),
            "alertIds": list(inv_dict.get("alertIds") or []),
            "evidenceIds": list(inv_dict.get("evidenceIds") or []),
            "notes": list(inv_dict.get("notes") or []),
            "timeline": list(inv_dict.get("timeline") or []),
            "title": inv.title,
            "priority": inv.priority,
            "status": inv.status,
            "assignedAnalyst": inv.assigned_analyst,
        }

    inc = db.query(IncidentModel).filter(IncidentModel.id == investigation_id).first()
    if inc:
        verify_tenant_access(inc.org_id, tenant_id)
        inc_dict = inc.to_dict()
        return {
            "sourceType": "INCIDENT_WORKSPACE",
            "investigation": {
                "id": inc.id,
                "orgId": inc.org_id,
                "title": inc.title,
                "status": inc.status,
                "priority": inc_dict.get("priority", "P2"),
                "assignedAnalyst": inc_dict.get("assignedAnalyst", "Unassigned"),
            },
            "incidentIds": [inc.id],
            "alertIds": list(inc_dict.get("alertIds") or []),
            "evidenceIds": list(inc_dict.get("evidenceIds") or []),
            "notes": list(inc_dict.get("worknotes") or []),
            "timeline": list(inc_dict.get("timeline") or []),
            "title": inc.title,
            "priority": inc_dict.get("priority", "P2"),
            "status": inc.status,
            "assignedAnalyst": inc_dict.get("assignedAnalyst", "Unassigned"),
        }

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Investigation or incident workspace '{investigation_id}' not found.",
    )


async def collect_verified_context(
    db: Session,
    tenant_id: str,
    investigation_id: str,
    incident_id: Optional[str] = None,
    history_window_days: int = 30,
) -> Dict[str, Any]:
    """
    Collect strictly verified history, assets, live CyberShark inventory, CVEs,
    evidence SHA-256 chain, and SOAR actions for the tenant. Zero fabricated entries.
    """
    window_days = max(1, min(365, int(history_window_days or 30)))
    scope = resolve_investigation_scope(db, investigation_id, tenant_id)

    target_incident_ids = list(dict.fromkeys(
        ([incident_id] if incident_id else []) + scope["incidentIds"]
    ))

    target_incidents: List[IncidentModel] = []
    if target_incident_ids:
        target_incidents = (
            db.query(IncidentModel)
            .filter(
                IncidentModel.org_id == tenant_id,
                IncidentModel.id.in_(target_incident_ids),
            )
            .all()
        )

    all_alert_ids = set(scope["alertIds"])
    all_evidence_ids = set(scope["evidenceIds"])
    seed_asset_ids: set[str] = set()
    seed_asset_names: set[str] = set()
    seed_ips: set[str] = set()
    seed_users: set[str] = set()

    for inc in target_incidents:
        d = inc.to_dict()
        all_alert_ids.update(d.get("alertIds") or [])
        all_evidence_ids.update(d.get("evidenceIds") or [])
        seed_asset_ids.update(d.get("affectedAssetIds") or [])
        seed_asset_names.update(d.get("affectedAssetNames") or [])
        seed_ips.update(d.get("attackerIps") or [])

    alerts: List[AlertModel] = []
    if all_alert_ids:
        alerts = (
            db.query(AlertModel)
            .filter(AlertModel.org_id == tenant_id, AlertModel.id.in_(list(all_alert_ids)))
            .all()
        )
        for al in alerts:
            if al.asset_id:
                seed_asset_ids.add(al.asset_id)
            if al.asset_hostname:
                seed_asset_names.add(al.asset_hostname)
            if al.evidence_ids:
                try:
                    all_evidence_ids.update(json.loads(al.evidence_ids) or [])
                except Exception:
                    pass

    # Query EventStore for org-scoped historical events matching target hosts/IPs
    cutoff_dt = _utc_now() - datetime.timedelta(days=window_days)
    recent_events, _ = event_store.query_events(org_id=tenant_id, limit=500)
    seed_names_low = {n.lower() for n in seed_asset_names if n}
    matched_events: List[Dict[str, Any]] = []
    for ev in recent_events:
        ev_host = str(ev.get("host") or "").strip()
        ev_ip = str(ev.get("sourceIp") or ev.get("src_ip") or "").strip()
        ev_dst = str(ev.get("destinationIp") or ev.get("dst_ip") or "").strip()
        ev_user = str(ev.get("user") or "").strip()
        if (
            (ev_host and ev_host.lower() in seed_names_low)
            or (ev_ip and ev_ip in seed_ips)
            or (ev_dst and ev_dst in seed_ips)
        ):
            matched_events.append({
                "id": ev.get("id"),
                "timestamp": ev.get("timestamp"),
                "host": ev_host,
                "user": ev_user,
                "sourceIp": ev_ip,
                "eventType": ev.get("eventType"),
                "severity": ev.get("severity"),
            })
            if ev_user and ev_user.lower() not in ("unknown", "system", "n/a", "-"):
                seed_users.add(ev_user)

    # Correlate historical incidents in the same org over history_window_days
    all_org_incidents = (
        db.query(IncidentModel)
        .filter(IncidentModel.org_id == tenant_id)
        .all()
    )
    historical_correlations: List[Dict[str, Any]] = []
    target_id_set = {inc.id for inc in target_incidents}
    for hist in all_org_incidents:
        if hist.id in target_id_set:
            continue
        created_utc = _as_utc(hist.created_at) or _utc_now()
        if created_utc < cutoff_dt:
            continue
        hd = hist.to_dict()
        h_asset_ids = set(hd.get("affectedAssetIds") or [])
        h_asset_names_low = {n.lower() for n in (hd.get("affectedAssetNames") or []) if n}
        h_ips = set(hd.get("attackerIps") or [])

        shared_hosts = sorted(
            (seed_asset_ids & h_asset_ids) | (seed_names_low & h_asset_names_low)
        )
        shared_ips = sorted(seed_ips & h_ips)
        if shared_hosts or shared_ips:
            historical_correlations.append({
                "incidentId": hist.id,
                "title": sanitize_engine_brand(hist.title),
                "severity": hist.severity,
                "status": hist.status,
                "createdAt": hd.get("createdAt"),
                "sharedHosts": shared_hosts,
                "sharedIps": shared_ips,
            })

    # Resolve linked Assets & Forwarders
    org_assets = db.query(AssetModel).filter(AssetModel.org_id == tenant_id).all()
    matched_assets: List[AssetModel] = []
    for ast in org_assets:
        if (
            ast.id in seed_asset_ids
            or ast.hostname.lower() in seed_names_low
            or ast.ip in seed_ips
        ):
            matched_assets.append(ast)

    matched_asset_id_set = {a.id for a in matched_assets}
    matched_host_low = {a.hostname.lower() for a in matched_assets} | seed_names_low

    org_forwarders = db.query(ForwarderModel).filter(ForwarderModel.org_id == tenant_id).all()
    matched_forwarders = [
        fw
        for fw in org_forwarders
        if (fw.assigned_asset_id in matched_asset_id_set)
        or (fw.hostname and fw.hostname.lower() in matched_host_low)
        or (fw.ip_address and fw.ip_address in seed_ips)
    ]

    # Resolve live inventory via pluggable InventoryRegistry without crashing when engine is offline
    candidate_agent_ids: List[str] = []
    for fw in matched_forwarders:
        meta = {}
        try:
            meta = json.loads(fw.collector_status_json) if fw.collector_status_json else {}
        except Exception:
            meta = {}
        eng_id = str(meta.get("engineAgentId") or meta.get("agentId") or fw.id)
        if eng_id and eng_id not in candidate_agent_ids:
            candidate_agent_ids.append(eng_id)
    if not candidate_agent_ids:
        for ast in matched_assets:
            if ast.id not in candidate_agent_ids:
                candidate_agent_ids.append(ast.id)

    live_inventories: List[Dict[str, Any]] = []
    live_cves: List[Dict[str, Any]] = []
    engine_connected_any = False
    engine_errors: List[str] = []
    indexer_connected = False
    indexer_error: Optional[str] = None

    for agent_id in candidate_agent_ids[:5]:
        collected = await inventory_registry.collect_all(agent_id)
        core = collected.get("core-endpoint-hygiene") or {}
        if core.get("engine_connected"):
            engine_connected_any = True
        elif core.get("engine_error"):
            engine_errors.append(f"{agent_id}: {sanitize_engine_brand(core.get('engine_error'))}")
        live_inventories.append({
            "agentId": agent_id,
            "engineConnected": bool(core.get("engine_connected")),
            "engineError": sanitize_engine_brand(core.get("engine_error")) if core.get("engine_error") else None,
            "os": _deep_sanitize(core.get("os")),
            "hardware": _deep_sanitize(core.get("hardware")),
            "packagesCount": len(core.get("packages") or []),
            "topPackages": _deep_sanitize((core.get("packages") or [])[:10]),
            "openPorts": list(core.get("openPorts") or []),
            "ports": _deep_sanitize((core.get("ports") or [])[:15]),
            "processesCount": len(core.get("processes") or []),
            "topProcesses": _deep_sanitize((core.get("processes") or [])[:15]),
            "hotfixesCount": len(core.get("hotfixes") or []),
        })

        if settings.OPENSEARCH_ENABLED or settings.WAZUH_INDEXER_URL.strip():
            try:
                v_res = opensearch_service.search_wazuh_vulnerabilities(agent_id=agent_id, size=25)
                indexer_connected = True
                for raw_v in (v_res.get("vulnerabilities") or []):
                    v_info = raw_v.get("vulnerability") or {}
                    pkg = raw_v.get("package") or {}
                    live_cves.append(_deep_sanitize({
                        "agentId": agent_id,
                        "cveId": v_info.get("id") or raw_v.get("cve") or "CVE-UNKNOWN",
                        "severity": str(v_info.get("severity") or "medium").lower(),
                        "score": (v_info.get("score") or {}).get("base"),
                        "title": v_info.get("description") or v_info.get("id") or "",
                        "packageName": pkg.get("name"),
                        "packageVersion": pkg.get("version"),
                    }))
            except Exception as exc:
                indexer_error = sanitize_engine_brand(exc)

    # DB Vulnerabilities affecting matched assets
    db_vulns = db.query(VulnerabilityModel).filter(VulnerabilityModel.org_id == tenant_id).all()
    matched_db_vulns: List[Dict[str, Any]] = []
    for v in db_vulns:
        vd = v.to_dict()
        v_ids = set(vd.get("affectedAssetIds") or [])
        v_names_low = {n.lower() for n in (vd.get("affectedAssetNames") or []) if n}
        if (v_ids & matched_asset_id_set) or (v_names_low & matched_host_low):
            matched_db_vulns.append({
                "id": v.id,
                "cveId": v.cve_id,
                "title": sanitize_engine_brand(v.title),
                "severity": v.severity,
                "cvssScore": v.cvss_score,
                "status": v.status,
            })

    # Evidence items with SHA-256 digests
    org_evidence = db.query(EvidenceModel).filter(EvidenceModel.org_id == tenant_id).all()
    evidence_records: List[Dict[str, Any]] = []
    seen_ev_ids: set[str] = set()
    for ev in org_evidence:
        ev_inc = set(json.loads(ev.associated_incidents) if ev.associated_incidents else [])
        ev_ast = set(json.loads(ev.associated_assets) if ev.associated_assets else [])
        if (
            ev.id in all_evidence_ids
            or (ev_inc & target_id_set)
            or (ev_ast & matched_asset_id_set)
        ):
            if ev.id not in seen_ev_ids:
                seen_ev_ids.add(ev.id)
                evidence_records.append({
                    "id": ev.id,
                    "sourceType": ev.source_type,
                    "sourceIdentity": sanitize_engine_brand(ev.source_identity),
                    "trustScore": ev.trust_score,
                    "contentHashSha256": ev.content_hash_sha256,
                    "integrityStatus": getattr(ev, "integrity_status", "VERIFIED") or "VERIFIED",
                    "summary": sanitize_engine_brand(ev.summary),
                    "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                })

    # SOAR Actions for target incidents
    soar_records: List[Dict[str, Any]] = []
    if target_id_set:
        soar_rows = (
            db.query(SOARActionModel)
            .filter(
                SOARActionModel.org_id == tenant_id,
                SOARActionModel.incident_id.in_(list(target_id_set)),
            )
            .all()
        )
        for s in soar_rows:
            soar_records.append({
                "id": s.id,
                "actionType": s.action_type,
                "targetEntity": s.target_entity,
                "approvalStatus": s.approval_status,
                "approvedBy": s.approved_by,
                "auditHash": s.audit_hash,
                "verificationDetails": sanitize_engine_brand(s.verification_details or ""),
            })

    # Extract escalation & analyst notes
    analyst_comments = list(scope["notes"])
    for inc in target_incidents:
        id_dict = inc.to_dict()
        for wn in (id_dict.get("worknotes") or []):
            analyst_comments.append(wn)

    return _deep_sanitize({
        "orgId": tenant_id,
        "investigation": scope["investigation"],
        "targetIncidents": [
            {
                "id": i.id,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "confidence": i.confidence,
                "assignedAnalyst": i.assigned_analyst or "Unassigned",
                "affectedAssetNames": json.loads(i.affected_asset_names or "[]"),
                "attackerIps": json.loads(i.attacker_ips or "[]"),
                "mitreTechniques": json.loads(i.mitre_techniques or "[]"),
                "summary": i.summary,
                "createdAt": i.created_at.isoformat() if i.created_at else None,
            }
            for i in target_incidents
        ],
        "alertsCount": len(alerts),
        "alerts": [a.to_dict() for a in alerts[:20]],
        "analystComments": analyst_comments[:30],
        "historySummary": {
            "windowDays": window_days,
            "totalOrgIncidentsScanned": len(all_org_incidents),
            "correlatedHistoricalIncidentCount": len(historical_correlations),
            "historicalCorrelations": historical_correlations,
            "matchedHistoricalEventsCount": len(matched_events),
            "matchedHistoricalEvents": matched_events[:25],
            "recurringHosts": sorted(matched_host_low),
            "recurringIps": sorted(seed_ips),
            "recurringUsers": sorted(seed_users),
        },
        "inventorySnapshot": {
            "assetsCount": len(matched_assets),
            "assets": [a.to_dict() for a in matched_assets],
            "forwardersCount": len(matched_forwarders),
            "forwarders": [fw.to_dict() for fw in matched_forwarders],
            "engineConnected": engine_connected_any,
            "engineErrors": engine_errors,
            "liveEndpointInventories": live_inventories,
        },
        "vulnerabilities": {
            "indexerConnected": indexer_connected,
            "indexerError": indexer_error,
            "liveCves": live_cves,
            "storedCves": matched_db_vulns,
        },
        "evidenceChain": evidence_records,
        "soarActions": soar_records,
    })


def _synthesize_grounded_local_report(
    context: Dict[str, Any],
    report_id: str,
    required_level: str,
    allowed_by: str,
    allowed_by_role: str,
) -> Tuple[str, Dict[str, Any]]:
    """Build deterministic multi-section executive & technical dossier strictly from verified context."""
    inv = context.get("investigation") or {}
    incidents = context.get("targetIncidents") or []
    hist = context.get("historySummary") or {}
    inv_snap = context.get("inventorySnapshot") or {}
    vulns = context.get("vulnerabilities") or {}
    evidence = context.get("evidenceChain") or []
    soar = context.get("soarActions") or []
    comments = context.get("analystComments") or []

    severities = [str(i.get("severity") or "medium").upper() for i in incidents]
    overall_sev = (
        "CRITICAL" if "CRITICAL" in severities
        else "HIGH" if "HIGH" in severities
        else severities[0] if severities else str(inv.get("priority") or "MEDIUM").upper()
    )

    total_live_cves = len(vulns.get("liveCves") or [])
    total_db_cves = len(vulns.get("storedCves") or [])
    total_cves = total_live_cves + total_db_cves
    hist_count = int(hist.get("correlatedHistoricalIncidentCount") or 0)
    asset_count = int(inv_snap.get("assetsCount") or 0)
    fw_count = int(inv_snap.get("forwardersCount") or 0)

    next_actions: List[str] = []
    if not inv_snap.get("engineConnected") and fw_count == 0:
        next_actions.append("Enroll or reconnect CyberShark Engine endpoint forwarders to collect live OS/package/process inventory.")
    if total_cves > 0:
        next_actions.append(f"Prioritize patching for {total_cves} identified CVE exposure(s) on impacted hosts.")
    if hist_count > 0:
        next_actions.append(f"Audit {hist_count} recurring historical incident(s) sharing the same hosts/IPs over the past {hist.get('windowDays', 30)} days.")
    pending_soar = [s for s in soar if s.get("approvalStatus") == "PENDING_APPROVAL"]
    if pending_soar:
        next_actions.append(f"Review and authorize/reject {len(pending_soar)} pending SOAR containment action(s) in CyberShark AI-SOAR.")
    if not next_actions:
        next_actions.append("Continue continuous CSQL monitoring across linked hosts and archive verified DFIR SHA-256 hashes.")

    md_lines: List[str] = [
        "# CyberShark Defense — AI Inventory & Investigation Report",
        "",
        f"- **Report ID:** `{report_id}`",
        f"- **Tenant Organization:** `{context.get('orgId')}`",
        f"- **Investigation Workspace:** `{inv.get('id')}` — {inv.get('title')}",
        f"- **Required Approval Tier:** `{required_level}` | **Authorized By:** {allowed_by} (`{allowed_by_role}`)",
        f"- **Overall Severity Posture:** **{overall_sev}**",
        "",
        "## 1. Executive Risk Summary",
        (
            f"This CyberShark Defense dossier synthesizes {len(incidents)} target incident(s), "
            f"{context.get('alertsCount', 0)} linked alert(s), {asset_count} monitored asset(s) ({fw_count} forwarder(s)), "
            f"{total_cves} CVE finding(s), and {len(evidence)} cryptographically sealed evidence artifact(s)."
        ),
    ]
    if incidents:
        for inc in incidents:
            md_lines.append(
                f"- Incident `{inc['id']}` ({str(inc.get('severity')).upper()} / {inc.get('status')}): "
                f"{inc.get('title')} — Assets: {', '.join(inc.get('affectedAssetNames') or ['None'])}; "
                f"Attacker IPs: {', '.join(inc.get('attackerIps') or ['None'])}; "
                f"MITRE: {', '.join(inc.get('mitreTechniques') or ['None'])}"
            )
    if comments:
        md_lines.append(f"- Recorded Analyst Notes ({len(comments)}):")
        for c in comments[:5]:
            md_lines.append(f"  - [{c.get('author', 'Analyst')}]: {c.get('note', '')}")

    md_lines.extend([
        "",
        f"## 2. Historical Pattern Correlation ({hist.get('windowDays', 30)}-Day Window)",
        (
            f"Scanned {hist.get('totalOrgIncidentsScanned', 0)} organization incident(s) and found "
            f"**{hist_count} correlated historical incident(s)** and "
            f"**{hist.get('matchedHistoricalEventsCount', 0)} historical event(s)** sharing infrastructure or identities."
        ),
    ])
    for hc in (hist.get("historicalCorrelations") or []):
        md_lines.append(
            f"- Historical `{hc['incidentId']}` ({hc.get('status')}, {hc.get('severity')}): {hc.get('title')} | "
            f"Shared Hosts: {', '.join(hc.get('sharedHosts') or ['None'])} | "
            f"Shared IPs: {', '.join(hc.get('sharedIps') or ['None'])}"
        )

    md_lines.extend([
        "",
        "## 3. Affected Assets & Live CyberShark Inventory",
        f"- **CyberShark Engine Live Collection:** {'Connected' if inv_snap.get('engineConnected') else 'Offline / Stored Registry Only'}",
    ])
    for ast in (inv_snap.get("assets") or []):
        md_lines.append(
            f"- Asset `{ast['id']}` (`{ast['hostname']}`, `{ast['ip']}`): OS={ast.get('os')}, Status={ast.get('status')}, Risk={ast.get('riskScore')}/100"
        )
    for live in (inv_snap.get("liveEndpointInventories") or []):
        live_err = live.get("engineError") or "Unavailable"
        live_status = "Live Telemetry" if live.get("engineConnected") else f"Offline ({live_err})"
        md_lines.append(
            f"- Endpoint Agent `{live['agentId']}`: {live_status} | "
            f"Packages={live.get('packagesCount', 0)}, OpenPorts={len(live.get('openPorts') or [])}, Processes={live.get('processesCount', 0)}"
        )

    md_lines.extend([
        "",
        "## 4. Exposure, CVE & FIM Integrity Findings",
        f"- **CyberShark Indexer Vulnerability Feed:** {'Connected' if vulns.get('indexerConnected') else (vulns.get('indexerError') or 'Offline / Disabled')}",
    ])
    for cv in (vulns.get("liveCves") or []) + (vulns.get("storedCves") or []):
        md_lines.append(
            f"- `{cv.get('cveId')}` ({str(cv.get('severity') or '').upper()}): {cv.get('title') or cv.get('packageName') or 'Exposed Package'}"
        )
    if total_cves == 0:
        md_lines.append("- Zero confirmed CVEs observed across verified sources for current target assets.")

    md_lines.extend([
        "",
        "## 5. Cryptographic Evidence SHA-256 Chain",
    ])
    if evidence:
        for ev in evidence:
            md_lines.append(
                f"- `{ev['id']}` ({ev['sourceType']}, Trust {ev['trustScore']}/100, {ev['integrityStatus']}): "
                f"SHA-256 `{ev['contentHashSha256']}` — {ev['summary']}"
            )
    else:
        md_lines.append("- No DFIR evidence records linked to this investigation yet.")

    md_lines.extend([
        "",
        "## 6. SOAR Containment & Recommended Next Actions",
    ])
    if soar:
        for s in soar:
            md_lines.append(
                f"- SOAR `{s['id']}` (`{s['actionType']}` on `{s['targetEntity']}`): Status={s['approvalStatus']} "
                f"(ApprovedBy={s.get('approvedBy') or 'Pending'})"
            )
    else:
        md_lines.append("- Zero SOAR actions staged for target incident(s).")
    for idx, act in enumerate(next_actions, start=1):
        md_lines.append(f"{idx}. {act}")

    markdown = sanitize_engine_brand("\n".join(md_lines))
    structured = _deep_sanitize({
        "brand": "CyberShark Defense — AI Inventory & Investigation Report",
        "reportId": report_id,
        "orgId": context.get("orgId"),
        "investigationId": inv.get("id"),
        "requiredLevel": required_level,
        "allowedBy": allowed_by,
        "allowedByRole": allowed_by_role,
        "overallSeverity": overall_sev,
        "sections": {
            "executiveRiskSummary": {
                "incidentCount": len(incidents),
                "alertsCount": context.get("alertsCount", 0),
                "assetsCount": asset_count,
                "forwardersCount": fw_count,
                "cvesCount": total_cves,
                "evidenceCount": len(evidence),
            },
            "historicalPatternCorrelation": hist,
            "affectedAssetsAndInventory": inv_snap,
            "exposureAndCveFindings": vulns,
            "evidenceSha256Chain": evidence,
            "soarContainment": soar,
            "recommendedNextActions": next_actions,
        },
    })
    return markdown, structured


async def _try_external_ai_synthesis(
    context: Dict[str, Any],
    base_markdown: str,
) -> Tuple[Optional[str], str]:
    """Optionally call OpenAI / Gemini / Ollama / OpenAI-compatible HTTP endpoint via httpx."""
    provider = (settings.AI_REPORT_PROVIDER or "grounded_local").strip().lower()
    if provider == "grounded_local":
        return None, "grounded_local"

    api_url = (settings.AI_API_URL or "").strip()
    api_key = (settings.AI_API_KEY or "").strip()
    if not api_url and not api_key:
        return None, "grounded_local"

    model = (settings.AI_MODEL_NAME or "").strip() or (
        "gemini-2.0-flash" if provider == "gemini" else "llama3.1" if provider == "ollama" else "gpt-4o-mini"
    )
    sys_prompt = (
        "You are CyberShark Defense Tier-3 SOC Intelligence Analyst. Write a concise, accurate, strictly "
        "citation-grounded security & inventory report in Markdown using ONLY facts, hostnames, IPs, CVEs, "
        "evidence IDs, and SHA-256 hashes present in the supplied JSON. Do not invent history, do not assume "
        "unseen telemetry, and refer strictly to CyberShark Defense."
    )
    user_payload = json.dumps(context, default=str)[:14000]

    try:
        async with httpx.AsyncClient(timeout=float(settings.AI_TIMEOUT_SECONDS or 20)) as client:
            if provider == "gemini":
                target_url = api_url or f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
                headers = {"Content-Type": "application/json"}
                params = {"key": api_key} if api_key else None
                resp = await client.post(
                    target_url,
                    headers=headers,
                    params=params,
                    json={
                        "systemInstruction": {"parts": [{"text": sys_prompt}]},
                        "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                cands = data.get("candidates") or []
                text = (
                    ((cands[0].get("content") or {}).get("parts") or [{}])[0].get("text")
                    if cands
                    else None
                )
            elif provider == "ollama":
                target_url = api_url or "http://127.0.0.1:11434/api/chat"
                resp = await client.post(
                    target_url,
                    json={
                        "model": model,
                        "stream": False,
                        "messages": [
                            {"role": "system", "content": sys_prompt},
                            {"role": "user", "content": user_payload},
                        ],
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                text = (data.get("message") or {}).get("content") or data.get("response")
            else:
                target_url = api_url or "https://api.openai.com/v1/chat/completions"
                headers = {"Content-Type": "application/json"}
                if api_key:
                    headers["Authorization"] = f"Bearer {api_key}"
                resp = await client.post(
                    target_url,
                    headers=headers,
                    json={
                        "model": model,
                        "temperature": 0.1,
                        "messages": [
                            {"role": "system", "content": sys_prompt},
                            {"role": "user", "content": user_payload},
                        ],
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                choices = data.get("choices") or []
                text = ((choices[0].get("message") or {}).get("content")) if choices else None

        if text and isinstance(text, str) and text.strip():
            clean_md = sanitize_engine_brand(text.strip())
            if "# CyberShark Defense" not in clean_md:
                clean_md = f"# CyberShark Defense — AI Inventory & Investigation Report\n\n{clean_md}"
            return clean_md, provider
    except Exception:
        return None, f"{provider}_fallback_grounded_local"

    return None, f"{provider}_fallback_grounded_local"


async def _populate_and_generate_report(
    db: Session,
    report: InvestigationInventoryReportModel,
    allowing_user: UserModel,
    allowance_note: str,
) -> InvestigationInventoryReportModel:
    context = await collect_verified_context(
        db=db,
        tenant_id=report.org_id,
        investigation_id=report.investigation_id,
        incident_id=report.incident_id,
        history_window_days=report.history_window_days or 30,
    )
    allowed_label = allowing_user.name or allowing_user.email
    local_md, structured_json = _synthesize_grounded_local_report(
        context=context,
        report_id=report.id,
        required_level=report.required_level,
        allowed_by=allowed_label,
        allowed_by_role=allowing_user.role,
    )

    ext_md, provider_used = await _try_external_ai_synthesis(context, local_md)
    final_md = ext_md or local_md
    final_md = sanitize_engine_brand(final_md)
    structured_json["aiProviderUsed"] = provider_used

    payload_for_hash = final_md + json.dumps(structured_json, sort_keys=True)
    report_sha256 = hashlib.sha256(payload_for_hash.encode("utf-8")).hexdigest()

    now = _utc_now()
    report.status = "GENERATED"
    report.allowed_by = allowed_label
    report.allowed_by_role = allowing_user.role
    report.allowed_at = report.allowed_at or now
    report.allowance_note = sanitize_engine_brand(allowance_note or report.allowance_note or "")
    report.ai_provider_used = provider_used
    report.inventory_snapshot_json = json.dumps(context.get("inventorySnapshot") or {})
    report.history_summary_json = json.dumps(context.get("historySummary") or {})
    report.report_markdown = final_md
    report.report_json = json.dumps(structured_json)
    report.report_sha256 = report_sha256
    report.generated_at = now
    db.commit()
    db.refresh(report)

    log_audit_event(
        db=db,
        actor=allowed_label,
        actor_role=allowing_user.role,
        action="INVENTORY_REPORT_GENERATED",
        entity_type="INVESTIGATION_INVENTORY_REPORT",
        entity_id=report.id,
        metadata={
            "investigationId": report.investigation_id,
            "requiredLevel": report.required_level,
            "aiProviderUsed": provider_used,
            "reportSha256": report_sha256,
        },
        org_id=report.org_id,
    )
    return report


async def request_inventory_report(
    db: Session,
    tenant_id: str,
    investigation_id: str,
    current_user: UserModel,
    required_level: str = "L2_ANALYST",
    incident_id: Optional[str] = None,
    title: Optional[str] = None,
    history_window_days: int = 30,
    allowance_note: str = "",
    allow_now: bool = False,
) -> Dict[str, Any]:
    scope = resolve_investigation_scope(db, investigation_id, tenant_id)
    norm_level = normalize_required_level(required_level)

    if allow_now:
        verify_tier_allowance(current_user, norm_level)

    resolved_incident_id = incident_id or (
        scope["incidentIds"][0] if scope["incidentIds"] else None
    )
    rep_id = f"IIR-{uuid.uuid4().hex[:8].upper()}"
    actor_name = current_user.name or current_user.email
    clean_title = sanitize_engine_brand(
        title or f"CyberShark AI Inventory Report — {scope['title']}"
    )

    rep = InvestigationInventoryReportModel(
        id=rep_id,
        org_id=tenant_id,
        investigation_id=investigation_id,
        incident_id=resolved_incident_id,
        title=clean_title,
        requested_by=actor_name,
        requested_by_role=current_user.role,
        required_level=norm_level,
        status="ALLOWED" if allow_now else "PENDING_ALLOWANCE",
        allowed_by=actor_name if allow_now else None,
        allowed_by_role=current_user.role if allow_now else None,
        allowed_at=_utc_now() if allow_now else None,
        allowance_note=sanitize_engine_brand(allowance_note or ""),
        history_window_days=max(1, min(365, int(history_window_days or 30))),
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)

    log_audit_event(
        db=db,
        actor=actor_name,
        actor_role=current_user.role,
        action="INVENTORY_REPORT_REQUESTED",
        entity_type="INVESTIGATION_INVENTORY_REPORT",
        entity_id=rep.id,
        metadata={
            "investigationId": investigation_id,
            "incidentId": resolved_incident_id,
            "requiredLevel": norm_level,
            "allowNow": allow_now,
        },
        org_id=tenant_id,
    )

    if allow_now:
        log_audit_event(
            db=db,
            actor=actor_name,
            actor_role=current_user.role,
            action="INVENTORY_REPORT_ALLOWED",
            entity_type="INVESTIGATION_INVENTORY_REPORT",
            entity_id=rep.id,
            metadata={"investigationId": investigation_id, "requiredLevel": norm_level, "selfAllowed": True},
            org_id=tenant_id,
        )
        rep = await _populate_and_generate_report(db, rep, current_user, allowance_note)

    return rep.to_dict(include_content=True)


async def allow_and_generate_report(
    db: Session,
    tenant_id: str,
    investigation_id: str,
    report_id: str,
    current_user: UserModel,
    allowance_note: str = "",
) -> Dict[str, Any]:
    rep = (
        db.query(InvestigationInventoryReportModel)
        .filter(
            InvestigationInventoryReportModel.id == report_id,
            InvestigationInventoryReportModel.investigation_id == investigation_id,
        )
        .first()
    )
    if not rep:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inventory report request not found")
    verify_tenant_access(rep.org_id, tenant_id)

    if rep.status == "REJECTED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Rejected report requests cannot be allowed or regenerated.",
        )

    verify_tier_allowance(current_user, rep.required_level)

    actor_name = current_user.name or current_user.email
    rep.status = "ALLOWED"
    rep.allowed_by = actor_name
    rep.allowed_by_role = current_user.role
    rep.allowed_at = _utc_now()
    if allowance_note:
        rep.allowance_note = sanitize_engine_brand(allowance_note)
    db.commit()

    log_audit_event(
        db=db,
        actor=actor_name,
        actor_role=current_user.role,
        action="INVENTORY_REPORT_ALLOWED",
        entity_type="INVESTIGATION_INVENTORY_REPORT",
        entity_id=rep.id,
        metadata={"investigationId": investigation_id, "requiredLevel": rep.required_level},
        org_id=tenant_id,
    )

    rep = await _populate_and_generate_report(db, rep, current_user, allowance_note)
    return rep.to_dict(include_content=True)


def reject_inventory_report(
    db: Session,
    tenant_id: str,
    investigation_id: str,
    report_id: str,
    current_user: UserModel,
    reason: str = "",
) -> Dict[str, Any]:
    rep = (
        db.query(InvestigationInventoryReportModel)
        .filter(
            InvestigationInventoryReportModel.id == report_id,
            InvestigationInventoryReportModel.investigation_id == investigation_id,
        )
        .first()
    )
    if not rep:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inventory report request not found")
    verify_tenant_access(rep.org_id, tenant_id)

    verify_tier_allowance(current_user, rep.required_level)

    actor_name = current_user.name or current_user.email
    rep.status = "REJECTED"
    rep.allowance_note = sanitize_engine_brand(reason or "Rejected during SOC tier review")
    db.commit()
    db.refresh(rep)

    log_audit_event(
        db=db,
        actor=actor_name,
        actor_role=current_user.role,
        action="INVENTORY_REPORT_REJECTED",
        entity_type="INVESTIGATION_INVENTORY_REPORT",
        entity_id=rep.id,
        metadata={"investigationId": investigation_id, "reason": rep.allowance_note},
        org_id=tenant_id,
    )
    return rep.to_dict(include_content=True)


def list_inventory_reports(
    db: Session,
    tenant_id: str,
    investigation_id: str,
) -> List[Dict[str, Any]]:
    resolve_investigation_scope(db, investigation_id, tenant_id)
    rows = (
        db.query(InvestigationInventoryReportModel)
        .filter(
            InvestigationInventoryReportModel.org_id == tenant_id,
            InvestigationInventoryReportModel.investigation_id == investigation_id,
        )
        .order_by(InvestigationInventoryReportModel.created_at.desc())
        .all()
    )
    return [r.to_dict(include_content=True) for r in rows]


def get_inventory_report(
    db: Session,
    tenant_id: str,
    investigation_id: str,
    report_id: str,
) -> Dict[str, Any]:
    rep = (
        db.query(InvestigationInventoryReportModel)
        .filter(
            InvestigationInventoryReportModel.id == report_id,
            InvestigationInventoryReportModel.investigation_id == investigation_id,
        )
        .first()
    )
    if not rep:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inventory report not found")
    verify_tenant_access(rep.org_id, tenant_id)
    return rep.to_dict(include_content=True)


def render_report_export(
    db: Session,
    tenant_id: str,
    investigation_id: str,
    report_id: str,
    file_format: str,
    current_user: UserModel,
) -> Tuple[bytes, str, str, str]:
    """Return (content_bytes, media_type, filename, report_sha256)."""
    rep = (
        db.query(InvestigationInventoryReportModel)
        .filter(
            InvestigationInventoryReportModel.id == report_id,
            InvestigationInventoryReportModel.investigation_id == investigation_id,
        )
        .first()
    )
    if not rep:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inventory report not found")
    verify_tenant_access(rep.org_id, tenant_id)

    if rep.status != "GENERATED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Report '{rep.id}' is in status '{rep.status}' and must be allowed & generated before export.",
        )

    fmt = (file_format or "json").strip().lower()
    if fmt == "markdown":
        fmt = "md"
    if fmt not in ("pdf", "json", "md"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported export format '{file_format}'. Use pdf, json, or md.",
        )

    log_audit_event(
        db=db,
        actor=current_user.name or current_user.email,
        actor_role=current_user.role,
        action="INVENTORY_REPORT_EXPORTED",
        entity_type="INVESTIGATION_INVENTORY_REPORT",
        entity_id=rep.id,
        metadata={"format": fmt, "investigationId": investigation_id, "reportSha256": rep.report_sha256},
        org_id=tenant_id,
    )

    if fmt == "md":
        content = sanitize_engine_brand(rep.report_markdown or "").encode("utf-8")
        return content, "text/markdown; charset=utf-8", f"cybershark_{rep.id}.md", rep.report_sha256

    if fmt == "json":
        payload = rep.to_dict(include_content=True)
        content = json.dumps(payload, indent=2).encode("utf-8")
        return content, "application/json", f"cybershark_{rep.id}.json", rep.report_sha256

    # Genuine multi-section PDF via ReportLab
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    def _chrome(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(40, 760, "CyberShark Defense — Security Operations AI Inventory Report")
        canvas.setFont("Helvetica", 8)
        canvas.drawString(
            40,
            28,
            f"CyberShark Defense | Report {rep.id} | SHA256:{(rep.report_sha256 or '')[:16]} | Page {doc.page}",
        )
        canvas.restoreState()

    buf = io.BytesIO()
    clean_title = sanitize_engine_brand(rep.title)
    doc = SimpleDocTemplate(buf, pagesize=letter, title=f"CyberShark Defense — {clean_title}")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("CyberShark Defense — AI Inventory &amp; Investigation Report", styles["Title"]),
        Paragraph(f"<b>{clean_title}</b>", styles["Heading2"]),
        Paragraph(
            f"Report ID: {rep.id} | Tenant: {rep.org_id} | Required Tier: {rep.required_level} | "
            f"Authorized By: {rep.allowed_by} ({rep.allowed_by_role}) | SHA-256: {rep.report_sha256}",
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]
    for raw_line in sanitize_engine_brand(rep.report_markdown or "").splitlines():
        line = raw_line.strip()
        if not line:
            story.append(Spacer(1, 6))
            continue
        safe = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        if safe.startswith("# "):
            story.append(Paragraph(f"<b>{safe[2:]}</b>", styles["Heading2"]))
        elif safe.startswith("## "):
            story.append(Spacer(1, 6))
            story.append(Paragraph(f"<b>{safe[3:]}</b>", styles["Heading3"]))
        else:
            story.append(Paragraph(safe, styles["Normal"]))
    doc.build(story, onFirstPage=_chrome, onLaterPages=_chrome)
    return buf.getvalue(), "application/pdf", f"cybershark_{rep.id}.pdf", rep.report_sha256
