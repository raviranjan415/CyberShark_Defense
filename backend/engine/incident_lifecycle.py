"""
CyberShark Defense AI — Incident Response Command Centre & Lifecycle Engine
Supports both SOC status workflow (`NEW -> TRIAGING -> IN_PROGRESS -> CONTAINED -> RESOLVED -> CLOSED`
with mandatory closure classification), dynamic live alert correlation & risk scoring,
and formal 8-stage DFIR progression (`DETECTION .. LESSONS_LEARNED`).
"""

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional, Set
from sqlalchemy.orm import Session

from backend.database.models import AssetModel, IncidentModel
from backend.engine.audit_logger import log_audit_event
from backend.infrastructure.opensearch import opensearch_service
from backend.inventory.base import sanitize_engine_brand

LIFECYCLE_STAGES = [
    "DETECTION",
    "TRIAGE",
    "INVESTIGATION",
    "CONTAINMENT",
    "ERADICATION",
    "RECOVERY",
    "CLOSURE",
    "LESSONS_LEARNED",
]

SOC_WORKFLOW_STATUSES = [
    "NEW",
    "ASSIGNED",
    "TRIAGED",
    "TRIAGING",
    "INVESTIGATING",
    "IN_PROGRESS",
    "PENDING_APPROVAL",
    "CONTAINED",
    "RESOLVED",
    "CLOSED",
    "REOPENED",
]

CLOSURE_CLASSIFICATIONS = (
    "True Positive",
    "Benign Positive",
    "False Positive",
)

_SEVERITY_WEIGHT = {"critical": 90.0, "high": 70.0, "medium": 45.0, "low": 25.0, "info": 10.0}
_SEVERITY_TO_LEVEL = {"critical": 12, "high": 8, "medium": 5, "low": 2, "info": 1}
_CRITICALITY_MULTIPLIER = {"CRITICAL": 1.25, "HIGH": 1.15, "MEDIUM": 1.0, "LOW": 0.85}


def _parse_ts(val: Any) -> Optional[datetime.datetime]:
    if not val:
        return None
    if isinstance(val, datetime.datetime):
        return val if val.tzinfo else val.replace(tzinfo=datetime.timezone.utc)
    try:
        s = str(val).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)
    except Exception:
        return None


def _extract_rule_level(hit: Dict[str, Any]) -> int:
    rule = hit.get("rule") if isinstance(hit.get("rule"), dict) else {}
    raw_lvl = rule.get("level") if rule.get("level") is not None else hit.get("rule_level")
    if raw_lvl is not None:
        try:
            return int(raw_lvl)
        except (TypeError, ValueError):
            pass
    return _SEVERITY_TO_LEVEL.get(str(hit.get("severity") or "").lower(), 0)


def _extract_alert_entities(hit: Dict[str, Any]) -> Dict[str, Any]:
    rule = hit.get("rule") if isinstance(hit.get("rule"), dict) else {}
    agent = hit.get("agent") if isinstance(hit.get("agent"), dict) else {}
    data = hit.get("data") if isinstance(hit.get("data"), dict) else {}
    win_ev = ((data.get("win") or {}).get("eventdata") or {}) if isinstance(data.get("win"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}

    agent_id = hit.get("agent_id") or agent.get("id")
    host = hit.get("host") or hit.get("hostname") or agent.get("name")
    src_ip = hit.get("src_ip") or hit.get("source_ip") or hit.get("sourceIp") or data.get("srcip")
    user = hit.get("user") or data.get("dstuser") or data.get("srcuser") or win_ev.get("targetUserName")
    event_id = str(hit.get("event_id") or hit.get("id") or f"EVT-{uuid.uuid4().hex[:8].upper()}")

    mitre_ids: List[str] = []
    for candidate in (hit.get("mitre"), mitre.get("id")):
        if isinstance(candidate, str) and candidate:
            mitre_ids.append(candidate)
        elif isinstance(candidate, list):
            mitre_ids.extend(str(x) for x in candidate if x)

    tactic_vals = []
    for candidate in (hit.get("tactic"), mitre.get("tactic")):
        if isinstance(candidate, str) and candidate:
            tactic_vals.append(candidate)
        elif isinstance(candidate, list):
            tactic_vals.extend(str(x) for x in candidate if x)

    level = _extract_rule_level(hit)
    sev = str(hit.get("severity") or ("critical" if level >= 12 else ("high" if level >= 7 else ("medium" if level >= 4 else "low")))).lower()
    desc = sanitize_engine_brand(hit.get("ruleName") or hit.get("eventType") or rule.get("description") or hit.get("message") or "High-Severity Telemetry Alert")

    keys: Set[str] = set()
    if agent_id:
        keys.add(f"agent:{agent_id}")
    if host:
        keys.add(f"host:{host}")
    if src_ip:
        keys.add(f"src_ip:{src_ip}")
    if user:
        keys.add(f"user:{user}")

    return {
        "event_id": event_id,
        "agent_id": str(agent_id) if agent_id else None,
        "host": str(host) if host else None,
        "src_ip": str(src_ip) if src_ip else None,
        "user": str(user) if user else None,
        "level": level,
        "severity": sev,
        "mitre_ids": sorted(set(mitre_ids)),
        "tactics": sorted(set(tactic_vals)),
        "description": desc,
        "timestamp": _parse_ts(hit.get("timestamp") or hit.get("@timestamp")) or datetime.datetime.now(datetime.timezone.utc),
        "keys": keys,
    }


def compute_dynamic_risk_score(
    alerts: List[Dict[str, Any]],
    asset: Optional[AssetModel] = None,
    cve_count: int = 0,
) -> float:
    """Compute incident risk score centrally from alert severity × asset criticality × live CVE count."""
    if not alerts:
        base_risk = float(asset.risk_score or 30.0) if asset else 30.0
        return round(min(100.0, base_risk + min(20.0, cve_count * 4.0)), 1)

    max_sev = 25.0
    max_level = 0
    for a in alerts:
        sev = str(a.get("severity") or "medium").lower()
        lvl = int(a.get("level") or _extract_rule_level(a))
        max_level = max(max_level, lvl)
        w = _SEVERITY_WEIGHT.get(sev, 45.0)
        if lvl >= 12:
            w = max(w, 90.0)
        elif lvl >= 10:
            w = max(w, 80.0)
        elif lvl >= 7:
            w = max(w, 65.0)
        max_sev = max(max_sev, w)

    criticality = "MEDIUM"
    if asset is not None:
        asset_risk = float(getattr(asset, "risk_score", 0) or 0)
        criticality = (
            "CRITICAL" if asset_risk >= 80 else
            ("HIGH" if asset_risk >= 60 else ("LOW" if asset_risk < 25 else "MEDIUM"))
        )
    mult = _CRITICALITY_MULTIPLIER.get(criticality, 1.0)
    cve_boost = min(25.0, float(max(0, cve_count)) * 4.0)
    volume_boost = min(10.0, max(0, len(alerts) - 1) * 2.5)
    raw = (max_sev * mult * 0.72) + cve_boost + volume_boost + min(5.0, max_level * 0.3)
    return round(min(100.0, max(1.0, raw)), 1)


def get_incident_risk_score(
    db: Session,
    incident: IncidentModel,
    preloaded_assets: Optional[Dict[str, AssetModel]] = None,
) -> float:
    """Return persisted correlation risk score if present in timeline, else compute dynamically from DB state."""
    try:
        timeline = json.loads(incident.timeline or "[]")
        for entry in reversed(timeline):
            if isinstance(entry, dict) and isinstance(entry.get("riskScore"), (int, float)):
                return round(float(entry["riskScore"]), 1)
    except Exception:
        pass

    asset = None
    try:
        aids = json.loads(incident.affected_asset_ids or "[]") + json.loads(incident.affected_asset_names or "[]")
        if aids:
            if preloaded_assets is not None:
                for k in aids:
                    if k in preloaded_assets:
                        asset = preloaded_assets[k]
                        break
            else:
                asset = (
                    db.query(AssetModel)
                    .filter(AssetModel.org_id == incident.org_id, (AssetModel.id.in_(aids)) | (AssetModel.hostname.in_(aids)))
                    .first()
                )
    except Exception:
        asset = None

    sev = (incident.severity or "medium").lower()
    alert_ids = json.loads(incident.alert_ids or "[]")
    synthetic = [{"severity": sev, "level": _SEVERITY_TO_LEVEL.get(sev, 5)}] * max(1, len(alert_ids))
    return compute_dynamic_risk_score(synthetic, asset=asset, cve_count=0)


class IncidentLifecycleEngine:
    @staticmethod
    def transition_status(
        db: Session,
        incident_id: str,
        org_id: str,
        new_status: str,
        actor: str,
        actor_role: str,
        closure_classification: Optional[str] = None,
        notes: str = "",
    ) -> IncidentModel:
        norm = (new_status or "").strip().upper().replace(" ", "_")
        alias = {
            "ACTIVE": "INVESTIGATING",
            "TRIAGE": "TRIAGED",
            "CONTAINMENT": "CONTAINED",
        }
        canonical_status = alias.get(norm, norm)
        if canonical_status not in SOC_WORKFLOW_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'. Allowed: {SOC_WORKFLOW_STATUSES}")

        incident = db.query(IncidentModel).filter(
            IncidentModel.id == incident_id,
            IncidentModel.org_id == org_id,
        ).first()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        if canonical_status == "CLOSED":
            if not closure_classification or closure_classification not in CLOSURE_CLASSIFICATIONS:
                raise ValueError(
                    f"Closing an incident requires closureClassification in {CLOSURE_CLASSIFICATIONS}"
                )
            incident.closure_classification = closure_classification
            incident.lifecycle_phase = "CLOSURE"
            incident.closure_criteria_verified = True
        elif canonical_status == "REOPENED":
            incident.reopened_count = int(getattr(incident, "reopened_count", 0) or 0) + 1
            incident.reopened_reason = notes or "Reopened for further investigation"
            incident.closure_criteria_verified = False
            incident.lifecycle_phase = "INVESTIGATION"
        elif canonical_status == "CONTAINED":
            incident.containment_status = "CONTAINED"
            incident.lifecycle_phase = "CONTAINMENT"
        elif canonical_status == "PENDING_APPROVAL":
            incident.lifecycle_phase = "CONTAINMENT"
        elif canonical_status == "RESOLVED":
            incident.lifecycle_phase = "RECOVERY"
        elif canonical_status in ("IN_PROGRESS", "INVESTIGATING"):
            incident.lifecycle_phase = "INVESTIGATION"
        elif canonical_status in ("TRIAGING", "TRIAGED"):
            incident.lifecycle_phase = "TRIAGE"
        elif canonical_status == "ASSIGNED":
            incident.lifecycle_phase = "TRIAGE"

        now = datetime.datetime.now(datetime.timezone.utc)
        prev_status = incident.status
        incident.status = canonical_status
        incident.updated_at = now

        timeline = json.loads(incident.timeline or "[]")
        timeline.append({
            "timestamp": now.isoformat(),
            "event": f"Status transitioned {prev_status} -> {canonical_status}" + (f" ({closure_classification})" if closure_classification else ""),
            "actor": actor,
            "notes": notes,
        })
        incident.timeline = json.dumps(timeline)

        db.commit()
        db.refresh(incident)

        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="INCIDENT_STATUS_UPDATED",
            entity_type="INCIDENT",
            entity_id=incident.id,
            org_id=org_id,
            metadata={"from": prev_status, "to": canonical_status, "closureClassification": closure_classification},
        )
        return incident

    @staticmethod
    def transition_stage(
        db: Session,
        incident_id: str,
        new_stage: str,
        actor: str,
        actor_role: str,
        notes: str = "",
        closure_checklist: Optional[Dict[str, bool]] = None,
        closure_classification: Optional[str] = None,
    ) -> Dict[str, Any]:
        if new_stage not in LIFECYCLE_STAGES:
            raise ValueError(f"Stage '{new_stage}' not in valid incident lifecycle: {LIFECYCLE_STAGES}")

        incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found.")

        current_stage = getattr(incident, "lifecycle_phase", "DETECTION")

        if new_stage == "CLOSURE":
            if not closure_checklist:
                raise ValueError(
                    "Cannot close incident without verified closure criteria! "
                    "Mandatory: Threat eradication confirmed, compromised credentials rotated, all endpoints verified clean."
                )
            for k, v in closure_checklist.items():
                if not v:
                    raise ValueError(f"Closure criteria checklist item '{k}' not satisfied!")
            incident.closure_criteria_verified = True
            incident.status = "CLOSED"
            if closure_classification in CLOSURE_CLASSIFICATIONS:
                incident.closure_classification = closure_classification
        elif new_stage == "CONTAINMENT":
            incident.status = "CONTAINED"
            incident.containment_status = "CONTAINED"
        elif new_stage == "ERADICATION":
            incident.status = "IN_PROGRESS"
        elif new_stage == "RECOVERY":
            incident.status = "RESOLVED"

        now = datetime.datetime.now(datetime.timezone.utc)
        incident.lifecycle_phase = new_stage
        incident.updated_at = now

        comms = json.loads(getattr(incident, "communication_history_json", "[]") or "[]")
        comms.append({
            "stageTransition": f"{current_stage} -> {new_stage}",
            "actor": f"{actor} ({actor_role})",
            "notes": notes,
            "timestamp": now.isoformat(),
        })
        incident.communication_history_json = json.dumps(comms)
        db.commit()

        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="INCIDENT_LIFECYCLE_TRANSITION",
            entity_type="INCIDENT",
            entity_id=incident.id,
            org_id=incident.org_id,
            metadata={"from": current_stage, "to": new_stage, "notes": notes},
        )

        return {
            "incidentId": incident.id,
            "previousStage": current_stage,
            "currentStage": new_stage,
            "lifecyclePhase": new_stage,
            "status": incident.status,
            "closureVerified": bool(getattr(incident, "closure_criteria_verified", False)),
            "updatedAt": now.isoformat(),
        }

    @staticmethod
    def correlate_live_alerts(
        db: Session,
        org_id: str,
        actor: str,
        actor_role: str,
        window_minutes: int = 60,
        min_rule_level: int = 7,
    ) -> Dict[str, Any]:
        """
        Pull live high-severity alerts (`rule.level >= min_rule_level`) from the indexer and group
        alerts sharing common entities (`agent.id`/`host`, `src_ip`, or `user`) within a sliding
        time window into unified Incidents with dynamic risk scoring and MITRE tagging.
        """
        try:
            search_res = opensearch_service.search_wazuh_alerts(org_id=org_id, size=200)
        except Exception as exc:
            return {
                "synced": False,
                "indexer_connected": False,
                "indexer_error": sanitize_engine_brand(exc),
                "alertsScanned": 0,
                "qualifiedAlerts": 0,
                "correlatedClusters": 0,
                "createdIncidents": [],
                "updatedIncidents": [],
                "incidents": [],
            }

        raw_alerts = search_res.get("events", []) or []
        extracted = [_extract_alert_entities(hit) for hit in raw_alerts]
        qualified = [a for a in extracted if a["level"] >= min_rule_level and a["keys"]]

        if not qualified:
            return {
                "synced": True,
                "indexer_connected": True,
                "indexer_error": None,
                "alertsScanned": len(raw_alerts),
                "qualifiedAlerts": 0,
                "correlatedClusters": 0,
                "createdIncidents": [],
                "updatedIncidents": [],
                "incidents": [],
            }

        # Union-Find over alerts sharing >= 1 entity key within `window_minutes`
        n = len(qualified)
        parent = list(range(n))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(i: int, j: int) -> None:
            ri, rj = find(i), find(j)
            if ri != rj:
                parent[rj] = ri

        window_sec = max(60, int(window_minutes) * 60)
        for i in range(n):
            for j in range(i + 1, n):
                if qualified[i]["keys"] & qualified[j]["keys"]:
                    delta = abs((qualified[i]["timestamp"] - qualified[j]["timestamp"]).total_seconds())
                    if delta <= window_sec:
                        union(i, j)

        clusters_map: Dict[int, List[Dict[str, Any]]] = {}
        for idx, item in enumerate(qualified):
            clusters_map.setdefault(find(idx), []).append(item)

        now = datetime.datetime.now(datetime.timezone.utc)
        created_incidents: List[Dict[str, Any]] = []
        updated_incidents: List[Dict[str, Any]] = []

        for cluster in clusters_map.values():
            hosts = sorted({c["host"] for c in cluster if c["host"]})
            agent_ids = sorted({c["agent_id"] for c in cluster if c["agent_id"]})
            src_ips = sorted({c["src_ip"] for c in cluster if c["src_ip"]})
            users = sorted({c["user"] for c in cluster if c["user"]})
            event_ids = sorted({c["event_id"] for c in cluster})
            mitre_tags = sorted(
                {m for c in cluster for m in c["mitre_ids"]}
                | {f"Tactic:{t}" for c in cluster for t in c["tactics"]}
            )

            anchor = hosts[0] if hosts else (src_ips[0] if src_ips else (users[0] if users else event_ids[0]))
            bucket_ts = int(min(c["timestamp"] for c in cluster).timestamp() // window_sec)
            grouping_key = f"LIVE:{anchor}:{bucket_ts}"

            top_sev_item = max(cluster, key=lambda c: c["level"])
            top_sev = "CRITICAL" if top_sev_item["level"] >= 12 else "HIGH"
            sla_mins = 15 if top_sev == "CRITICAL" else 30

            # Join Asset criticality & live CVE exposure
            asset = None
            lookup_targets = hosts + agent_ids
            if lookup_targets:
                asset = (
                    db.query(AssetModel)
                    .filter(AssetModel.org_id == org_id, (AssetModel.hostname.in_(lookup_targets)) | (AssetModel.id.in_(lookup_targets)))
                    .first()
                )

            cve_count = 0
            for aid in agent_ids[:2]:
                try:
                    vres = opensearch_service.search_wazuh_vulnerabilities(agent_id=aid, size=50)
                    cve_count += int(vres.get("total") or len(vres.get("vulnerabilities", [])))
                except Exception:
                    pass

            risk_score = compute_dynamic_risk_score(cluster, asset=asset, cve_count=cve_count)
            affected_asset_ids = sorted(set(([asset.id] if asset else []) + agent_ids))

            existing = (
                db.query(IncidentModel)
                .filter(
                    IncidentModel.org_id == org_id,
                    IncidentModel.grouping_key == grouping_key,
                    IncidentModel.status != "CLOSED",
                )
                .first()
            )

            if existing:
                merged_ev = sorted(set(json.loads(existing.evidence_ids or "[]") + event_ids))
                merged_alerts = sorted(set(json.loads(existing.alert_ids or "[]") + event_ids))
                merged_mitre = sorted(set(json.loads(existing.mitre_techniques or "[]") + mitre_tags))
                merged_ips = sorted(set(json.loads(existing.attacker_ips or "[]") + src_ips))
                merged_hosts = sorted(set(json.loads(existing.affected_asset_names or "[]") + hosts))
                merged_aids = sorted(set(json.loads(existing.affected_asset_ids or "[]") + affected_asset_ids))

                existing.evidence_ids = json.dumps(merged_ev)
                existing.alert_ids = json.dumps(merged_alerts)
                existing.mitre_techniques = json.dumps(merged_mitre)
                existing.attacker_ips = json.dumps(merged_ips)
                existing.affected_asset_names = json.dumps(merged_hosts)
                existing.affected_asset_ids = json.dumps(merged_aids)
                if top_sev == "CRITICAL":
                    existing.severity = "CRITICAL"
                    existing.priority = "P1"
                existing.updated_at = now

                tl = json.loads(existing.timeline or "[]")
                tl.append({
                    "timestamp": now.isoformat(),
                    "event": f"Correlated {len(cluster)} live alert(s) into unified incident",
                    "actor": actor,
                    "riskScore": risk_score,
                    "cveExposureCount": cve_count,
                })
                existing.timeline = json.dumps(tl)
                db.commit()
                db.refresh(existing)

                log_audit_event(
                    db,
                    actor=actor,
                    actor_role=actor_role,
                    action="INCIDENT_LIVE_CORRELATED_UPDATED",
                    entity_type="INCIDENT",
                    entity_id=existing.id,
                    org_id=org_id,
                    metadata={"alertCount": len(merged_alerts), "riskScore": risk_score, "cveExposureCount": cve_count},
                )
                d = existing.to_dict()
                d["riskScore"] = risk_score
                d["cveExposureCount"] = cve_count
                updated_incidents.append(d)
            else:
                inc_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
                summary = sanitize_engine_brand(
                    f"Correlated {len(cluster)} high-severity alerts targeting {anchor} "
                    f"(risk score {risk_score}/100, {cve_count} linked CVEs)."
                )
                inc = IncidentModel(
                    id=inc_id,
                    org_id=org_id,
                    title=sanitize_engine_brand(f"Correlated {top_sev.title()} Activity on {anchor}: {top_sev_item['description'][:80]}"),
                    severity=top_sev,
                    priority="P1" if top_sev == "CRITICAL" else "P2",
                    business_impact="HIGH" if top_sev == "CRITICAL" else "MEDIUM",
                    status="TRIAGING",
                    lifecycle_phase="TRIAGE",
                    assigned_analyst=actor,
                    affected_asset_ids=json.dumps(affected_asset_ids),
                    affected_asset_names=json.dumps(hosts),
                    attacker_ips=json.dumps(src_ips),
                    mitre_techniques=json.dumps(mitre_tags),
                    evidence_ids=json.dumps(event_ids),
                    alert_ids=json.dumps(event_ids),
                    summary=summary,
                    grouping_key=grouping_key,
                    sla_minutes=sla_mins,
                    sla_due_at=now + datetime.timedelta(minutes=sla_mins),
                    timeline=json.dumps([{
                        "timestamp": now.isoformat(),
                        "event": f"Incident correlated from {len(cluster)} high-severity alert(s)",
                        "actor": actor,
                        "riskScore": risk_score,
                        "cveExposureCount": cve_count,
                    }]),
                    created_at=now,
                )
                db.add(inc)
                db.commit()
                db.refresh(inc)

                log_audit_event(
                    db,
                    actor=actor,
                    actor_role=actor_role,
                    action="INCIDENT_LIVE_CORRELATED_CREATED",
                    entity_type="INCIDENT",
                    entity_id=inc_id,
                    org_id=org_id,
                    metadata={"alertCount": len(cluster), "riskScore": risk_score, "cveExposureCount": cve_count, "groupingKey": grouping_key},
                )
                d = inc.to_dict()
                d["riskScore"] = risk_score
                d["cveExposureCount"] = cve_count
                created_incidents.append(d)

        return {
            "synced": True,
            "indexer_connected": True,
            "indexer_error": None,
            "alertsScanned": len(raw_alerts),
            "qualifiedAlerts": len(qualified),
            "correlatedClusters": len(clusters_map),
            "createdIncidents": created_incidents,
            "updatedIncidents": updated_incidents,
            "incidents": created_incidents + updated_incidents,
        }

    @staticmethod
    def add_incident_task(
        db: Session,
        incident_id: str,
        title: str,
        assigned_to: str,
        due_in_hours: int = 4,
    ) -> Dict[str, Any]:
        incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found.")

        now = datetime.datetime.now(datetime.timezone.utc)
        task_id = f"TSK-{uuid.uuid4().hex[:6].upper()}"
        task = {
            "id": task_id,
            "title": title,
            "assignedTo": assigned_to,
            "status": "OPEN",
            "dueAt": (now + datetime.timedelta(hours=due_in_hours)).isoformat(),
            "createdAt": now.isoformat(),
        }

        tasks = json.loads(getattr(incident, "tasks_json", "[]") or "[]")
        tasks.append(task)
        incident.tasks_json = json.dumps(tasks)
        db.commit()
        return task

    @staticmethod
    def record_lessons_learned(
        db: Session,
        incident_id: str,
        lessons_learned_text: str,
        actor: str,
        actor_role: str,
    ) -> Dict[str, Any]:
        incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found.")

        incident.lessons_learned = lessons_learned_text
        incident.lifecycle_phase = "LESSONS_LEARNED"
        db.commit()

        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="INCIDENT_LESSONS_LEARNED_RECORDED",
            entity_type="INCIDENT",
            entity_id=incident.id,
            org_id=incident.org_id,
            metadata={"length": len(lessons_learned_text)},
        )
        return {"incidentId": incident.id, "lessonsLearned": lessons_learned_text}

    @staticmethod
    def merge_incidents(
        db: Session,
        org_id: str,
        target_incident_id: str,
        source_incident_ids: List[str],
        actor: str,
        actor_role: str,
        reason: str = "Correlated duplicate cases merged",
    ) -> IncidentModel:
        target = db.query(IncidentModel).filter(
            IncidentModel.id == target_incident_id,
            IncidentModel.org_id == org_id,
        ).first()
        if not target:
            raise ValueError(f"Target incident {target_incident_id} not found")
        clean_sources = [sid for sid in dict.fromkeys(source_incident_ids) if sid and sid != target_incident_id]
        if not clean_sources:
            raise ValueError("Provide at least one distinct source incident ID to merge")

        sources = db.query(IncidentModel).filter(
            IncidentModel.org_id == org_id,
            IncidentModel.id.in_(clean_sources),
        ).all()
        if len(sources) != len(clean_sources):
            raise ValueError("One or more source incidents were not found in this organization")

        now = datetime.datetime.now(datetime.timezone.utc)
        ev_ids = set(json.loads(target.evidence_ids or "[]"))
        al_ids = set(json.loads(target.alert_ids or "[]"))
        a_ids = set(json.loads(target.affected_asset_ids or "[]"))
        a_names = set(json.loads(target.affected_asset_names or "[]"))
        ips = set(json.loads(target.attacker_ips or "[]"))
        mitre = set(json.loads(target.mitre_techniques or "[]"))
        merged_from = list(json.loads(getattr(target, "merged_from_ids_json", "[]") or "[]"))
        timeline = json.loads(target.timeline or "[]")

        for src in sources:
            ev_ids.update(json.loads(src.evidence_ids or "[]"))
            al_ids.update(json.loads(src.alert_ids or "[]"))
            a_ids.update(json.loads(src.affected_asset_ids or "[]"))
            a_names.update(json.loads(src.affected_asset_names or "[]"))
            ips.update(json.loads(src.attacker_ips or "[]"))
            mitre.update(json.loads(src.mitre_techniques or "[]"))
            if src.id not in merged_from:
                merged_from.append(src.id)
            src.merged_into_id = target.id
            src.status = "CLOSED"
            src.closure_classification = src.closure_classification or "Benign Positive"
            src_tl = json.loads(src.timeline or "[]")
            src_tl.append({"timestamp": now.isoformat(), "event": f"Merged into {target.id}", "actor": actor, "notes": reason})
            src.timeline = json.dumps(src_tl)
            src.updated_at = now

        target.evidence_ids = json.dumps(sorted(ev_ids))
        target.alert_ids = json.dumps(sorted(al_ids))
        target.affected_asset_ids = json.dumps(sorted(a_ids))
        target.affected_asset_names = json.dumps(sorted(a_names))
        target.attacker_ips = json.dumps(sorted(ips))
        target.mitre_techniques = json.dumps(sorted(mitre))
        target.merged_from_ids_json = json.dumps(merged_from)
        timeline.append({"timestamp": now.isoformat(), "event": f"Merged source incidents {clean_sources}", "actor": actor, "notes": reason})
        target.timeline = json.dumps(timeline)
        target.updated_at = now
        db.commit()
        db.refresh(target)

        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="INCIDENTS_MERGED",
            entity_type="INCIDENT",
            entity_id=target.id,
            org_id=org_id,
            metadata={"mergedSources": clean_sources, "reason": reason},
        )
        return target


incident_lifecycle_engine = IncidentLifecycleEngine()
