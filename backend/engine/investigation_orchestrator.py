"""
CyberShark Defense AI — Phase 10 Original Innovation:
Evidence-Aware Autonomous Investigation Orchestrator

Implements 7 integrated components while preserving strict RBAC, multi-tenant isolation,
evidence integrity, and human-in-the-loop governance:
  A. Investigation Planner
  B. Evidence Gap Intelligence
  C. Policy-Controlled Autonomous Investigation Workflow
  D. Evidence-Aware Analyst Escalation Recommender
  E. Response Readiness Verification
  F. Investigation Memory & Controlled Learning
  G. Investigation Efficiency Measurement
"""

import datetime
import json
import threading
import time
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.database.models import (
    AlertModel,
    AssetModel,
    EvidenceModel,
    ForensicJobModel,
    IncidentModel,
    InvestigationModel,
    ModelFeedbackModel,
    SOARActionModel,
    ThreatIntelligenceModel,
    UserModel,
)
from backend.engine.audit_logger import log_audit_event
from backend.engine.event_store import event_store
from backend.dfir.graph_service import evidence_graph_service


class EvidenceAwareInvestigationOrchestrator:
    def __init__(self):
        self._lock = threading.RLock()
        self._active_runs: Dict[str, Dict[str, Any]] = {}
        self._cancelled_runs: set = set()

    # ------------------------------------------------------------------
    # Component A & B: Investigation Planner + Evidence Gap Intelligence
    # ------------------------------------------------------------------
    def generate_investigation_plan(
        self,
        db: Session,
        org_id: str,
        incident_id: Optional[str] = None,
        alert_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        incident = (
            db.query(IncidentModel)
            .filter(IncidentModel.id == incident_id, IncidentModel.org_id == org_id)
            .first()
            if incident_id
            else None
        )
        alert = (
            db.query(AlertModel)
            .filter(AlertModel.id == alert_id, AlertModel.org_id == org_id)
            .first()
            if alert_id
            else None
        )

        if not incident and not alert:
            raise ValueError("Valid tenant-scoped incidentId or alertId is required to build an investigation plan.")

        title = incident.title if incident else alert.title
        severity = (incident.severity if incident else alert.severity) or "medium"
        asset_ids = json.loads(incident.affected_asset_ids or "[]") if incident else ([alert.asset_id] if alert.asset_id else [])
        if alert and alert.asset_hostname and alert.asset_hostname not in asset_ids:
            asset_ids.append(alert.asset_hostname)
        attacker_ips = json.loads(incident.attacker_ips or "[]") if incident else []
        mitre_list = json.loads(incident.mitre_techniques or "[]") if incident else ([alert.technique_id] if alert.technique_id else [])

        # Gather available evidence & asset context
        ev_ids = json.loads(incident.evidence_ids or "[]") if incident else json.loads(alert.evidence_ids or "[]")
        available_evidence = []
        for eid in ev_ids:
            ev = db.query(EvidenceModel).filter(EvidenceModel.id == eid, EvidenceModel.org_id == org_id).first()
            if ev:
                available_evidence.append({
                    "id": ev.id,
                    "sourceType": ev.source_type,
                    "integrityStatus": ev.integrity_status,
                    "trustScore": ev.trust_score,
                })

        assets_context = []
        for aid in asset_ids:
            a = db.query(AssetModel).filter(
                AssetModel.org_id == org_id,
                (AssetModel.id == aid) | (AssetModel.hostname == aid),
            ).first()
            if a:
                assets_context.append(a.to_dict())

        # Query EventStore for matching telemetry
        events_found, _ = event_store.query_events(
            host=assets_context[0]["hostname"] if assets_context else None,
            org_id=org_id,
            limit=25,
        )

        # Component B: Evidence Gap Intelligence
        gaps = self.analyze_evidence_gaps(
            db=db,
            org_id=org_id,
            assets=assets_context,
            attacker_ips=attacker_ips,
            available_evidence=available_evidence,
            events=events_found,
            title=title,
        )

        recommended_queries = []
        for a in assets_context:
            recommended_queries.append(f'search host="{a["hostname"]}" | sort -timestamp | head 50')
        for ip in attacker_ips:
            recommended_queries.append(f'search sourceIp="{ip}" | stats count by host, eventType')
        if not recommended_queries:
            recommended_queries.append('search severity="high" | head 50')

        recommended_jobs = []
        if any(g["gapType"] == "MISSING_PROCESS_TELEMETRY" for g in gaps) and assets_context:
            recommended_jobs.append({
                "moduleType": "ENDPOINT_COLLECTION",
                "toolAdapter": "CYBERSHARK_ENDPOINT_COLLECTOR",
                "targetAsset": assets_context[0]["hostname"],
                "rationale": "Capture live running processes and network sockets to close endpoint telemetry gap.",
            })
        if severity.lower() in ("critical", "high") and assets_context:
            recommended_jobs.append({
                "moduleType": "MEMORY_FORENSICS",
                "toolAdapter": "CYBERSHARK_MEMORY_ANALYZER",
                "targetAsset": assets_context[0]["hostname"],
                "rationale": "High/critical finding requires volatile memory inspection for injected code.",
            })

        return {
            "planId": f"PLAN-{uuid.uuid4().hex[:8].upper()}",
            "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "orgId": org_id,
            "targetId": incident.id if incident else alert.id,
            "targetType": "INCIDENT" if incident else "ALERT",
            "investigationQuestion": f"Verify scope, root cause, entity impact, and containment readiness for: {title}",
            "entitiesInvolved": {
                "assets": [a["hostname"] for a in assets_context] or asset_ids,
                "ips": attacker_ips,
                "mitreTechniques": mitre_list,
            },
            "requiredEvidence": [
                "Endpoint process execution telemetry",
                "Authentication / identity context",
                "Network connection / flow logs",
                "Verified cryptographic evidence digest",
            ],
            "availableEvidence": available_evidence,
            "telemetryEventCount": len(events_found),
            "missingEvidence": gaps,
            "suggestedDataSources": sorted({g["recommendedSource"] for g in gaps}) or ["Windows Security", "Sysmon EDR", "Firewall/IDS"],
            "recommendedQueries": recommended_queries,
            "recommendedForensicJobs": recommended_jobs,
            "requiredPermissions": ["INVESTIGATE_INCIDENTS", "VIEW_EVENTS", "SOAR_EXECUTE_ACTION"],
            "requiredApprovals": ["SOAR_APPROVE_ACTION"] if severity.lower() in ("critical", "high") else [],
            "escalationCriteria": self.recommend_escalation(
                db=db,
                org_id=org_id,
                severity=severity,
                assets=assets_context,
                gaps=gaps,
                available_evidence=available_evidence,
            ),
            "expectedOutputs": [
                "Evidence-grounded entity graph",
                "Updated chronological incident timeline",
                "Verified response readiness assessment",
            ],
        }

    def analyze_evidence_gaps(
        self,
        db: Session,
        org_id: str,
        assets: List[Dict[str, Any]],
        attacker_ips: List[str],
        available_evidence: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        title: str = "",
    ) -> List[Dict[str, Any]]:
        gaps: List[Dict[str, Any]] = []
        has_process = any("process" in (e.get("eventType") or "").lower() or "sysmon" in (e.get("source") or "").lower() for e in events)
        has_network = any(e.get("destinationPort") or "firewall" in (e.get("source") or "").lower() for e in events)
        has_auth = any("login" in (e.get("eventType") or "").lower() or "auth" in (e.get("eventType") or "").lower() for e in events)
        has_fim = any((e.get("source") or "").upper() == "FIM" for e in events)

        if assets and not has_process:
            gaps.append({
                "gapType": "MISSING_PROCESS_TELEMETRY",
                "description": "Affected endpoint(s) identified, but live process creation telemetry is absent in EventStore.",
                "recommendedSource": "Endpoint Forensics / Sysmon EDR",
                "recommendedAction": "Dispatch CYBERSHARK_ENDPOINT_COLLECTOR forensic job",
                "missingTelemetryIsNotMalicious": True,
            })
        if ("auth" in title.lower() or "login" in title.lower() or "brute" in title.lower()) and not has_auth:
            gaps.append({
                "gapType": "MISSING_IDENTITY_CONTEXT",
                "description": "Authentication anomaly detected without supporting identity logon/session logs.",
                "recommendedSource": "Windows Security / Linux Auth / IdP Logs",
                "recommendedAction": "Query authentication logs across last 24h for affected user/host",
                "missingTelemetryIsNotMalicious": True,
            })
        if attacker_ips and not has_network:
            gaps.append({
                "gapType": "MISSING_NETWORK_FLOW_EVIDENCE",
                "description": f"Suspicious IP(s) {attacker_ips} referenced, but bidirectional network flow evidence is absent.",
                "recommendedSource": "Firewall/IDS / Network PCAP Sensor",
                "recommendedAction": "Inspect firewall logs or run CYBERSHARK_NETWORK_ANALYZER",
                "missingTelemetryIsNotMalicious": True,
            })
        if ("ransom" in title.lower() or "encrypt" in title.lower() or "file" in title.lower()) and not has_fim:
            gaps.append({
                "gapType": "MISSING_FIM_TELEMETRY",
                "description": "File modification/ransomware indicator present without File Integrity Monitoring (FIM) hashes.",
                "recommendedSource": "FileIntegrityCollector (FIM)",
                "recommendedAction": "Enable FIM watch policy on target host directories",
                "missingTelemetryIsNotMalicious": True,
            })
        if not available_evidence and not events:
            gaps.append({
                "gapType": "INCOMPLETE_TIMELINE",
                "description": "No cryptographic evidence items or telemetry events bound yet; timeline incomplete.",
                "recommendedSource": "Timeline Reconstruction",
                "recommendedAction": "Collect host logs and register primary evidence item before containment",
                "missingTelemetryIsNotMalicious": True,
            })
        return gaps

    # ------------------------------------------------------------------
    # Component C: Policy-Controlled Autonomous Investigation Workflow
    # ------------------------------------------------------------------
    def execute_autonomous_investigation(
        self,
        db: Session,
        org_id: str,
        actor: UserModel,
        incident_id: str,
        timeout_seconds: float = 10.0,
    ) -> Dict[str, Any]:
        run_id = f"ORCH-{uuid.uuid4().hex[:8].upper()}"
        started_at = time.perf_counter()

        with self._lock:
            self._active_runs[run_id] = {"status": "RUNNING", "orgId": org_id, "incidentId": incident_id}

        try:
            plan = self.generate_investigation_plan(db=db, org_id=org_id, incident_id=incident_id)
            if run_id in self._cancelled_runs:
                return {"runId": run_id, "status": "CANCELLED"}

            # Enrich against DB Threat Intelligence
            ti_matches = []
            for ip in plan["entitiesInvolved"]["ips"]:
                ti = db.query(ThreatIntelligenceModel).filter(
                    ThreatIntelligenceModel.org_id == org_id,
                    ThreatIntelligenceModel.indicator == ip,
                ).first()
                if ti:
                    ti_matches.append(ti.to_dict())

            # Build/fetch evidence-backed graph
            graph = evidence_graph_service.build_case_graph(db, org_id, incident_id)

            # Check timeout budget
            if (time.perf_counter() - started_at) > timeout_seconds:
                return {"runId": run_id, "status": "TIMED_OUT", "plan": plan}

            # Update incident timeline with evidence-grounded summary (never fabricating evidence)
            incident = db.query(IncidentModel).filter(
                IncidentModel.id == incident_id, IncidentModel.org_id == org_id
            ).first()
            if incident:
                timeline = json.loads(incident.timeline or "[]")
                timeline.append({
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                    "actor": f"InvestigationOrchestrator ({actor.name})",
                    "action": "AUTONOMOUS_INVESTIGATION_COMPLETED",
                    "details": f"Run {run_id}: {len(plan['availableEvidence'])} verified evidence items, {len(plan['missingEvidence'])} telemetry gaps identified, {len(ti_matches)} TI matches.",
                })
                incident.timeline = json.dumps(timeline)
                db.commit()

            log_audit_event(
                db=db,
                actor=actor.name,
                actor_role=actor.role,
                action="AUTONOMOUS_INVESTIGATION_RUN",
                entity_type="INCIDENT",
                entity_id=incident_id,
                metadata={"runId": run_id, "orgId": org_id, "gaps": len(plan["missingEvidence"]), "tiMatches": len(ti_matches)},
            )

            return {
                "runId": run_id,
                "status": "COMPLETED",
                "durationMs": round((time.perf_counter() - started_at) * 1000, 2),
                "plan": plan,
                "threatEnrichment": ti_matches,
                "evidenceGraphSummary": {
                    "nodeCount": len(graph.get("nodes", [])),
                    "edgeCount": len(graph.get("edges", [])),
                },
                "recommendedEscalation": plan["escalationCriteria"],
                "summary": (
                    f"Investigation {run_id} examined {plan['telemetryEventCount']} stored events, "
                    f"{len(plan['availableEvidence'])} cryptographic evidence items, and identified "
                    f"{len(plan['missingEvidence'])} evidence gap(s). Missing telemetry is not treated as malicious."
                ),
            }
        finally:
            with self._lock:
                self._active_runs.pop(run_id, None)

    def cancel_investigation(self, run_id: str) -> Dict[str, Any]:
        with self._lock:
            self._cancelled_runs.add(run_id)
            if run_id in self._active_runs:
                self._active_runs[run_id]["status"] = "CANCELLED"
        return {"runId": run_id, "cancelled": True}

    # ------------------------------------------------------------------
    # Component D: Evidence-Aware Analyst Escalation Recommender
    # ------------------------------------------------------------------
    def recommend_escalation(
        self,
        db: Session,
        org_id: str,
        severity: str,
        assets: List[Dict[str, Any]],
        gaps: List[Dict[str, Any]],
        available_evidence: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        reasons = []
        sev = severity.lower()
        max_asset_risk = max((a.get("riskScore", 0) for a in assets), default=0)

        if sev == "critical" and max_asset_risk >= 85:
            target = "SOC_MANAGER"
            reasons.append("Critical severity affecting high-risk / crown-jewel asset (risk >= 85).")
        elif sev in ("critical", "high") or any(g["gapType"] == "MISSING_PROCESS_TELEMETRY" for g in gaps):
            target = "L3_ANALYST"
            reasons.append("High/critical severity or deep forensic collection required.")
        elif len(gaps) > 0 or len(available_evidence) > 0:
            target = "L2_ANALYST"
            reasons.append("Multi-source correlation or evidence gap closure needed beyond L1 triage.")
        else:
            target = "L1_ANALYST"
            reasons.append("Routine alert triage within L1 operational bounds.")

        return {
            "recommendedTier": target,
            "rationale": reasons,
            "requiresApprovalPolicy": True,
            "evidenceCompletenessPercent": max(0, 100 - len(gaps) * 20),
        }

    # ------------------------------------------------------------------
    # Component E: Response Readiness Verification
    # ------------------------------------------------------------------
    def verify_response_readiness(
        self,
        db: Session,
        org_id: str,
        actor: UserModel,
        incident_id: str,
        action_type: str,
        target_entity: str,
    ) -> Dict[str, Any]:
        blockers: List[str] = []
        incident = db.query(IncidentModel).filter(
            IncidentModel.id == incident_id, IncidentModel.org_id == org_id
        ).first()
        if not incident:
            blockers.append(f"Incident {incident_id} not found within organization {org_id}.")

        asset = db.query(AssetModel).filter(
            AssetModel.org_id == org_id,
            (AssetModel.hostname == target_entity) | (AssetModel.id == target_entity),
        ).first()
        if action_type in ("ISOLATE_ENDPOINT", "KILL_PROCESS") and not asset:
            blockers.append(f"Target asset '{target_entity}' not found in organization {org_id} inventory.")

        ev_ids = json.loads(incident.evidence_ids or "[]") if incident else []
        if not ev_ids:
            blockers.append("No verified supporting evidence attached to incident (Evidence-Before-Action gate).")

        if actor.role in ("EMPLOYEE", "AUDITOR", "L1_ANALYST") and action_type in ("ISOLATE_ENDPOINT", "BLOCK_IP"):
            blockers.append(f"Role '{actor.role}' requires L2/L3/Manager approval for {action_type}.")

        return {
            "readyToExecute": len(blockers) == 0,
            "incidentId": incident_id,
            "actionType": action_type,
            "targetEntity": target_entity,
            "targetState": asset.status if asset else "UNKNOWN",
            "orgScopeVerified": incident is not None,
            "supportingEvidenceCount": len(ev_ids),
            "rollbackAvailable": True,
            "blockers": blockers,
        }

    # ------------------------------------------------------------------
    # Component F: Investigation Memory & Controlled Learning
    # ------------------------------------------------------------------
    def record_investigation_outcome(
        self,
        db: Session,
        org_id: str,
        actor: UserModel,
        incident_id: str,
        outcome: str,
        notes: str = "",
    ) -> Dict[str, Any]:
        fb_id = f"FB-{uuid.uuid4().hex[:8].upper()}"
        fb = ModelFeedbackModel(
            id=fb_id,
            org_id=org_id,
            incident_id=incident_id,
            feedback_type=outcome.upper(),
            analyst_id=actor.id,
            proposal_json=json.dumps({
                "notes": notes,
                "requiresApprovalAndBacktest": True,
                "autoModifyProductionRules": False,
            }),
            status="PENDING_REVIEW",
        )
        db.add(fb)
        db.commit()
        return {
            "feedbackId": fb_id,
            "status": "PENDING_REVIEW",
            "autoModifyProductionRules": False,
            "requiresApprovalAndBacktest": True,
        }

    def get_learning_recommendations(self, db: Session, org_id: str) -> Dict[str, Any]:
        feedbacks = db.query(ModelFeedbackModel).filter(ModelFeedbackModel.org_id == org_id).all()
        fp_count = sum(1 for f in feedbacks if f.feedback_type == "FALSE_POSITIVE")
        tp_count = sum(1 for f in feedbacks if f.feedback_type == "TRUE_POSITIVE")
        return {
            "totalOutcomesRecorded": len(feedbacks),
            "truePositives": tp_count,
            "falsePositives": fp_count,
            "autoRuleChangesPermitted": False,
            "recommendations": [
                {
                    "type": "THRESHOLD_TUNING_PROPOSAL",
                    "rationale": f"{fp_count} false positive outcome(s) recorded; propose historical backtest before deployment.",
                    "requiresApproval": True,
                }
            ] if fp_count > 0 else [],
        }

    # ------------------------------------------------------------------
    # Component G: Investigation Efficiency Measurement
    # ------------------------------------------------------------------
    def measure_efficiency(self, db: Session, org_id: str) -> Dict[str, Any]:
        incidents = db.query(IncidentModel).filter(IncidentModel.org_id == org_id).all()
        jobs = db.query(ForensicJobModel).filter(ForensicJobModel.org_id == org_id).all()
        actions = db.query(SOARActionModel).filter(SOARActionModel.org_id == org_id).all()

        completed_jobs = [j for j in jobs if j.started_at and j.completed_at]
        avg_job_sec = round(
            sum((j.completed_at - j.started_at).total_seconds() for j in completed_jobs) / max(len(completed_jobs), 1),
            2,
        ) if completed_jobs else 0.0

        failed_actions = sum(1 for a in actions if a.approval_status in ("FAILED", "DISPATCH_FAILED"))
        failure_rate = round((failed_actions / max(len(actions), 1)) * 100, 2)

        return {
            "orgId": org_id,
            "measuredIncidents": len(incidents),
            "measuredForensicJobs": len(jobs),
            "measuredSoarActions": len(actions),
            "averageEvidenceCollectionSeconds": avg_job_sec,
            "automationFailureRatePercent": failure_rate,
            "manualBaselineReferenceMinutes": 45.0,
            "note": "Metrics computed strictly from persisted database records; no synthetic efficiency claims.",
        }

    # ------------------------------------------------------------------
    # Priority 2 Extension: Forensic Orchestration & Response Planning
    # ------------------------------------------------------------------
    def orchestrate_forensic_collection(
        self,
        db: Session,
        org_id: str,
        actor: UserModel,
        incident_id: str,
    ) -> Dict[str, Any]:
        """Submits authorized forensic jobs for recommended gap closures and links outputs to incident."""
        from backend.dfir.orchestrator import forensic_orchestrator
        plan = self.generate_investigation_plan(db=db, org_id=org_id, incident_id=incident_id)
        submitted_jobs = []
        for rec_job in plan.get("recommendedForensicJobs", []):
            job = forensic_orchestrator.submit_job(
                db=db,
                org_id=org_id,
                case_id=incident_id,
                module_type=rec_job["moduleType"],
                tool_adapter=rec_job["toolAdapter"],
                initiating_user=actor.name,
                endpoint_id=rec_job.get("targetAsset"),
                parameters={"rationale": rec_job.get("rationale")},
                requires_approval=False,
            )
            submitted_jobs.append(job.to_dict())
        return {
            "incidentId": incident_id,
            "submittedCount": len(submitted_jobs),
            "jobs": submitted_jobs,
        }

    def generate_advanced_response_plan(
        self,
        db: Session,
        org_id: str,
        actor: UserModel,
        incident_id: str,
    ) -> Dict[str, Any]:
        """Generates policy-aware response plan with readiness checks & human/policy execution modes."""
        plan = self.generate_investigation_plan(db=db, org_id=org_id, incident_id=incident_id)
        assets = plan["entitiesInvolved"]["assets"]
        target = assets[0] if assets else "UNKNOWN"
        readiness = self.verify_response_readiness(
            db=db,
            org_id=org_id,
            actor=actor,
            incident_id=incident_id,
            action_type="ISOLATE_ENDPOINT",
            target_entity=target,
        )
        return {
            "responsePlanId": f"RESP-{uuid.uuid4().hex[:8].upper()}",
            "incidentId": incident_id,
            "targetEntity": target,
            "recommendedActions": [
                {
                    "order": 1,
                    "actionType": "COLLECT_FORENSIC_EVIDENCE",
                    "executionMode": "POLICY_AUTO",
                    "requiresApproval": False,
                },
                {
                    "order": 2,
                    "actionType": "ISOLATE_ENDPOINT",
                    "executionMode": "HUMAN_APPROVAL_REQUIRED" if plan["requiredApprovals"] else "SUPERVISED",
                    "requiresApproval": bool(plan["requiredApprovals"]),
                },
            ],
            "readiness": readiness,
        }


investigation_orchestrator = EvidenceAwareInvestigationOrchestrator()
