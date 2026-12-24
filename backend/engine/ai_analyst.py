import datetime
import uuid
from typing import Dict, List, Any, Optional
from backend.engine.event_store import event_store
from backend.database.session import SessionLocal
from backend.database.models import IncidentModel, AssetModel, AlertModel
from backend.engine.ai_providers import run_grounded_ai_analysis


class AIAnalystEngine:
    """
    Evidence-Grounded AI SOC Analyst & Adaptive Evidence Evaluator.
    Executes CyberShark's 10-step redacted, fallback-safe, citation-verified workflow.
    """
    def __init__(self):
        pass

    def investigate(self, query: str, org_id: Optional[str] = None, prefer_local: Optional[bool] = None) -> Dict[str, Any]:
        report_id = f"RPT-AI-{uuid.uuid4().hex[:6].upper()}"
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        target_org = org_id or "ORG-CYBERSHARK"

        # Step 1-4: Query normalized, deduplicated tenant telemetry (never send every raw event blindly)
        matched_events, total = event_store.query_events(query=query, org_id=org_id, limit=20)
        evidence_ids = [ev["id"] for ev in matched_events]
        matched_hosts = {str(ev.get("host") or "").lower() for ev in matched_events if ev.get("host")}

        db = SessionLocal()
        try:
            inc_q = db.query(IncidentModel)
            asset_q = db.query(AssetModel)
            if org_id:
                inc_q = inc_q.filter(IncidentModel.org_id == org_id)
                asset_q = asset_q.filter(AssetModel.org_id == org_id)

            incidents = inc_q.all()
            query_terms = [k for k in query.lower().split() if len(k) > 3]
            related_incidents = [
                inc.id for inc in incidents if any(k in (inc.title or "").lower() or k in (inc.summary or "").lower() for k in query_terms)
            ]

            assets = asset_q.all()
            related_assets = [
                a.id
                for a in assets
                if (a.hostname and (a.hostname.lower() in query.lower() or a.hostname.lower() in matched_hosts))
                or (a.ip and a.ip in query)
            ]

            mitre_list = sorted({
                str(ev.get("mitreTechnique") or ev.get("techniqueId"))
                for ev in matched_events
                if ev.get("mitreTechnique") or ev.get("techniqueId")
            })

            critical_count = sum(1 for ev in matched_events if ev.get("severity") == "critical")
            high_count = sum(1 for ev in matched_events if ev.get("severity") == "high")

            # Step 5-8: Minimal sanitized investigation context -> Multi-model AI workflow + citation validation
            minimal_events = [
                {
                    "id": ev.get("id"),
                    "eventType": ev.get("eventType") or ev.get("event_type"),
                    "severity": ev.get("severity", "info"),
                    "host": ev.get("host"),
                    "timestamp": ev.get("timestamp"),
                    "sourceIp": ev.get("sourceIp") or ev.get("src_ip"),
                    "mitre": ev.get("mitreTechnique") or ev.get("techniqueId"),
                    "message": str(ev.get("message") or ev.get("rawLog") or "")[:240],
                }
                for ev in matched_events[:12]
            ]
            ai_res = run_grounded_ai_analysis(
                db=db,
                org_id=target_org,
                operation="investigate",
                context_payload={
                    "query": query,
                    "severity_counts": {"critical": critical_count, "high": high_count, "total": len(matched_events)},
                    "related_incident_ids": related_incidents[:10],
                    "related_asset_ids": related_assets[:10],
                    "mitre_techniques": mitre_list,
                    "events": minimal_events,
                },
                verified_evidence_ids=evidence_ids,
                require_secondary_on_high_impact=True,
                prefer_local=prefer_local,
            )
        finally:
            db.close()

        # Preserve canonical verdict contract expected by existing callers & tests
        if critical_count > 0:
            verdict = "CRITICAL_THREAT"
            summary = f"Found {critical_count} critical-severity records among {len(evidence_ids)} matches reviewed. Validate the activity before declaring an incident."
        elif high_count > 0:
            verdict = "HIGH_RISK"
            summary = f"Found {high_count} high-severity records among {len(evidence_ids)} matches reviewed. Investigate the cited events."
        elif matched_events:
            verdict = "SUSPICIOUS_ANOMALY"
            summary = f"Routine operational or suspicious telemetry observed across {len(evidence_ids)} events. Further verification recommended."
        else:
            verdict = "INSUFFICIENT_EVIDENCE"
            summary = f"No telemetry matching '{query}' found in current retention window. Insufficient evidence to substantiate anomalous behavior."

        findings = []
        if matched_events:
            for ev in matched_events[:5]:
                findings.append(
                    f"Observed '{ev.get('eventType')}' on {ev.get('host')} at {ev.get('timestamp')} (Source IP: {ev.get('sourceIp', 'N/A')}, Evidence: {ev['id']})"
                )
        else:
            findings.append("No active alerts or anomalous event signatures correlated with query keywords.")

        recommendations = [
            {
                "id": f"REC-{uuid.uuid4().hex[:4].upper()}",
                "title": "Validate Host Integrity & Active Network Sockets",
                "priority": "IMMEDIATE" if critical_count > 0 else "ROUTINE",
                "description": "Inspect running processes and established TCP sockets on target host using CyberShark forwarder telemetry.",
                "actionablePlaybookId": "PB-001",
                "blastRadius": "Endpoint only; no network partition",
                "requiresHumanApproval": True,
            },
            {
                "id": f"REC-{uuid.uuid4().hex[:4].upper()}",
                "title": "Initiate Containment Workflow if Attacker IP Confirmed",
                "priority": "HIGH" if high_count > 0 else "ROUTINE",
                "description": "Submit SOAR containment request to block offending external source IP on perimeter firewall gateway.",
                "actionablePlaybookId": "PB-002",
                "blastRadius": "Subnet firewall rule; non-disruptive",
                "requiresHumanApproval": True,
            }
        ]

        return {
            "id": report_id,
            "query": query,
            "timestamp": now_iso,
            "verdict": verdict,
            "aiVerdict": ai_res.get("verdict"),
            "uncertainty": ai_res.get("uncertainty"),
            "confidence": ai_res.get("confidence"),
            "summary": summary,
            "aiSummary": ai_res.get("summary"),
            "evidenceCoverage": round(100 * len(evidence_ids) / total, 1) if total else None,
            "sourceReliability": None,
            "freshness": None,
            "crossSourceAgreement": None,
            "findings": findings,
            "evidenceIds": evidence_ids,
            "citedEvidenceIds": ai_res.get("citedEvidenceIds", []),
            "citationValidation": ai_res.get("citationValidation", {}),
            "relatedAssetIds": related_assets,
            "relatedIncidentIds": related_incidents,
            "mitreTechniques": mitre_list,
            "recommendations": recommendations if matched_events else [],
            "requiresHumanApproval": True,
            "providerUsed": ai_res.get("providerUsed", "local"),
            "modelUsed": ai_res.get("modelUsed", "local-deterministic"),
            "modelVersion": ai_res.get("modelVersion", "2.0.0"),
            "fallbackUsed": ai_res.get("fallbackUsed", False),
            "cacheHit": ai_res.get("cacheHit", False),
            "secondaryReview": ai_res.get("secondaryReview"),
            "redactionApplied": True,
            "usageMetrics": ai_res.get("usageMetrics", {}),
        }

ai_analyst_engine = AIAnalystEngine()
