"""
CyberShark Defense AI — Multi-Tier Analyst Escalation Engine (L1 / L2 / L3 / SOC Manager)
Manages structured handshakes, context bundling, receiver acknowledgments, and escalation triggers.
"""

import json
import uuid
import datetime
from typing import Dict, List, Any, Optional
from sqlalchemy.orm import Session
from backend.database.models import (
    EscalationRecordModel,
    IncidentModel,
    EvidenceModel,
    UserModel,
    NotificationModel,
)
from backend.engine.audit_logger import log_audit_event

ESCALATION_ROLES = ["L1_ANALYST", "L2_ANALYST", "L3_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"]

ESCALATION_TRIGGERS = [
    "SEVERITY_THRESHOLD",
    "CONFIDENCE_THRESHOLD",
    "INVESTIGATION_TIME_EXCEEDED",
    "EVIDENCE_INSUFFICIENT",
    "INSUFFICIENT_EVIDENCE_FOR_L1_RESOLUTION",
    "CRITICAL_ASSET_AFFECTED",
    "MULTIPLE_ENDPOINTS_AFFECTED",
    "PRIVILEGE_ESCALATION_SUSPECTED",
    "HIGH_SEVERITY_CONFIRMED",
    "L1_PERMISSIONS_INSUFFICIENT",
    "FORENSIC_SPECIALIST_REQUIRED",
    "BUSINESS_IMPACT_THRESHOLD_EXCEEDED",
    "MANUAL_ANALYST_DISCRETION",
]

class EscalationEngine:
    @staticmethod
    def create_escalation_request(
        db: Session,
        org_id: str,
        incident_id: str,
        from_analyst_id: str,
        from_role: str,
        to_role: str,
        reason: str,
        trigger_type: str,
        risk_summary: str,
        recommended_next_actions: str,
        to_analyst_id: Optional[str] = None,
    ) -> EscalationRecordModel:
        """
        Bundles complete investigation context and creates a pending escalation record.
        """
        incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found.")
        if incident.org_id != org_id:
            raise ValueError("Incident not found in the current organization.")

        if to_role not in ESCALATION_ROLES:
            raise ValueError(f"Target role '{to_role}' is not a recognized escalation role. Allowed: {ESCALATION_ROLES}")

        if trigger_type not in ESCALATION_TRIGGERS:
            raise ValueError(f"Trigger '{trigger_type}' not in recognized escalation triggers.")

        # Gather investigation context snapshot
        evidence_items = db.query(EvidenceModel).filter(EvidenceModel.associated_incidents.contains(incident_id)).all()
        evidence_refs = [e.id for e in evidence_items]

        context_snapshot = {
            "incidentId": incident.id,
            "incidentTitle": incident.title,
            "title": incident.title,
            "severity": incident.severity,
            "lifecyclePhase": getattr(incident, "lifecycle_phase", "TRIAGE"),
            "summary": incident.summary,
            "evidenceReferences": evidence_refs,
            "timelineEvents": json.loads(incident.timeline or "[]"),
            "affectedAssets": json.loads(incident.affected_asset_ids or "[]"),
            "attackerIps": json.loads(incident.attacker_ips or "[]"),
            "mitreTechniques": json.loads(incident.mitre_techniques or "[]"),
            "escalatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }

        esc_id = f"ESC-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.datetime.now(datetime.timezone.utc)
        record = EscalationRecordModel(
            id=esc_id,
            org_id=org_id,
            incident_id=incident_id,
            from_analyst_id=from_analyst_id,
            from_role=from_role,
            to_role=to_role,
            to_analyst_id=to_analyst_id,
            reason=reason,
            trigger_type=trigger_type,
            risk_summary=risk_summary,
            recommended_next_actions=recommended_next_actions,
            transferred_context_json=json.dumps(context_snapshot),
            status="PENDING_ACK",
            created_at=now,
        )
        db.add(record)

        recipient_ids = [to_analyst_id] if to_analyst_id else [
            u.id for u in db.query(UserModel).filter(
                UserModel.org_id == org_id,
                UserModel.role == to_role,
                UserModel.status == "ACTIVE",
            ).all()
        ]
        if not recipient_ids:
            recipient_ids = ["SOC_MANAGER"]
        for recipient_id in recipient_ids:
            db.add(NotificationModel(
                id=f"NTF-{uuid.uuid4().hex[:10].upper()}",
                org_id=org_id,
                recipient_id=recipient_id,
                recipient_role=to_role,
                event_type="ESCALATION_CREATED",
                entity_type="ESCALATION",
                entity_id=esc_id,
                priority="CRITICAL" if incident.severity.lower() == "critical" else "HIGH",
                message=f"Incident {incident_id} escalated to {to_role}: {reason}",
                deep_link=f"/incidents/{incident_id}",
                delivery_status="PERSISTED",
                delivered_at=now,
            ))

        db.commit()
        db.refresh(record)

        log_audit_event(
            db,
            actor=from_analyst_id,
            actor_role=from_role,
            action="INCIDENT_ESCALATION_REQUESTED",
            entity_type="INCIDENT",
            entity_id=incident_id,
            status="PENDING",
            org_id=org_id,
            metadata={"escalationId": esc_id, "toRole": to_role, "trigger": trigger_type},
        )
        return record

    @staticmethod
    def acknowledge_escalation(
        db: Session,
        escalation_id: str,
        org_id: str,
        receiving_analyst_id: str,
        receiving_role: str,
    ) -> Dict[str, Any]:
        """
        Receiving analyst formally acknowledges transfer and assumes ownership of the incident.
        """
        record = db.query(EscalationRecordModel).filter(
            EscalationRecordModel.id == escalation_id,
            EscalationRecordModel.org_id == org_id,
        ).first()
        if not record or record.status != "PENDING_ACK":
            raise ValueError(f"Escalation record {escalation_id} not in PENDING_ACK state.")

        incident = db.query(IncidentModel).filter(
            IncidentModel.id == record.incident_id,
            IncidentModel.org_id == org_id,
        ).first()
        if not incident:
            raise ValueError(f"Incident {record.incident_id} not found.")

        if receiving_role not in ESCALATION_ROLES:
            raise ValueError("Receiving role is not eligible to acknowledge escalations.")
        if record.to_role != receiving_role and record.to_role != "SUPER_ADMIN":
            raise ValueError("This escalation was not assigned to the receiving role.")

        now = datetime.datetime.now(datetime.timezone.utc)
        record.status = "ACKNOWLEDGED"
        record.to_analyst_id = receiving_analyst_id
        record.acknowledged_at = now

        # Update incident ownership and escalation level
        incident.assigned_analyst = receiving_analyst_id
        incident.escalation_level = receiving_role.replace("_ANALYST", "")
        
        # Append to escalation history
        history = json.loads(getattr(incident, "escalation_history_json", "[]") or "[]")
        history.append({
            "escalationId": record.id,
            "transferredFrom": f"{record.from_analyst_id} ({record.from_role})",
            "transferredTo": f"{receiving_analyst_id} ({receiving_role})",
            "trigger": record.trigger_type,
            "reason": record.reason,
            "timestamp": now.isoformat(),
        })
        incident.escalation_history_json = json.dumps(history)

        db.add(NotificationModel(
            id=f"NTF-{uuid.uuid4().hex[:10].upper()}",
            org_id=org_id,
            recipient_id=record.from_analyst_id,
            recipient_role=record.from_role,
            event_type="ESCALATION_ACKNOWLEDGED",
            entity_type="ESCALATION",
            entity_id=record.id,
            priority="MEDIUM",
            message=f"{receiving_analyst_id} acknowledged escalation {record.id} and assumed ownership.",
            deep_link=f"/incidents/{incident.id}",
            delivery_status="PERSISTED",
            delivered_at=now,
        ))

        db.commit()

        log_audit_event(
            db,
            actor=receiving_analyst_id,
            actor_role=receiving_role,
            action="INCIDENT_ESCALATION_ACKNOWLEDGED",
            entity_type="INCIDENT",
            entity_id=incident.id,
            status="SUCCESS",
            org_id=record.org_id,
            metadata={"escalationId": record.id, "newOwner": receiving_analyst_id},
        )

        return {
            "escalationId": record.id,
            "incidentId": incident.id,
            "status": "ACKNOWLEDGED",
            "newAssignedAnalyst": receiving_analyst_id,
            "escalationLevel": incident.escalation_level,
            "acknowledgedAt": now.isoformat(),
        }

    @staticmethod
    def return_escalation(
        db: Session,
        escalation_id: str,
        org_id: str,
        actor_id: str,
        actor_role: str,
        reason: str,
    ) -> Dict[str, Any]:
        """Return an escalated incident back to the previous tier/sender with explicit reason and audit."""
        if not reason or len(reason.strip()) < 4:
            raise ValueError("Return reason must be at least 4 characters.")
        record = db.query(EscalationRecordModel).filter(
            EscalationRecordModel.id == escalation_id,
            EscalationRecordModel.org_id == org_id,
        ).first()
        if not record:
            raise ValueError(f"Escalation record {escalation_id} not found.")
        incident = db.query(IncidentModel).filter(
            IncidentModel.id == record.incident_id,
            IncidentModel.org_id == org_id,
        ).first()
        if not incident:
            raise ValueError(f"Incident {record.incident_id} not found.")

        now = datetime.datetime.now(datetime.timezone.utc)
        record.status = "RETURNED"
        incident.assigned_analyst = record.from_analyst_id
        incident.escalation_level = record.from_role.replace("_ANALYST", "")

        history = json.loads(getattr(incident, "escalation_history_json", "[]") or "[]")
        history.append({
            "escalationId": record.id,
            "action": "RETURNED_WITH_REASON",
            "returnedBy": f"{actor_id} ({actor_role})",
            "returnedTo": f"{record.from_analyst_id} ({record.from_role})",
            "reason": reason.strip(),
            "timestamp": now.isoformat(),
        })
        incident.escalation_history_json = json.dumps(history)
        tl = json.loads(incident.timeline or "[]")
        tl.append({
            "timestamp": now.isoformat(),
            "event": f"Escalation returned to {record.from_analyst_id} ({record.from_role})",
            "actor": actor_id,
            "notes": reason.strip(),
        })
        incident.timeline = json.dumps(tl)

        db.add(NotificationModel(
            id=f"NTF-{uuid.uuid4().hex[:10].upper()}",
            org_id=org_id,
            recipient_id=record.from_analyst_id,
            recipient_role=record.from_role,
            event_type="ESCALATION_RETURNED",
            entity_type="ESCALATION",
            entity_id=record.id,
            priority="HIGH",
            message=f"Incident {incident.id} returned by {actor_id}: {reason.strip()}",
            deep_link=f"/incidents/{incident.id}",
            delivery_status="PERSISTED",
            delivered_at=now,
        ))
        db.commit()
        log_audit_event(
            db,
            actor=actor_id,
            actor_role=actor_role,
            action="INCIDENT_ESCALATION_RETURNED",
            entity_type="INCIDENT",
            entity_id=incident.id,
            status="SUCCESS",
            org_id=org_id,
            metadata={"escalationId": record.id, "returnedTo": record.from_analyst_id, "reason": reason.strip()},
        )
        return {
            "escalationId": record.id,
            "incidentId": incident.id,
            "status": "RETURNED",
            "returnedTo": record.from_analyst_id,
            "returnedToRole": record.from_role,
            "reason": reason.strip(),
            "returnedAt": now.isoformat(),
        }

    @staticmethod
    def send_sla_reminder(
        db: Session,
        escalation_id: str,
        org_id: str,
        actor_id: str,
        actor_role: str,
    ) -> Dict[str, Any]:
        """Dispatch an auditable SLA reminder notification for a pending escalation or nearing SLA incident."""
        record = db.query(EscalationRecordModel).filter(
            EscalationRecordModel.id == escalation_id,
            EscalationRecordModel.org_id == org_id,
        ).first()
        if not record:
            raise ValueError(f"Escalation record {escalation_id} not found.")
        now = datetime.datetime.now(datetime.timezone.utc)
        created = record.created_at.replace(tzinfo=datetime.timezone.utc) if record.created_at and record.created_at.tzinfo is None else record.created_at
        age_minutes = round(((now - created).total_seconds() / 60.0), 1) if created else 0.0
        recipient = record.to_analyst_id or record.to_role
        db.add(NotificationModel(
            id=f"NTF-{uuid.uuid4().hex[:10].upper()}",
            org_id=org_id,
            recipient_id=recipient,
            recipient_role=record.to_role,
            event_type="ESCALATION_SLA_REMINDER",
            entity_type="ESCALATION",
            entity_id=record.id,
            priority="HIGH",
            message=f"SLA Reminder: Escalation {record.id} for incident {record.incident_id} pending {age_minutes}m",
            deep_link=f"/incidents/{record.incident_id}",
            delivery_status="PERSISTED",
            delivered_at=now,
        ))
        db.commit()
        log_audit_event(
            db,
            actor=actor_id,
            actor_role=actor_role,
            action="ESCALATION_SLA_REMINDER_SENT",
            entity_type="INCIDENT",
            entity_id=record.incident_id,
            status="SUCCESS",
            org_id=org_id,
            metadata={"escalationId": record.id, "ageMinutes": age_minutes, "targetRole": record.to_role},
        )
        return {
            "escalationId": record.id,
            "incidentId": record.incident_id,
            "recipient": recipient,
            "ageMinutes": age_minutes,
            "reminderSentAt": now.isoformat(),
        }

escalation_engine = EscalationEngine()
