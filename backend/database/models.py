import datetime
import hashlib
import json
import uuid
from sqlalchemy import (
    Column,
    String,
    Integer,
    Float,
    Boolean,
    DateTime,
    Text,
    ForeignKey,
)
from backend.database.session import Base

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)

class OrganizationModel(Base):
    __tablename__ = "organizations"

    id = Column(String(64), primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    slug = Column(String(64), unique=True, nullable=False, index=True)
    domain = Column(String(128), nullable=False)
    plan = Column(String(32), default="ENTERPRISE")
    status = Column(String(32), default="ACTIVE")
    settings_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "domain": self.domain,
            "plan": self.plan,
            "status": self.status,
            "settings": json.loads(self.settings_json) if self.settings_json else {},
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class UserModel(Base):
    __tablename__ = "users"

    id = Column(String(64), primary_key=True, index=True)
    user_uuid = Column(String(64), nullable=False, default=lambda: str(uuid.uuid4()), index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False)
    email = Column(String(128), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(32), nullable=False, default="L1_ANALYST")
    department = Column(String(128), nullable=False)
    status = Column(String(32), nullable=False, default="ACTIVE")
    permissions = Column(Text, nullable=False, default="[]")  # Legacy list or versioned grant/deny policy
    avatar_url = Column(String(256), nullable=True)
    password_changed_at = Column(DateTime, default=utc_now)
    mfa_enabled = Column(Boolean, default=False)
    mfa_secret = Column(String(128), nullable=True)
    mfa_recovery_codes_json = Column(Text, default="[]")
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    last_login = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        from backend.api.deps import effective_permissions, canonical_role
        perms = sorted(effective_permissions(self))
        return {
            "id": self.id,
            "uuid": self.user_uuid or self.id,
            "orgId": self.org_id,
            "name": self.name,
            "email": self.email,
            "role": canonical_role(self.role),
            "department": self.department,
            "status": self.status,
            "permissions": perms,
            "avatarUrl": self.avatar_url,
            "mfaEnabled": bool(self.mfa_enabled),
            "passwordChangedAt": self.password_changed_at.isoformat() if self.password_changed_at else None,
            "lastLogin": self.last_login.isoformat() if self.last_login else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }

class UserEmailModel(Base):
    __tablename__ = "user_emails"

    id = Column(String(64), primary_key=True, default=lambda: f"UEM-{uuid.uuid4().hex[:8].upper()}")
    user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False, index=True)
    is_primary = Column(Boolean, default=False)
    is_verified = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "userId": self.user_id,
            "email": self.email,
            "isPrimary": self.is_primary,
            "isVerified": self.is_verified,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class RoleModel(Base):
    __tablename__ = "roles"

    id = Column(String(64), primary_key=True)  # e.g. "SUPER_ADMIN", "L1_ANALYST"
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False)
    display_name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False)
    is_system = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "displayName": self.display_name,
            "description": self.description,
            "isSystem": self.is_system,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class PermissionModel(Base):
    __tablename__ = "permissions"

    code = Column(String(64), primary_key=True)  # e.g. "VIEW_ALERTS", "MANAGE_USERS"
    name = Column(String(128), nullable=False)
    category = Column(String(64), nullable=False)  # "Detection", "Administration", "Investigation"
    description = Column(Text, nullable=False)

    def to_dict(self):
        return {
            "code": self.code,
            "name": self.name,
            "category": self.category,
            "description": self.description,
        }

class RolePermissionModel(Base):
    __tablename__ = "role_permissions"

    id = Column(String(64), primary_key=True, default=lambda: f"RP-{uuid.uuid4().hex[:8].upper()}")
    role_id = Column(String(64), nullable=False, index=True)
    permission_code = Column(String(64), nullable=False, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "roleId": self.role_id,
            "permissionCode": self.permission_code,
        }

class UserRoleAssignmentModel(Base):
    __tablename__ = "user_role_assignments"

    id = Column(String(64), primary_key=True, default=lambda: f"URA-{uuid.uuid4().hex[:8].upper()}")
    user_id = Column(String(64), nullable=False, index=True)
    role_id = Column(String(64), nullable=False, index=True)
    assigned_by = Column(String(128), nullable=False, default="SYSTEM")
    assigned_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "userId": self.user_id,
            "roleId": self.role_id,
            "assignedBy": self.assigned_by,
            "assignedAt": self.assigned_at.isoformat() if self.assigned_at else None,
        }

class SessionModel(Base):
    __tablename__ = "sessions"

    id = Column(String(64), primary_key=True, default=lambda: f"SES-{uuid.uuid4().hex[:12].upper()}")
    user_id = Column(String(64), nullable=False, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    token_hash = Column(String(64), nullable=False, index=True)  # SHA-256 of active access JWT
    refresh_token_hash = Column(String(64), nullable=True, index=True)  # SHA-256 of rotated refresh JWT
    ip_address = Column(String(64), nullable=False)
    user_agent = Column(String(256), nullable=True)
    is_revoked = Column(Boolean, default=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    refresh_expires_at = Column(DateTime, nullable=True)
    last_active = Column(DateTime, default=utc_now)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "userId": self.user_id,
            "orgId": self.org_id,
            "ipAddress": self.ip_address,
            "userAgent": self.user_agent or "SOC Console",
            "isRevoked": self.is_revoked,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "refreshExpiresAt": self.refresh_expires_at.isoformat() if self.refresh_expires_at else None,
            "lastActive": self.last_active.isoformat() if self.last_active else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class TrustedDeviceModel(Base):
    __tablename__ = "trusted_devices"

    id = Column(String(64), primary_key=True, default=lambda: f"DEV-{uuid.uuid4().hex[:8].upper()}")
    user_id = Column(String(64), nullable=False, index=True)
    device_token_hash = Column(String(128), nullable=True, default=lambda: hashlib.sha256(uuid.uuid4().hex.encode()).hexdigest(), index=True)
    device_name = Column(String(128), nullable=False)
    device_fingerprint = Column(String(128), nullable=True)
    device_fingerprint_hash = Column(String(128), nullable=True, index=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(256), nullable=True)
    is_revoked = Column(Boolean, default=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    last_used = Column(DateTime, default=utc_now)
    last_used_at = Column(DateTime, default=utc_now)
    created_at = Column(DateTime, default=utc_now)

    def __init__(self, **kwargs):
        if "id" not in kwargs:
            kwargs["id"] = f"DEV-{uuid.uuid4().hex[:8].upper()}"
        uid = kwargs.get("user_id", "")
        if "device_token_hash" not in kwargs or not kwargs["device_token_hash"]:
            dev_fp = kwargs.get("device_fingerprint_hash") or kwargs.get("device_fingerprint") or uuid.uuid4().hex
            kwargs["device_token_hash"] = hashlib.sha256(f"{uid}:{dev_fp}".encode("utf-8")).hexdigest()
        if "device_fingerprint_hash" not in kwargs or not kwargs["device_fingerprint_hash"]:
            kwargs["device_fingerprint_hash"] = kwargs.get("device_token_hash")
        if "last_used_at" not in kwargs and "last_used" in kwargs:
            kwargs["last_used_at"] = kwargs["last_used"]
        elif "last_used" not in kwargs and "last_used_at" in kwargs:
            kwargs["last_used"] = kwargs["last_used_at"]
        super().__init__(**kwargs)

    def to_dict(self):
        return {
            "id": self.id,
            "userId": self.user_id,
            "deviceName": self.device_name,
            "ipAddress": self.ip_address,
            "isRevoked": self.is_revoked,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "lastUsed": self.last_used.isoformat() if self.last_used else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class PasswordResetRequestModel(Base):
    __tablename__ = "password_reset_requests"

    id = Column(String(64), primary_key=True, default=lambda: f"PRR-{uuid.uuid4().hex[:8].upper()}")
    user_id = Column(String(64), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, index=True)
    is_used = Column(Boolean, default=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "userId": self.user_id,
            "isUsed": self.is_used,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class LoginAttemptModel(Base):
    __tablename__ = "login_attempts"

    id = Column(String(64), primary_key=True, default=lambda: f"LOG-{uuid.uuid4().hex[:8].upper()}")
    ip_address = Column(String(64), nullable=False, index=True)
    identifier = Column(String(128), nullable=False, index=True)
    status = Column(String(32), nullable=False)  # SUCCESS, FAILED, LOCKED_OUT
    failure_reason = Column(String(128), nullable=True)
    attempted_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "ipAddress": self.ip_address,
            "identifier": self.identifier,
            "status": self.status,
            "failureReason": self.failure_reason,
            "attemptedAt": self.attempted_at.isoformat() if self.attempted_at else None,
        }

class InvitationModel(Base):
    __tablename__ = "invitations"

    id = Column(String(64), primary_key=True, default=lambda: f"INV-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    email = Column(String(128), nullable=False, index=True)
    role = Column(String(32), nullable=False, default="L1_ANALYST")
    invited_by = Column(String(128), nullable=False)
    token_hash = Column(String(64), nullable=False, index=True)
    is_accepted = Column(Boolean, default=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "email": self.email,
            "role": self.role,
            "invitedBy": self.invited_by,
            "isAccepted": self.is_accepted,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class ForwarderModel(Base):
    __tablename__ = "forwarders"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    hostname = Column(String(128), nullable=False, index=True)
    instance_id = Column(String(64), nullable=True, index=True)
    ip_address = Column(String(64), nullable=False)
    os_type = Column(String(64), nullable=False)
    version = Column(String(32), nullable=False, default="1.0.0")
    config_version = Column(String(32), nullable=False, default="1.0")
    auth_token_hash = Column(String(256), nullable=False)
    status = Column(String(32), nullable=False, default="ENROLLED")  # PENDING_ENROLLMENT, ENROLLED, CONNECTING, CONNECTED, TELEMETRY_ACTIVE, DISCONNECTED, AUTHENTICATION_FAILED, REVOKED, SUSPENDED, UNHEALTHY
    revoked_at = Column(DateTime, nullable=True)
    enrolled_at = Column(DateTime, nullable=True)
    last_authenticated_at = Column(DateTime, nullable=True)
    last_collected_at = Column(DateTime, nullable=True)
    last_accepted_at = Column(DateTime, nullable=True)
    last_event_indexed_at = Column(DateTime, nullable=True)
    last_evaluated_at = Column(DateTime, nullable=True)
    last_batch_at = Column(DateTime, nullable=True)
    last_config_sync_at = Column(DateTime, nullable=True)
    credential_rotated_at = Column(DateTime, nullable=True)
    last_error = Column(String(256), nullable=True)
    events_collected = Column(Integer, default=0)
    events_delivered = Column(Integer, default=0)
    events_failed = Column(Integer, default=0)
    pending_events = Column(Integer, default=0)
    buffer_utilization = Column(Float, default=0.0)  # Percentage 0.0 - 100.0
    last_heartbeat = Column(DateTime, default=utc_now)
    last_event_time = Column(DateTime, nullable=True)
    assigned_asset_id = Column(String(64), nullable=True)
    collection_policies = Column(Text, default="[\"syslog\", \"auth\", \"process\", \"network\"]")
    monitored_sources = Column(Text, default="[]")
    collector_status_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        def _utc_iso(dt):
            if dt is None:
                return None
            if dt.tzinfo is None:
                return dt.isoformat() + "Z"
            return dt.astimezone(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

        return {
            "id": self.id,
            "orgId": self.org_id,
            "hostname": self.hostname,
            "ipAddress": self.ip_address,
            "osType": self.os_type,
            "version": self.version,
            "configVersion": self.config_version,
            "status": self.status,
            "revokedAt": _utc_iso(self.revoked_at),
            "enrolledAt": _utc_iso(self.enrolled_at or self.created_at),
            "lastAuthenticatedAt": _utc_iso(self.last_authenticated_at),
            "lastCollectedAt": _utc_iso(self.last_collected_at),
            "lastAcceptedAt": _utc_iso(self.last_accepted_at),
            "lastEventReceivedAt": _utc_iso(self.last_event_time),
            "lastEventIndexedAt": _utc_iso(self.last_event_indexed_at or self.last_event_time),
            "lastEvaluatedAt": _utc_iso(self.last_evaluated_at),
            "lastBatchAt": _utc_iso(self.last_batch_at),
            "lastConfigSyncAt": _utc_iso(self.last_config_sync_at),
            "credentialRotatedAt": _utc_iso(self.credential_rotated_at),
            "lastError": self.last_error,
            "eventsCollected": self.events_collected,
            "eventsDelivered": self.events_delivered,
            "eventsSent": self.events_delivered,
            "eventsFailed": self.events_failed,
            "pendingEvents": self.pending_events,
            "eventsBuffered": self.pending_events,
            "bufferUtilization": self.buffer_utilization,
            "lastHeartbeat": _utc_iso(self.last_heartbeat),
            "lastEventTime": _utc_iso(self.last_event_time),
            "assignedAssetId": self.assigned_asset_id,
            "collectionPolicies": json.loads(self.collection_policies) if self.collection_policies else [],
            "monitoredSources": json.loads(self.monitored_sources) if self.monitored_sources else [],
            "collectorStatus": json.loads(self.collector_status_json) if getattr(self, "collector_status_json", None) else {},
            "createdAt": _utc_iso(self.created_at),
        }

class AssetModel(Base):
    __tablename__ = "assets"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    hostname = Column(String(128), nullable=False, index=True)
    ip = Column(String(64), nullable=False, index=True)
    mac_address = Column(String(64), nullable=True)
    os = Column(String(128), nullable=False)
    type = Column(String(64), nullable=False)  # SERVER, WORKSTATION, FIREWALL, CLOUD_VM
    location = Column(String(64), nullable=False)
    risk_score = Column(Integer, default=0)
    evidence_trust_score = Column(Integer, default=100)
    status = Column(String(32), default="ONLINE")  # ONLINE, WARNING, OFFLINE, ISOLATED
    open_ports = Column(Text, default="[]")  # JSON
    active_services = Column(Text, default="[]")  # JSON
    tags = Column(Text, default="[]")  # JSON
    incident_count = Column(Integer, default=0)
    last_seen = Column(DateTime, default=utc_now)
    last_scan = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "hostname": self.hostname,
            "ip": self.ip,
            "macAddress": self.mac_address or "00:00:00:00:00:00",
            "os": self.os,
            "type": self.type,
            "location": self.location,
            "riskScore": self.risk_score,
            "evidenceTrustScore": self.evidence_trust_score,
            "status": self.status,
            "openPorts": json.loads(self.open_ports) if self.open_ports else [],
            "activeServices": json.loads(self.active_services) if self.active_services else [],
            "tags": json.loads(self.tags) if self.tags else [],
            "vulnerabilityCount": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "incidentCount": self.incident_count,
            "lastSeen": self.last_seen.isoformat() if self.last_seen else None,
            "lastScan": self.last_scan.isoformat() if self.last_scan else None,
        }

class AlertModel(Base):
    __tablename__ = "alerts"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    title = Column(String(256), nullable=False)
    severity = Column(String(32), nullable=False)  # critical, high, medium, low, info
    category = Column(String(128), nullable=False)
    source = Column(String(64), nullable=False)
    timestamp = Column(DateTime, default=utc_now, index=True)
    asset_id = Column(String(64), nullable=True)
    asset_hostname = Column(String(128), nullable=True)
    mitre_tactic = Column(String(128), nullable=True)
    mitre_technique = Column(String(128), nullable=True)
    technique_id = Column(String(32), nullable=True)
    status = Column(String(32), default="OPEN")  # OPEN, INVESTIGATING, RESOLVED, SUPPRESSED
    confidence_score = Column(Float, default=90.0)
    evidence_ids = Column(Text, default="[]")  # JSON
    description = Column(Text, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "source": self.source,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "assetId": self.asset_id or "",
            "assetHostname": self.asset_hostname or "",
            "mitreTactic": self.mitre_tactic or "",
            "mitreTechnique": self.mitre_technique or "",
            "techniqueId": self.technique_id or "",
            "status": self.status,
            "confidenceScore": self.confidence_score,
            "evidenceIds": json.loads(self.evidence_ids) if self.evidence_ids else [],
            "description": self.description,
        }

# Alias for backwards/forwards compatibility across SIEM, SOC and DFIR modules
DetectionAlertModel = AlertModel

class IncidentModel(Base):
    __tablename__ = "incidents"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    title = Column(String(256), nullable=False)
    severity = Column(String(32), nullable=False)
    status = Column(String(32), default="ACTIVE")  # ACTIVE, TRIAGE, CONTAINMENT, ERADICATION, CLOSED
    confidence = Column(Float, default=95.0)
    assigned_analyst = Column(String(128), nullable=True)
    affected_asset_ids = Column(Text, default="[]")
    affected_asset_names = Column(Text, default="[]")
    attacker_ips = Column(Text, default="[]")
    mitre_techniques = Column(Text, default="[]")
    evidence_ids = Column(Text, default="[]")
    alert_ids = Column(Text, default="[]")
    summary = Column(Text, nullable=False)
    timeline = Column(Text, default="[]")  # JSON list of timeline events
    recommended_action_ids = Column(Text, default="[]")
    containment_status = Column(String(64), default="INVESTIGATING")
    soar_action_id = Column(String(64), nullable=True)
    lifecycle_phase = Column(String(32), default="DETECTION")  # DETECTION, TRIAGE, INVESTIGATION, CONTAINMENT, ERADICATION, RECOVERY, CLOSURE, LESSONS_LEARNED
    priority = Column(String(32), default="P2")  # P1, P2, P3, P4
    business_impact = Column(String(32), default="MEDIUM")  # CRITICAL, HIGH, MEDIUM, LOW
    escalation_level = Column(String(32), default="L1")  # L1, L2, L3, SOC_MANAGER, INCIDENT_COMMANDER
    escalation_history_json = Column(Text, default="[]")
    tasks_json = Column(Text, default="[]")
    approvals_json = Column(Text, default="[]")
    communication_history_json = Column(Text, default="[]")
    sla_due_at = Column(DateTime, nullable=True)
    sla_minutes = Column(Integer, default=60)
    closure_classification = Column(String(64), nullable=True)  # True Positive, Benign Positive, False Positive
    worknotes_json = Column(Text, default="[]")
    grouping_key = Column(String(256), nullable=True, index=True)
    closure_criteria_verified = Column(Boolean, default=False)
    lessons_learned = Column(Text, nullable=True)
    assigned_team = Column(String(64), nullable=True)
    comments_json = Column(Text, default="[]")
    checklist_json = Column(Text, default="[]")
    ownership_history_json = Column(Text, default="[]")
    merged_into_id = Column(String(64), nullable=True)
    merged_from_ids_json = Column(Text, default="[]")
    reopened_count = Column(Integer, default=0)
    reopened_reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        now = utc_now()
        sla_due = self.sla_due_at
        if sla_due and sla_due.tzinfo is None:
            sla_due = sla_due.replace(tzinfo=datetime.timezone.utc)
        sla_remaining = int((sla_due - now).total_seconds()) if sla_due else None
        sla_breached = bool(sla_remaining is not None and sla_remaining < 0 and (self.status or "").upper() != "CLOSED")
        return {
            "id": self.id,
            "orgId": self.org_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "confidence": self.confidence,
            "assignedAnalyst": self.assigned_analyst or "Unassigned",
            "affectedAssetIds": json.loads(self.affected_asset_ids) if self.affected_asset_ids else [],
            "affectedAssetNames": json.loads(self.affected_asset_names) if self.affected_asset_names else [],
            "attackerIps": json.loads(self.attacker_ips) if self.attacker_ips else [],
            "mitreTechniques": json.loads(self.mitre_techniques) if self.mitre_techniques else [],
            "evidenceIds": json.loads(self.evidence_ids) if self.evidence_ids else [],
            "alertIds": json.loads(self.alert_ids) if self.alert_ids else [],
            "summary": self.summary,
            "timeline": json.loads(self.timeline) if self.timeline else [],
            "recommendedActionIds": json.loads(self.recommended_action_ids) if self.recommended_action_ids else [],
            "containmentStatus": self.containment_status,
            "soarActionId": self.soar_action_id,
            "lifecyclePhase": getattr(self, "lifecycle_phase", "DETECTION"),
            "priority": getattr(self, "priority", "P2"),
            "businessImpact": getattr(self, "business_impact", "MEDIUM"),
            "escalationLevel": getattr(self, "escalation_level", "L1"),
            "escalationHistory": json.loads(self.escalation_history_json) if getattr(self, "escalation_history_json", None) else [],
            "tasks": json.loads(self.tasks_json) if getattr(self, "tasks_json", None) else [],
            "approvals": json.loads(self.approvals_json) if getattr(self, "approvals_json", None) else [],
            "communicationHistory": json.loads(self.communication_history_json) if getattr(self, "communication_history_json", None) else [],
            "slaDueAt": self.sla_due_at.isoformat() if getattr(self, "sla_due_at", None) else None,
            "slaMinutes": getattr(self, "sla_minutes", 60) or 60,
            "slaRemainingSeconds": sla_remaining,
            "slaBreached": sla_breached,
            "closureClassification": getattr(self, "closure_classification", None),
            "worknotes": json.loads(self.worknotes_json) if getattr(self, "worknotes_json", None) else [],
            "groupingKey": getattr(self, "grouping_key", None),
            "closureCriteriaVerified": bool(getattr(self, "closure_criteria_verified", False)),
            "lessonsLearned": getattr(self, "lessons_learned", "") or "",
            "assignedTeam": getattr(self, "assigned_team", None) or "SOC Tier 1",
            "comments": json.loads(self.comments_json) if getattr(self, "comments_json", None) else [],
            "checklist": json.loads(self.checklist_json) if getattr(self, "checklist_json", None) else [],
            "ownershipHistory": json.loads(self.ownership_history_json) if getattr(self, "ownership_history_json", None) else [],
            "mergedIntoId": getattr(self, "merged_into_id", None),
            "mergedFromIds": json.loads(self.merged_from_ids_json) if getattr(self, "merged_from_ids_json", None) else [],
            "reopenedCount": getattr(self, "reopened_count", 0) or 0,
            "reopenedReason": getattr(self, "reopened_reason", None),
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }

class EvidenceModel(Base):
    __tablename__ = "evidence_items"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    source_identity = Column(String(128), nullable=False)
    source_type = Column(String(64), nullable=False)
    timestamp = Column(DateTime, default=utc_now)
    spatial_scope = Column(String(128), default="Internal DMZ")
    temporal_scope = Column(String(128), default="Real-time Live Stream")
    content_hash_sha256 = Column(String(64), nullable=False)
    version = Column(Integer, default=1)
    collection_method = Column(String(128), default="CyberShark Forwarder Checkpointed Ingestion")
    access_policy = Column(String(128), default="SOC Analyst Restricted Access")
    trust_score = Column(Float, default=95.0)
    trust_dimensions = Column(Text, default="{}")  # JSON TrustDimensions
    integrity_verified = Column(Boolean, default=True)
    associated_incidents = Column(Text, default="[]")
    associated_assets = Column(Text, default="[]")
    associated_users = Column(Text, default="[]")
    associated_threats = Column(Text, default="[]")
    summary = Column(Text, nullable=False)
    raw_payload_sample = Column(Text, nullable=True)
    file_size_bytes = Column(Integer, default=0)
    media_type = Column(String(64), default="application/json")
    classification = Column(String(32), default="RESTRICTED")  # PUBLIC, INTERNAL, RESTRICTED, STRICT_CHAIN_OF_CUSTODY
    is_original = Column(Boolean, default=True)
    parent_evidence_id = Column(String(64), nullable=True)  # Reference to source original evidence
    storage_location = Column(String(256), default="secure://vault/evidence/")
    legal_hold = Column(Boolean, default=False)
    retention_days = Column(Integer, default=365)
    integrity_status = Column(String(32), default="VERIFIED")  # VERIFIED, COMPROMISED, UNVERIFIED
    chain_of_custody_json = Column(Text, default="[]")
    original_filename = Column(String(256), nullable=True)
    custodian = Column(String(128), nullable=True)
    retention_policy = Column(String(64), default="STANDARD_365D")
    retention_until = Column(DateTime, nullable=True)
    working_copy_parent_id = Column(String(64), nullable=True)

    def __init__(self, **kwargs):
        if "incident_id" in kwargs:
            inc_id = kwargs.pop("incident_id")
            if "associated_incidents" not in kwargs or not kwargs["associated_incidents"]:
                kwargs["associated_incidents"] = json.dumps([inc_id]) if inc_id else "[]"
        if "raw_data" in kwargs:
            raw = kwargs.pop("raw_data")
            if "raw_payload_sample" not in kwargs:
                kwargs["raw_payload_sample"] = raw
            if "summary" not in kwargs:
                kwargs["summary"] = raw
        if "sha256_hash" in kwargs:
            kwargs["content_hash_sha256"] = kwargs.pop("sha256_hash")
        if "verified" in kwargs:
            kwargs["integrity_verified"] = kwargs.pop("verified")
        if "source_identity" not in kwargs:
            kwargs["source_identity"] = f"Collector-{kwargs.get('source_type', 'HOST')}"
        if "summary" not in kwargs:
            kwargs["summary"] = f"Security evidence captured for {kwargs.get('id', 'incident')}"
        if "content_hash_sha256" not in kwargs or not kwargs["content_hash_sha256"]:
            kwargs["content_hash_sha256"] = hashlib.sha256(f"{kwargs.get('id', '')}|{uuid.uuid4().hex}".encode("utf-8")).hexdigest()
        super().__init__(**kwargs)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "sourceIdentity": self.source_identity,
            "sourceType": self.source_type,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "spatialScope": self.spatial_scope,
            "temporalScope": self.temporal_scope,
            "contentHashSha256": self.content_hash_sha256,
            "contentHash": self.content_hash_sha256,
            "hash": self.content_hash_sha256,
            "version": self.version,
            "collectionMethod": self.collection_method,
            "accessPolicy": self.access_policy,
            "trustScore": self.trust_score,
            "trustDimensions": json.loads(self.trust_dimensions) if self.trust_dimensions else {
                "sourceAuthenticity": 95,
                "cryptographicIntegrity": 100,
                "freshness": 96,
                "completeness": 92,
                "spatialRelevance": 90,
                "temporalRelevance": 94,
                "crossSourceAgreement": 88,
                "collectionReliability": 95,
                "humanVerification": 85,
            },
            "integrityVerified": self.integrity_verified,
            "associatedIncidents": json.loads(self.associated_incidents) if self.associated_incidents else [],
            "associatedAssets": json.loads(self.associated_assets) if self.associated_assets else [],
            "associatedUsers": json.loads(self.associated_users) if self.associated_users else [],
            "associatedThreats": json.loads(self.associated_threats) if self.associated_threats else [],
            "provenanceHistory": [
                {
                    "step": "Ingested via CyberShark Receiver",
                    "actor": "System Gateway",
                    "timestamp": self.timestamp.isoformat() if self.timestamp else None,
                    "signature": self.content_hash_sha256[:16],
                }
            ],
            "crossSourceMatches": [],
            "summary": self.summary,
            "rawPayloadSample": self.raw_payload_sample or "",
            "fileSizeBytes": getattr(self, "file_size_bytes", 0) or 0,
            "mediaType": getattr(self, "media_type", "application/json") or "application/json",
            "classification": getattr(self, "classification", "RESTRICTED") or "RESTRICTED",
            "isOriginal": bool(getattr(self, "is_original", True)),
            "parentEvidenceId": getattr(self, "parent_evidence_id", None),
            "storageLocation": getattr(self, "storage_location", "secure://vault/evidence/"),
            "legalHold": bool(getattr(self, "legal_hold", False)),
            "retentionDays": getattr(self, "retention_days", 365) or 365,
            "integrityStatus": getattr(self, "integrity_status", "VERIFIED") or "VERIFIED",
            "chainOfCustody": json.loads(self.chain_of_custody_json) if getattr(self, "chain_of_custody_json", None) else [],
            "originalFilename": getattr(self, "original_filename", None) or getattr(self, "source_identity", ""),
            "custodian": getattr(self, "custodian", None) or "CyberShark Evidence Vault",
            "retentionPolicy": getattr(self, "retention_policy", None) or "STANDARD_365D",
            "retentionUntil": self.retention_until.isoformat() if getattr(self, "retention_until", None) else None,
            "workingCopyParentId": getattr(self, "working_copy_parent_id", None) or getattr(self, "parent_evidence_id", None),
        }

_ACTION_LIFECYCLE_MAP = {
    "PENDING_APPROVAL": "REQUESTED",
    "PENDING_SUPERVISOR_APPROVAL": "APPROVED",
    "DISPATCHING": "RUNNING",
    "ACCEPTED": "ACCEPTED",
    "EXECUTED": "COMPLETED",
    "VERIFIED": "VERIFIED",
    "DISPATCH_FAILED": "FAILED",
    "FAILED": "FAILED",
    "EXPIRED": "FAILED",
    "REJECTED": "FAILED",
    "PARTIALLY_COMPLETED": "PARTIALLY_COMPLETED",
    "ROLLED_BACK": "ROLLED_BACK",
}


class SOARActionModel(Base):
    __tablename__ = "soar_actions"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    title = Column(String(256), nullable=False)
    action_type = Column(String(64), nullable=False)  # ISOLATE_ENDPOINT, REVOKE_USER_SESSION, BLOCK_IP, KILL_PROCESS
    target_entity = Column(String(128), nullable=False)
    target_type = Column(String(64), nullable=False)
    incident_id = Column(String(64), nullable=False)
    ai_confidence = Column(Float, default=95.0)
    evidence_trust_score = Column(Float, default=92.0)
    supporting_evidence_ids = Column(Text, default="[]")
    blast_radius_summary = Column(String(256), default="Single endpoint affected; no enterprise service impact")
    blast_radius_count = Column(Integer, default=1)
    policy_rule = Column(String(128), default="IR-004: Critical Threat Containment Gate")
    policy_allowed = Column(Boolean, default=True)
    approval_status = Column(String(32), default="PENDING_APPROVAL")  # PENDING_APPROVAL, APPROVED, REJECTED, EXECUTED, VERIFIED
    operational_mode = Column(String(32), default="APPROVAL_REQUIRED") # RECOMMEND_ONLY, APPROVAL_REQUIRED, AUTO_EXECUTE
    requested_at = Column(DateTime, default=utc_now)
    approved_by = Column(String(128), nullable=True)
    executed_at = Column(DateTime, nullable=True)
    verification_details = Column(Text, nullable=True)
    rollback_details = Column(Text, nullable=True)
    audit_hash = Column(String(64), nullable=True)
    idempotency_key = Column(String(128), nullable=True, index=True)
    playbook_id = Column(String(64), nullable=True)
    playbook_version = Column(String(32), default="1.0.0")
    parameters_json = Column(Text, default="{}")
    approval_binding_hash = Column(String(64), nullable=True)
    approval_expires_at = Column(DateTime, nullable=True)
    supervisor_approved_by = Column(String(128), nullable=True)
    verification_status = Column(String(32), default="UNVERIFIED")
    verified_at = Column(DateTime, nullable=True)
    compensation_status = Column(String(32), default="NONE")

    def __init__(self, **kwargs):
        if "blast_radius" in kwargs:
            kwargs["blast_radius_summary"] = kwargs.pop("blast_radius")
        if "policy_id" in kwargs:
            kwargs["policy_rule"] = kwargs.pop("policy_id")
        if "title" not in kwargs:
            action = kwargs.get("action_type", "CONTAINMENT_ACTION")
            target = kwargs.get("target_entity", "TARGET")
            kwargs["title"] = f"{action} on {target}"
        if "blast_radius" in kwargs:
            kwargs["blast_radius_summary"] = kwargs.pop("blast_radius")
        super().__init__(**kwargs)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "title": self.title,
            "actionType": self.action_type,
            "targetEntity": self.target_entity,
            "targetType": self.target_type,
            "incidentId": self.incident_id,
            "aiConfidence": self.ai_confidence,
            "evidenceTrustScore": self.evidence_trust_score,
            "supportingEvidenceIds": json.loads(self.supporting_evidence_ids) if self.supporting_evidence_ids else [],
            "blastRadiusSummary": self.blast_radius_summary,
            "blastRadiusCount": self.blast_radius_count,
            "policyRule": self.policy_rule,
            "policyAllowed": self.policy_allowed,
            "simulationResult": {
                "status": "NOT_ASSESSED",
                "description": "Check dependencies and blast radius before approval.",
                "affectedServices": ["Direct endpoint network adapter"],
            },
            "approvalStatus": self.approval_status,
            "operationalMode": self.operational_mode,
            "requestedAt": self.requested_at.isoformat() if self.requested_at else None,
            "approvedBy": self.approved_by,
            "executedAt": self.executed_at.isoformat() if self.executed_at else None,
            "verificationDetails": self.verification_details,
            "rollbackDetails": self.rollback_details,
            "auditHash": self.audit_hash,
            "idempotencyKey": getattr(self, "idempotency_key", None),
            "playbookId": getattr(self, "playbook_id", None),
            "playbookVersion": getattr(self, "playbook_version", None) or "1.0.0",
            "parameters": json.loads(self.parameters_json) if getattr(self, "parameters_json", None) else {},
            "approvalBindingHash": getattr(self, "approval_binding_hash", None),
            "approvalExpiresAt": self.approval_expires_at.isoformat() if getattr(self, "approval_expires_at", None) else None,
            "supervisorApprovedBy": getattr(self, "supervisor_approved_by", None),
            "verificationStatus": getattr(self, "verification_status", None) or "UNVERIFIED",
            "verifiedAt": self.verified_at.isoformat() if getattr(self, "verified_at", None) else None,
            "compensationStatus": getattr(self, "compensation_status", None) or "NONE",
            "lifecycleState": (
                "VERIFIED"
                if getattr(self, "verification_status", None) == "VERIFIED_EFFECTIVE" and self.approval_status == "EXECUTED"
                else _ACTION_LIFECYCLE_MAP.get(self.approval_status or "", self.approval_status or "REQUESTED")
            ),
        }

class AuditEntryModel(Base):
    __tablename__ = "audit_entries"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    chain_seq = Column(Integer, nullable=True, index=True)
    timestamp = Column(DateTime, default=utc_now)
    actor = Column(String(128), nullable=False)
    actor_role = Column(String(64), nullable=False)
    action = Column(String(128), nullable=False)
    entity_type = Column(String(64), nullable=False)
    entity_id = Column(String(64), nullable=False)
    evidence_id = Column(String(64), nullable=True)
    hash_sha256 = Column(String(64), nullable=False)
    status = Column(String(32), default="VERIFIED")
    metadata_json = Column(Text, default="{}")

    def __init__(self, **kwargs):
        if "id" not in kwargs:
            kwargs["id"] = f"AUD-{uuid.uuid4().hex[:10].upper()}"
        if "org_id" not in kwargs:
            kwargs["org_id"] = "ORG-CYBERSHARK"
        if "actor" not in kwargs:
            kwargs["actor"] = kwargs.pop("actor_name", None) or kwargs.pop("actor_id", "SYSTEM")
        else:
            kwargs.pop("actor_id", None)
            kwargs.pop("actor_name", None)
        if "actor_role" not in kwargs:
            kwargs["actor_role"] = "ANALYST"
        if "metadata_json" not in kwargs:
            details = kwargs.pop("details_json", None) or kwargs.pop("details", None)
            if details:
                kwargs["metadata_json"] = details if isinstance(details, str) else json.dumps(details)
            else:
                kwargs["metadata_json"] = "{}"
        else:
            kwargs.pop("details_json", None)
            kwargs.pop("details", None)
        if "hash_sha256" not in kwargs or not kwargs["hash_sha256"]:
            payload = f"{kwargs.get('action')}|{kwargs.get('actor')}|{kwargs.get('entity_id')}|{uuid.uuid4().hex}"
            kwargs["hash_sha256"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        super().__init__(**kwargs)

    def to_dict(self):
        ts_val = None
        if self.timestamp:
            ts_str = self.timestamp.isoformat().replace("+00:00", "Z")
            if "T" in ts_str and not ts_str.endswith("Z") and "+" not in ts_str and "-" not in ts_str[10:]:
                ts_str += "Z"
            ts_val = ts_str
        meta = json.loads(self.metadata_json) if self.metadata_json else {}
        return {
            "id": self.id,
            "orgId": self.org_id,
            "chainSeq": getattr(self, "chain_seq", None),
            "timestamp": ts_val,
            "actor": self.actor,
            "actorRole": self.actor_role,
            "action": self.action,
            "entityType": self.entity_type,
            "entityId": self.entity_id,
            "evidenceId": self.evidence_id or "",
            "hashSha256": self.hash_sha256,
            "status": self.status,
            "traceId": meta.get("traceId", ""),
            "reason": meta.get("reason", ""),
            "before": meta.get("before"),
            "after": meta.get("after"),
            "metadata": meta,
        }

class ConnectorModel(Base):
    __tablename__ = "connectors"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False)
    type = Column(String(64), nullable=False)  # AWS_CLOUDTRAIL, LINUX_AUTH, WINDOWS_EVENT, WAZUH, NGINX, SURICATA, etc.
    category = Column(String(64), nullable=False)  # Cloud, Operating systems, Network, Security products, Applications
    status = Column(String(32), nullable=False, default="CONNECTED")  # CONNECTED, DISCONNECTED, DEGRADED, CONFIGURING, ERROR
    eps = Column(Float, default=0.0)
    lag_seconds = Column(Float, default=0.0)
    events_received = Column(Integer, default=0)
    events_processed = Column(Integer, default=0)
    events_failed = Column(Integer, default=0)
    last_event_time = Column(DateTime, nullable=True)
    config_json = Column(Text, default="{}")
    credentials_encrypted = Column(Text, nullable=True)
    cursor_checkpoint_json = Column(Text, default="{}")
    last_error = Column(String(512), nullable=True)
    last_sync_at = Column(DateTime, nullable=True)
    sample_event = Column(Text, nullable=True)
    parser = Column(String(64), default="json_generic")
    field_mapping_json = Column(Text, default="{}")
    health_details = Column(String(256), default="Normal operational ingestion")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        cfg = json.loads(self.config_json) if self.config_json else {}
        masked_cfg = {}
        for k, v in cfg.items():
            kl = k.lower()
            if any(sec in kl for sec in ("secret", "password", "token", "api_key", "apikey", "private_key")) and v:
                masked_cfg[k] = "********"
            else:
                masked_cfg[k] = v
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "type": self.type,
            "category": self.category,
            "status": self.status,
            "eps": self.eps,
            "lagSeconds": self.lag_seconds,
            "eventsReceived": self.events_received,
            "eventsProcessed": self.events_processed,
            "eventsFailed": self.events_failed,
            "lastEventTime": self.last_event_time.isoformat() if self.last_event_time else None,
            "lastSyncAt": self.last_sync_at.isoformat() if getattr(self, "last_sync_at", None) else None,
            "lastError": getattr(self, "last_error", None),
            "config": masked_cfg,
            "hasEncryptedCredentials": bool(getattr(self, "credentials_encrypted", None)),
            "cursorCheckpoint": json.loads(self.cursor_checkpoint_json) if getattr(self, "cursor_checkpoint_json", None) else {},
            "sampleEvent": self.sample_event,
            "parser": self.parser,
            "fieldMapping": json.loads(self.field_mapping_json) if self.field_mapping_json else {},
            "healthDetails": self.health_details,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }

class DetectionRuleModel(Base):
    __tablename__ = "detection_rules"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    author = Column(String(128), default="CyberShark Threat Lab")
    severity = Column(String(32), nullable=False, default="high")  # critical, high, medium, low, info
    confidence = Column(Float, default=90.0)
    mitre_tactics = Column(Text, default="[]")  # JSON
    mitre_techniques = Column(Text, default="[]")  # JSON
    technique_id = Column(String(32), default="T1059.001")
    rule_type = Column(String(32), default="CSQL")  # SINGLE_EVENT, THRESHOLD, SEQUENCE, WATCHLIST, SIGMA, CSQL
    logic = Column(Text, nullable=False)
    schedule = Column(String(64), default="*/5 * * * *")
    cooldown_seconds = Column(Integer, default=180)
    allowlist_json = Column(Text, default="[]")
    rule_config_json = Column(Text, default="{}")
    status = Column(String(32), default="ENABLED")  # ENABLED, DISABLED
    false_positive_guidance = Column(Text, default="Administrative automation scripts and legitimate sysadmin deployments.")
    investigation_steps = Column(Text, default="[\"Verify process hierarchy\", \"Review network connections to external IPs\", \"Check user privilege escalation\"]")
    version = Column(String(16), default="1.0.0")
    precision_score = Column(Float, nullable=True, default=None)
    recall_score = Column(Float, nullable=True, default=None)
    true_positives = Column(Integer, default=0)
    false_positives = Column(Integer, default=0)
    alert_count = Column(Integer, default=0)
    last_run = Column(DateTime, default=utc_now)
    approval_history = Column(Text, default="[]")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "description": self.description,
            "author": self.author,
            "severity": self.severity,
            "confidence": self.confidence,
            "mitreTactics": json.loads(self.mitre_tactics) if self.mitre_tactics else [],
            "mitreTechniques": json.loads(self.mitre_techniques) if self.mitre_techniques else [],
            "techniqueId": self.technique_id,
            "ruleType": self.rule_type,
            "logic": self.logic,
            "schedule": self.schedule,
            "cooldownSeconds": getattr(self, "cooldown_seconds", 180) or 180,
            "allowlist": json.loads(self.allowlist_json) if getattr(self, "allowlist_json", None) else [],
            "ruleConfig": json.loads(self.rule_config_json) if getattr(self, "rule_config_json", None) else {},
            "status": self.status,
            "falsePositiveGuidance": self.false_positive_guidance,
            "investigationSteps": json.loads(self.investigation_steps) if self.investigation_steps else [],
            "version": self.version,
            "precisionScore": self.precision_score,
            "recallScore": self.recall_score,
            "truePositives": self.true_positives,
            "falsePositives": self.false_positives,
            "alertCount": self.alert_count,
            "lastRun": self.last_run.isoformat() if self.last_run else None,
            "approvalHistory": json.loads(self.approval_history) if self.approval_history else [],
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }

class SavedSearchModel(Base):
    __tablename__ = "saved_searches"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    user_id = Column(String(64), nullable=False, index=True)
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=True)
    mode = Column(String(32), default="CSQL")  # NATURAL_LANGUAGE, VISUAL, CSQL
    query = Column(Text, nullable=False)
    time_range = Column(String(64), default="Last 24 Hours")
    schedule_cron = Column(String(64), nullable=True)
    alert_on_match = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "userId": self.user_id,
            "title": self.title,
            "description": self.description or "",
            "mode": self.mode,
            "query": self.query,
            "timeRange": self.time_range,
            "scheduleCron": self.schedule_cron,
            "alertOnMatch": self.alert_on_match,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class ReportRecordModel(Base):
    __tablename__ = "report_records"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    title = Column(String(256), nullable=False)
    report_type = Column(String(64), nullable=False)  # POSTURE, INCIDENT, DETECTION, MITRE, ASSET_VULN, CONNECTOR, AUTH, USER_ACTIVITY, COMPLIANCE, SOC_OPS
    generated_by = Column(String(128), nullable=False)
    status = Column(String(32), default="READY")  # GENERATING, READY, FAILED
    file_format = Column(String(16), default="PDF")  # PDF, CSV, JSON
    size_bytes = Column(Integer, default=245000)
    summary = Column(Text, nullable=False)
    parameters_json = Column(Text, default="{}")
    version = Column(Integer, default=1)
    case_snapshot_json = Column(Text, nullable=True)
    review_status = Column(String(32), default="DRAFT")
    reviewed_by = Column(String(128), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    job_status = Column(String(32), default="COMPLETED")
    progress_pct = Column(Integer, default=100)
    evidence_manifest_json = Column(Text, default="[]")
    rendered_html = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "title": self.title,
            "reportType": self.report_type,
            "type": self.report_type,
            "generatedBy": self.generated_by,
            "status": self.status,
            "format": self.file_format,
            "fileFormat": self.file_format,
            "sizeBytes": self.size_bytes,
            "summary": self.summary,
            "parameters": json.loads(self.parameters_json) if self.parameters_json else {},
            "version": getattr(self, "version", 1) or 1,
            "reviewStatus": getattr(self, "review_status", None) or "DRAFT",
            "reviewedBy": getattr(self, "reviewed_by", None),
            "reviewedAt": self.reviewed_at.isoformat() if getattr(self, "reviewed_at", None) else None,
            "jobStatus": getattr(self, "job_status", None) or "COMPLETED",
            "progressPct": getattr(self, "progress_pct", 100) if getattr(self, "progress_pct", None) is not None else 100,
            "evidenceManifest": json.loads(self.evidence_manifest_json) if getattr(self, "evidence_manifest_json", None) else [],
            "hasCaseSnapshot": bool(getattr(self, "case_snapshot_json", None)),
            "generatedAt": self.created_at.isoformat() if self.created_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class ThreatIntelligenceModel(Base):
    __tablename__ = "threat_indicators"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    indicator = Column(String(256), nullable=False, index=True)
    indicator_type = Column(String(32), nullable=False)  # IP, DOMAIN, HASH_SHA256, URL
    name = Column(String(256), nullable=False)
    threat_actor = Column(String(128), default="Unknown Adversary")
    campaign = Column(String(128), default="General Cyber Espionage")
    severity = Column(String(32), default="high")
    confidence = Column(Integer, default=90)
    tags = Column(Text, default="[]")  # JSON
    description = Column(Text, nullable=False)
    first_seen = Column(DateTime, default=utc_now)
    last_seen = Column(DateTime, default=utc_now)
    related_asset_ids = Column(Text, default="[]")
    related_incident_ids = Column(Text, default="[]")
    evidence_ids = Column(Text, default="[]")
    mitre_techniques = Column(Text, default="[]")
    ioc_count = Column(Integer, default=1)
    source = Column(String(128), default="CyberShark Global Threat Feed")

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "indicator": self.indicator,
            "value": self.indicator,
            "type": self.indicator_type,
            "indicatorType": self.indicator_type,
            "name": self.name,
            "threatActor": self.threat_actor,
            "campaign": self.campaign,
            "severity": self.severity,
            "confidence": self.confidence,
            "tags": json.loads(self.tags) if self.tags else [],
            "description": self.description,
            "firstSeen": self.first_seen.isoformat() if self.first_seen else None,
            "lastSeen": self.last_seen.isoformat() if self.last_seen else None,
            "relatedAssetIds": json.loads(self.related_asset_ids) if self.related_asset_ids else [],
            "relatedIncidentIds": json.loads(self.related_incident_ids) if self.related_incident_ids else [],
            "evidenceIds": json.loads(self.evidence_ids) if self.evidence_ids else [],
            "mitreTechniques": json.loads(self.mitre_techniques) if self.mitre_techniques else [],
            "iocCount": self.ioc_count,
            "source": self.source,
        }

class VulnerabilityModel(Base):
    __tablename__ = "vulnerabilities"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    cve_id = Column(String(64), nullable=False, index=True)
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    cvss_score = Column(Float, default=7.5)
    severity = Column(String(32), default="high")
    status = Column(String(32), default="OPEN")  # OPEN, IN_REMEDIATION, PATCHED, RISK_ACCEPTED
    exploit_available = Column(Boolean, default=False)
    affected_asset_ids = Column(Text, default="[]")
    affected_asset_names = Column(Text, default="[]")
    remediation_plan = Column(Text, nullable=False)
    mitre_techniques = Column(Text, default="[]")
    evidence_ids = Column(Text, default="[]")
    first_seen = Column(DateTime, default=utc_now)
    discovered_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "cveId": self.cve_id,
            "title": self.title,
            "description": self.description,
            "cvssScore": self.cvss_score,
            "severity": self.severity,
            "status": self.status,
            "exploitAvailable": self.exploit_available,
            "affectedAssetIds": json.loads(self.affected_asset_ids) if self.affected_asset_ids else [],
            "affectedAssetNames": json.loads(self.affected_asset_names) if self.affected_asset_names else [],
            "remediationPlan": self.remediation_plan,
            "mitreTechniques": json.loads(self.mitre_techniques) if self.mitre_techniques else [],
            "evidenceIds": json.loads(self.evidence_ids) if self.evidence_ids else [],
            "firstSeen": self.first_seen.isoformat() if self.first_seen else None,
            "discoveredAt": self.discovered_at.isoformat() if self.discovered_at else None,
        }

class PlaybookModel(Base):
    __tablename__ = "playbooks"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    trigger_type = Column(String(64), default="INCIDENT_SEVERITY_CRITICAL")
    operational_mode = Column(String(32), default="APPROVAL_REQUIRED")  # RECOMMEND_ONLY, APPROVAL_REQUIRED, AUTO_EXECUTE
    steps_json = Column(Text, default="[]")
    is_enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "description": self.description,
            "triggerType": self.trigger_type,
            "operationalMode": self.operational_mode,
            "steps": json.loads(self.steps_json) if self.steps_json else [],
            "isEnabled": self.is_enabled,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class ModelFeedbackModel(Base):
    __tablename__ = "model_feedback"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    rule_id = Column(String(64), nullable=True)
    incident_id = Column(String(64), nullable=True)
    feedback_type = Column(String(32), nullable=False)  # TRUE_POSITIVE, FALSE_POSITIVE, NOISE, SUPPRESS
    analyst_id = Column(String(64), nullable=False)
    proposal_json = Column(Text, default="{}")
    status = Column(String(32), default="PENDING_REVIEW")  # PENDING_REVIEW, APPROVED, REJECTED, APPLIED
    backtest_metrics_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "ruleId": self.rule_id,
            "incidentId": self.incident_id,
            "feedbackType": self.feedback_type,
            "analystId": self.analyst_id,
            "proposal": json.loads(self.proposal_json) if self.proposal_json else {},
            "status": self.status,
            "backtestMetrics": json.loads(self.backtest_metrics_json) if self.backtest_metrics_json else {},
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class InvestigationModel(Base):
    __tablename__ = "investigations"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    title = Column(String(256), nullable=False)
    status = Column(String(32), default="IN_PROGRESS")  # IN_PROGRESS, CLOSED, ESCALATED
    priority = Column(String(32), default="HIGH")
    assigned_analyst = Column(String(128), nullable=False)
    incident_ids = Column(Text, default="[]")
    alert_ids = Column(Text, default="[]")
    evidence_ids = Column(Text, default="[]")
    entity_graph_json = Column(Text, default="{}")
    timeline_json = Column(Text, default="[]")
    notes_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "title": self.title,
            "status": self.status,
            "priority": self.priority,
            "assignedAnalyst": self.assigned_analyst,
            "incidentIds": json.loads(self.incident_ids) if self.incident_ids else [],
            "alertIds": json.loads(self.alert_ids) if self.alert_ids else [],
            "evidenceIds": json.loads(self.evidence_ids) if self.evidence_ids else [],
            "entityGraph": json.loads(self.entity_graph_json) if self.entity_graph_json else {},
            "timeline": json.loads(self.timeline_json) if self.timeline_json else [],
            "notes": json.loads(self.notes_json) if self.notes_json else [],
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }

class ForensicJobModel(Base):
    __tablename__ = "forensic_jobs"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    case_id = Column(String(64), nullable=True, index=True)
    evidence_id = Column(String(64), nullable=True, index=True)
    endpoint_id = Column(String(64), nullable=True, index=True)
    module_type = Column(String(64), nullable=False)
    tool_adapter = Column(String(128), nullable=False, default="CYBERSHARK_NATIVE_FORENSICS")
    tool_version = Column(String(32), default="2.4.0")
    initiating_user = Column(String(128), nullable=False)
    approval_state = Column(String(32), default="APPROVED")
    approved_by = Column(String(128), nullable=True)
    status = Column(String(32), default="QUEUED", index=True)
    progress = Column(Integer, default=0)
    parameters_json = Column(Text, default="{}")
    results_json = Column(Text, default="{}")
    result_evidence_ids = Column(Text, default="[]")
    error_details = Column(Text, nullable=True)
    resource_usage_json = Column(Text, default="{}")
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "caseId": self.case_id,
            "evidenceId": self.evidence_id,
            "endpointId": self.endpoint_id,
            "moduleType": self.module_type,
            "toolAdapter": self.tool_adapter,
            "toolVersion": self.tool_version,
            "initiatingUser": self.initiating_user,
            "approvalState": self.approval_state,
            "approvedBy": self.approved_by,
            "status": self.status,
            "progress": self.progress,
            "progressPercent": self.progress,
            "parameters": json.loads(self.parameters_json) if self.parameters_json else {},
            "results": json.loads(self.results_json) if self.results_json else {},
            "resultEvidenceIds": json.loads(self.result_evidence_ids) if self.result_evidence_ids else [],
            "extractedEvidenceIds": json.loads(self.result_evidence_ids) if self.result_evidence_ids else [],
            "errorDetails": self.error_details,
            "resourceUsage": json.loads(self.resource_usage_json) if self.resource_usage_json else {},
            "startedAt": self.started_at.isoformat() if self.started_at else None,
            "completedAt": self.completed_at.isoformat() if self.completed_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class ForensicReportModel(Base):
    __tablename__ = "forensic_reports"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    case_id = Column(String(64), nullable=False, index=True)
    job_id = Column(String(64), nullable=True, index=True)
    title = Column(String(256), nullable=False)
    investigation_objective = Column(Text, nullable=False)
    lead_analyst = Column(String(128), nullable=False)
    target_systems_json = Column(Text, default="[]")
    collection_scope_json = Column(Text, default="{}")
    acquisition_methodology = Column(Text, nullable=False)
    evidence_inventory_json = Column(Text, default="[]")
    extracted_artefacts_json = Column(Text, default="{}")
    analysis_findings_json = Column(Text, default="[]")
    suspicious_observations_json = Column(Text, default="[]")
    timeline_json = Column(Text, default="[]")
    mitre_mapping_json = Column(Text, default="[]")
    confidence_score = Column(Float, default=90.0)
    limitations = Column(Text, nullable=True)
    recommended_actions_json = Column(Text, default="[]")
    analyst_conclusion = Column(Text, nullable=False)
    chain_of_custody_history_json = Column(Text, default="[]")
    classification_banner = Column(String(64), default="RESTRICTED // SOC FORENSIC DOSSIER")
    report_sections_json = Column(Text, default="{}")
    status = Column(String(32), default="FINALIZED")
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "caseId": self.case_id,
            "jobId": self.job_id,
            "title": self.title,
            "investigationObjective": self.investigation_objective,
            "leadAnalyst": self.lead_analyst,
            "targetSystems": json.loads(self.target_systems_json) if self.target_systems_json else [],
            "collectionScope": json.loads(self.collection_scope_json) if self.collection_scope_json else {},
            "acquisitionMethodology": self.acquisition_methodology,
            "methodologyStandard": self.acquisition_methodology,
            "evidenceInventory": json.loads(self.evidence_inventory_json) if self.evidence_inventory_json else [],
            "extractedArtefacts": json.loads(self.extracted_artefacts_json) if self.extracted_artefacts_json else {},
            "analysisFindings": json.loads(self.analysis_findings_json) if self.analysis_findings_json else [],
            "suspiciousObservations": json.loads(self.suspicious_observations_json) if self.suspicious_observations_json else [],
            "timeline": json.loads(self.timeline_json) if self.timeline_json else [],
            "mitreMapping": json.loads(self.mitre_mapping_json) if self.mitre_mapping_json else [],
            "confidenceScore": self.confidence_score,
            "limitations": self.limitations,
            "recommendedActions": json.loads(self.recommended_actions_json) if self.recommended_actions_json else [],
            "analystConclusion": self.analyst_conclusion,
            "chainOfCustodyHistory": json.loads(self.chain_of_custody_history_json) if self.chain_of_custody_history_json else [],
            "classificationBanner": self.classification_banner,
            "reportSections": json.loads(self.report_sections_json) if self.report_sections_json else {},
            "status": self.status,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class MITRETechniqueModel(Base):
    __tablename__ = "mitre_techniques"

    id = Column(String(64), primary_key=True, index=True)
    name = Column(String(256), nullable=False)
    tactic = Column(String(128), nullable=False, index=True)
    description = Column(Text, nullable=False)
    platforms_json = Column(Text, default="[]")
    mitigations_json = Column(Text, default="[]")
    detection_strategies_json = Column(Text, default="[]")
    data_components_json = Column(Text, default="[]")
    version = Column(String(32), default="v15.1")
    last_imported_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "tactic": self.tactic,
            "description": self.description,
            "platforms": json.loads(self.platforms_json) if self.platforms_json else [],
            "mitigations": json.loads(self.mitigations_json) if self.mitigations_json else [],
            "detectionStrategies": json.loads(self.detection_strategies_json) if self.detection_strategies_json else [],
            "dataComponents": json.loads(self.data_components_json) if self.data_components_json else [],
            "version": self.version,
            "lastImportedAt": self.last_imported_at.isoformat() if self.last_imported_at else None,
        }

class MITREMappingModel(Base):
    __tablename__ = "mitre_mappings"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    technique_id = Column(String(64), nullable=False, index=True)
    entity_type = Column(String(64), nullable=False)
    entity_id = Column(String(64), nullable=False, index=True)
    evidence_refs_json = Column(Text, default="[]")
    mapping_rationale = Column(Text, nullable=False)
    confidence = Column(Float, default=90.0)
    analyst_validation_status = Column(String(32), default="PROPOSED")
    validated_by = Column(String(128), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "techniqueId": self.technique_id,
            "entityType": self.entity_type,
            "entityId": self.entity_id,
            "evidenceRefs": json.loads(self.evidence_refs_json) if self.evidence_refs_json else [],
            "mappingRationale": self.mapping_rationale,
            "confidence": self.confidence,
            "analystValidationStatus": self.analyst_validation_status,
            "validatedBy": self.validated_by,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class EvidenceGraphNodeModel(Base):
    __tablename__ = "evidence_graph_nodes"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    entity_type = Column(String(64), nullable=False, index=True)
    entity_key = Column(String(256), nullable=False, index=True)
    label = Column(String(256), nullable=False)
    metadata_json = Column(Text, default="{}")
    risk_score = Column(Float, default=0.0)
    trust_score = Column(Float, default=90.0)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "entityType": self.entity_type,
            "entityKey": self.entity_key,
            "label": self.label,
            "metadata": json.loads(self.metadata_json) if self.metadata_json else {},
            "riskScore": self.risk_score,
            "trustScore": self.trust_score,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class EvidenceGraphEdgeModel(Base):
    __tablename__ = "evidence_graph_edges"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    source_node_id = Column(String(64), nullable=False, index=True)
    target_node_id = Column(String(64), nullable=False, index=True)
    relationship_type = Column(String(64), nullable=False)
    evidence_reference = Column(String(64), nullable=True, index=True)
    confidence = Column(Float, default=95.0)
    provenance = Column(String(128), default="CYBERSHARK_SENSOR")
    timestamp = Column(DateTime, default=utc_now)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "sourceNodeId": self.source_node_id,
            "targetNodeId": self.target_node_id,
            "relationshipType": self.relationship_type,
            "evidenceReference": self.evidence_reference,
            "confidence": self.confidence,
            "provenance": self.provenance,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class NotificationModel(Base):
    __tablename__ = "notifications"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    recipient_id = Column(String(128), nullable=False, index=True)
    recipient_role = Column(String(64), nullable=False)
    event_type = Column(String(64), nullable=False, index=True)
    entity_type = Column(String(64), nullable=True)
    entity_id = Column(String(64), nullable=True)
    priority = Column(String(16), default="MEDIUM")
    message = Column(Text, nullable=False)
    deep_link = Column(String(256), nullable=True)
    read_status = Column(String(16), default="UNREAD", index=True)
    delivery_status = Column(String(16), default="PENDING", index=True)
    retry_count = Column(Integer, default=0)
    delivered_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "recipient": self.recipient_id,
            "recipientRole": self.recipient_role,
            "eventType": self.event_type,
            "entityType": self.entity_type,
            "entityId": self.entity_id,
            "priority": self.priority,
            "message": self.message,
            "deepLink": self.deep_link,
            "readStatus": self.read_status,
            "deliveryStatus": self.delivery_status,
            "retryCount": self.retry_count,
            "deliveredAt": self.delivered_at.isoformat() if self.delivered_at else None,
            "timestamp": self.created_at.isoformat() if self.created_at else None,
        }


class EscalationRecordModel(Base):
    __tablename__ = "escalation_records"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    incident_id = Column(String(64), nullable=False, index=True)
    from_analyst_id = Column(String(128), nullable=False)
    from_role = Column(String(64), nullable=False)
    to_role = Column(String(64), nullable=False)
    to_analyst_id = Column(String(128), nullable=True)
    reason = Column(Text, nullable=False)
    trigger_type = Column(String(64), default="MANUAL")
    risk_summary = Column(Text, nullable=False)
    recommended_next_actions = Column(Text, nullable=False)
    transferred_context_json = Column(Text, default="{}")
    status = Column(String(32), default="PENDING_ACK", index=True)
    acknowledged_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "incidentId": self.incident_id,
            "fromAnalystId": self.from_analyst_id,
            "fromRole": self.from_role,
            "toRole": self.to_role,
            "toAnalystId": self.to_analyst_id,
            "reason": self.reason,
            "triggerType": self.trigger_type,
            "riskSummary": self.risk_summary,
            "recommendedNextActions": self.recommended_next_actions,
            "transferredContext": json.loads(self.transferred_context_json) if self.transferred_context_json else {},
            "contextSnapshot": json.loads(self.transferred_context_json) if self.transferred_context_json else {},
            "status": self.status,
            "acknowledgedAt": self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }

class ChainOfCustodyEntryModel(Base):
    __tablename__ = "chain_of_custody_entries"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    evidence_id = Column(String(64), nullable=False, index=True)
    action = Column(String(64), nullable=False)
    actor = Column(String(128), nullable=False)
    actor_role = Column(String(64), nullable=False)
    previous_custodian = Column(String(128), nullable=True)
    new_custodian = Column(String(128), nullable=True)
    hash_sha256 = Column(String(64), nullable=False)
    verification_passed = Column(Boolean, default=True)
    notes = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "evidenceId": self.evidence_id,
            "action": self.action,
            "actor": self.actor,
            "actorRole": self.actor_role,
            "previousCustodian": self.previous_custodian,
            "newCustodian": self.new_custodian,
            "hashSha256": self.hash_sha256,
            "verificationPassed": self.verification_passed,
            "notes": self.notes or "",
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class ApiKeyModel(Base):
    __tablename__ = "api_keys"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False)
    key_prefix = Column(String(32), nullable=False)
    key_hash = Column(String(128), nullable=False, unique=True, index=True)
    scopes = Column(Text, default='["INGEST_EVENTS"]')
    created_by = Column(String(128), nullable=False)
    is_revoked = Column(Boolean, default=False)
    expires_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "keyPrefix": self.key_prefix,
            "scopes": json.loads(self.scopes or "[]"),
            "createdBy": self.created_by,
            "isRevoked": self.is_revoked,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "lastUsedAt": self.last_used_at.isoformat() if self.last_used_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class SearchHistoryModel(Base):
    __tablename__ = "search_history"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    user_id = Column(String(64), nullable=False, index=True)
    mode = Column(String(32), default="CSQL")
    query = Column(Text, nullable=False)
    result_count = Column(Integer, default=0)
    execution_time_ms = Column(Float, default=0.0)
    executed_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "userId": self.user_id,
            "mode": self.mode,
            "query": self.query,
            "resultCount": self.result_count,
            "executionTimeMs": self.execution_time_ms,
            "executedAt": self.executed_at.isoformat() if self.executed_at else None,
        }


class EnrollmentTokenModel(Base):
    __tablename__ = "enrollment_tokens"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    token_hash = Column(String(128), nullable=False, unique=True, index=True)
    token_prefix = Column(String(24), nullable=False)
    created_by = Column(String(128), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    used_by_forwarder_id = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        now = utc_now()
        exp = self.expires_at if (self.expires_at and self.expires_at.tzinfo) else (
            self.expires_at.replace(tzinfo=datetime.timezone.utc) if self.expires_at else now
        )
        status_str = "ACTIVE"
        if self.revoked_at:
            status_str = "REVOKED"
        elif self.used_at:
            status_str = "USED"
        elif exp <= now:
            status_str = "EXPIRED"
        return {
            "id": self.id,
            "orgId": self.org_id,
            "tokenPrefix": self.token_prefix,
            "createdBy": self.created_by,
            "status": status_str,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "usedAt": self.used_at.isoformat() if self.used_at else None,
            "revokedAt": self.revoked_at.isoformat() if self.revoked_at else None,
            "usedByForwarderId": self.used_by_forwarder_id,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class WatchlistModel(Base):
    __tablename__ = "watchlists"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False, index=True)
    category = Column(String(64), nullable=False, default="malicious_ips")  # malicious_ips, privileged_users, critical_hosts, blocked_domains
    description = Column(Text, default="")
    default_ttl_hours = Column(Integer, nullable=True)
    created_by = Column(String(128), default="SYSTEM")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self, entry_count: int = 0):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "category": self.category,
            "description": self.description or "",
            "defaultTtlHours": self.default_ttl_hours,
            "createdBy": self.created_by,
            "entryCount": entry_count,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }


class WatchlistEntryModel(Base):
    __tablename__ = "watchlist_entries"

    id = Column(String(64), primary_key=True, index=True)
    watchlist_id = Column(String(64), nullable=False, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    value = Column(String(256), nullable=False, index=True)
    severity = Column(String(32), default="high")
    label = Column(String(128), default="")
    metadata_json = Column(Text, default="{}")
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "watchlistId": self.watchlist_id,
            "orgId": self.org_id,
            "value": self.value,
            "severity": self.severity,
            "label": self.label or "",
            "metadata": json.loads(self.metadata_json) if self.metadata_json else {},
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class HuntingBookmarkModel(Base):
    __tablename__ = "hunting_bookmarks"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    user_id = Column(String(64), nullable=False, index=True)
    hunt_id = Column(String(64), nullable=True)
    title = Column(String(256), nullable=False)
    query = Column(Text, default="")
    event_ids_json = Column(Text, default="[]")
    notes = Column(Text, default="")
    severity = Column(String(32), default="high")
    promoted_incident_id = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "userId": self.user_id,
            "huntId": self.hunt_id,
            "title": self.title,
            "query": self.query or "",
            "eventIds": json.loads(self.event_ids_json) if self.event_ids_json else [],
            "notes": self.notes or "",
            "severity": self.severity,
            "promotedIncidentId": self.promoted_incident_id,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class UploadBatchModel(Base):
    __tablename__ = "upload_batches"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    uploaded_by = Column(String(128), nullable=False)
    filename = Column(String(256), nullable=False)
    file_format = Column(String(32), nullable=False)
    sourcetype = Column(String(64), default="UPLOADED_FILE")
    source_name = Column(String(128), default="Manual Upload")
    target_index = Column(String(128), default="cybershark-logs")
    total_rows = Column(Integer, default=0)
    ingested_count = Column(Integer, default=0)
    dlq_count = Column(Integer, default=0)
    failed_count = Column(Integer, default=0)
    status = Column(String(32), default="COMPLETED")
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "upload_batch_id": self.id,
            "id": self.id,
            "orgId": self.org_id,
            "uploadedBy": self.uploaded_by,
            "filename": self.filename,
            "fileFormat": self.file_format,
            "sourcetype": self.sourcetype,
            "sourceName": self.source_name,
            "targetIndex": self.target_index,
            "totalRows": self.total_rows,
            "ingested_count": self.ingested_count,
            "dlq_count": self.dlq_count,
            "failed_count": self.failed_count,
            "status": self.status,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class CustomParserModel(Base):
    __tablename__ = "custom_parsers"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False)
    sourcetype = Column(String(64), nullable=False)
    parser_type = Column(String(32), default="REGEX")  # REGEX, GROK, JSON
    pattern = Column(Text, nullable=False)
    sample_log = Column(Text, default="")
    created_by = Column(String(128), default="SYSTEM")
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "sourcetype": self.sourcetype,
            "parserType": self.parser_type,
            "pattern": self.pattern,
            "sampleLog": self.sample_log or "",
            "createdBy": self.created_by,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class InvestigationInventoryReportModel(Base):
    __tablename__ = "investigation_inventory_reports"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    investigation_id = Column(String(64), nullable=False, index=True)
    incident_id = Column(String(64), nullable=True, index=True)
    title = Column(String(256), nullable=False)
    requested_by = Column(String(128), nullable=False)
    requested_by_role = Column(String(64), nullable=False)
    required_level = Column(String(32), nullable=False, default="L2_ANALYST")  # L1_ANALYST, L2_ANALYST, L3_ANALYST, SOC_MANAGER
    status = Column(String(32), nullable=False, default="PENDING_ALLOWANCE", index=True)  # PENDING_ALLOWANCE, ALLOWED, GENERATED, REJECTED
    allowed_by = Column(String(128), nullable=True)
    allowed_by_role = Column(String(64), nullable=True)
    allowed_at = Column(DateTime, nullable=True)
    allowance_note = Column(Text, default="")
    ai_provider_used = Column(String(64), default="grounded_local")
    history_window_days = Column(Integer, default=30)
    inventory_snapshot_json = Column(Text, default="{}")
    history_summary_json = Column(Text, default="{}")
    report_markdown = Column(Text, default="")
    report_json = Column(Text, default="{}")
    report_sha256 = Column(String(64), default="")
    created_at = Column(DateTime, default=utc_now)
    generated_at = Column(DateTime, nullable=True)

    def to_dict(self, include_content: bool = True):
        data = {
            "id": self.id,
            "orgId": self.org_id,
            "investigationId": self.investigation_id,
            "incidentId": self.incident_id,
            "title": self.title,
            "requestedBy": self.requested_by,
            "requestedByRole": self.requested_by_role,
            "requiredLevel": self.required_level,
            "status": self.status,
            "allowedBy": self.allowed_by,
            "allowedByRole": self.allowed_by_role,
            "allowedAt": self.allowed_at.isoformat() if self.allowed_at else None,
            "allowanceNote": self.allowance_note or "",
            "aiProviderUsed": self.ai_provider_used or "grounded_local",
            "historyWindowDays": self.history_window_days or 30,
            "reportSha256": self.report_sha256 or "",
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "generatedAt": self.generated_at.isoformat() if self.generated_at else None,
        }
        if include_content:
            data["inventorySnapshot"] = (
                json.loads(self.inventory_snapshot_json) if self.inventory_snapshot_json else {}
            )
            data["historySummary"] = (
                json.loads(self.history_summary_json) if self.history_summary_json else {}
            )
            data["reportMarkdown"] = self.report_markdown or ""
            data["reportJson"] = json.loads(self.report_json) if self.report_json else {}
        return data


class ChatChannelModel(Base):
    __tablename__ = "chat_channels"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False)
    channel_type = Column(String(32), nullable=False, default="TEAM", index=True)  # DIRECT, TEAM, INVESTIGATION, DEPARTMENT, ANNOUNCEMENT
    investigation_id = Column(String(64), nullable=True, index=True)
    incident_id = Column(String(64), nullable=True, index=True)
    department = Column(String(64), nullable=True)
    announcement_only = Column(Boolean, default=False)
    created_by = Column(String(64), nullable=False)
    is_private = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utc_now)
    last_message_at = Column(DateTime, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "channelType": self.channel_type,
            "investigationId": self.investigation_id,
            "incidentId": self.incident_id,
            "department": getattr(self, "department", None),
            "announcementOnly": bool(getattr(self, "announcement_only", False)),
            "createdBy": self.created_by,
            "isPrivate": bool(self.is_private),
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "lastMessageAt": self.last_message_at.isoformat() if self.last_message_at else None,
        }


class ChatChannelMemberModel(Base):
    __tablename__ = "chat_channel_members"

    id = Column(String(64), primary_key=True, index=True)
    channel_id = Column(String(64), nullable=False, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    user_id = Column(String(64), nullable=False, index=True)
    role_in_channel = Column(String(32), default="MEMBER")
    last_read_at = Column(DateTime, nullable=True)
    joined_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "channelId": self.channel_id,
            "orgId": self.org_id,
            "userId": self.user_id,
            "roleInChannel": self.role_in_channel,
            "lastReadAt": self.last_read_at.isoformat() if self.last_read_at else None,
            "joinedAt": self.joined_at.isoformat() if self.joined_at else None,
        }


class ChatMessageModel(Base):
    __tablename__ = "chat_messages"

    id = Column(String(64), primary_key=True, index=True)
    channel_id = Column(String(64), nullable=False, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    sender_id = Column(String(64), nullable=False, index=True)
    sender_name = Column(String(128), nullable=False)
    sender_role = Column(String(64), nullable=False)
    body = Column(Text, nullable=False, default="")
    message_type = Column(String(32), nullable=False, default="TEXT")  # TEXT, SHARED_REPORT, SHARED_ARTIFACT, SYSTEM
    shared_artifact_type = Column(String(64), nullable=True)  # INVESTIGATION_REPORT, INCIDENT, EVIDENCE, ASSET_INVENTORY, CSQL_QUERY
    shared_artifact_id = Column(String(64), nullable=True)
    shared_artifact_payload_json = Column(Text, default="{}")
    reply_to_message_id = Column(String(64), nullable=True)
    mentions_json = Column(Text, default="[]")
    client_message_id = Column(String(64), nullable=True, index=True)
    attachment_name = Column(String(256), nullable=True)
    attachment_mime = Column(String(128), nullable=True)
    attachment_size = Column(Integer, nullable=True)
    attachment_sha256 = Column(String(64), nullable=True)
    attachment_status = Column(String(32), nullable=True)
    created_at = Column(DateTime, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "channelId": self.channel_id,
            "orgId": self.org_id,
            "senderId": self.sender_id,
            "senderName": self.sender_name,
            "senderRole": self.sender_role,
            "body": self.body or "",
            "messageType": self.message_type,
            "sharedArtifactType": self.shared_artifact_type,
            "sharedArtifactId": self.shared_artifact_id,
            "sharedArtifactPayload": (
                json.loads(self.shared_artifact_payload_json)
                if self.shared_artifact_payload_json
                else {}
            ),
            "replyToMessageId": getattr(self, "reply_to_message_id", None),
            "mentions": json.loads(self.mentions_json) if getattr(self, "mentions_json", None) else [],
            "clientMessageId": getattr(self, "client_message_id", None),
            "attachment": {
                "name": getattr(self, "attachment_name", None),
                "mimeType": getattr(self, "attachment_mime", None),
                "sizeBytes": getattr(self, "attachment_size", None),
                "sha256": getattr(self, "attachment_sha256", None),
                "status": getattr(self, "attachment_status", None),
            } if getattr(self, "attachment_name", None) else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class TriageReviewModel(Base):
    """One current human disposition per alert. Revision history lives in the audit chain."""
    __tablename__ = "triage_reviews"
    org_id = Column(String(64), primary_key=True)
    alert_id = Column(String(64), primary_key=True)
    analyst_id = Column(String(64), nullable=False)
    decision = Column(String(32), nullable=False)
    reason = Column(String(300), nullable=False)
    ground_truth_label = Column(String(32), nullable=True)
    evaluation_category = Column(String(32), nullable=True)
    analyst_time_seconds = Column(Float, nullable=True)
    ai_time_seconds = Column(Float, nullable=True)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now, index=True)


class ForwarderReceiptModel(Base):
    """Durable terminal delivery records scoped to a credential-bound endpoint."""
    __tablename__ = "forwarder_receipts"
    id = Column(String(80), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    forwarder_id = Column(String(64), nullable=False, index=True)
    source_event_id = Column(String(256), nullable=False)
    payload_sha256 = Column(String(64))
    disposition = Column(String(32), nullable=False)
    raw_payload = Column(Text, nullable=True)  # quarantined payload only
    reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now, nullable=False)


class AlertRoutingPolicyModel(Base):
    """Time-limited, auditable queue routing; original alerts always remain available."""
    __tablename__ = "alert_routing_policies"
    id = Column(String(64), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    source = Column(String(64), nullable=False)
    title = Column(String(256), nullable=False)
    host = Column(String(128), nullable=False)
    severity = Column(String(32), nullable=False)
    reason = Column(Text, nullable=False)
    created_by = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=utc_now, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)

    def to_dict(self):
        return {"id": self.id, "source": self.source, "title": self.title, "host": self.host,
                "severity": self.severity, "reason": self.reason, "createdBy": self.created_by,
                "expiresAt": self.expires_at.isoformat().replace("+00:00", "") + "Z", "enabled": self.enabled}


class AutomatedTriageAdviceModel(Base):
    """Stored advisory result. Never an analyst disposition or SOAR permission."""
    __tablename__ = "automated_triage_advice"
    alert_id = Column(String(64), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    result_json = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class SourceMonitorModel(Base):
    """Server observations, indexed independently of device heartbeat."""
    __tablename__ = "source_monitors"
    id = Column(String(64), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    forwarder_id = Column(String(64), nullable=False, index=True)
    source = Column(String(512), nullable=False)
    last_received = Column(DateTime)
    last_origin = Column(DateTime)
    received = Column(Integer, nullable=False, default=0)
    expected_minutes = Column(Integer, nullable=False, default=0)
    configured_at = Column(DateTime)
    active_alert_id = Column(String(64))
    category = Column(String(16), nullable=False, default="log")


class PendingDetectionModel(Base):
    """Receiver-owned work until evaluation completes or needs operator intervention."""
    __tablename__ = "pending_detections"
    event_id = Column(String(80), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    forwarder_id = Column(String(64), nullable=False, index=True)
    document = Column(Text, nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    last_error = Column(String(100))
    due_at = Column(DateTime, nullable=False, default=utc_now, index=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)


# ============================================================
# PHASE 2 ENTERPRISE MODELS (ADDITIVE-ONLY)
# ============================================================

class AIProviderConfigModel(Base):
    __tablename__ = "ai_provider_configs"

    id = Column(String(64), primary_key=True, default=lambda: f"AIP-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    provider_type = Column(String(32), nullable=False)  # openai, gemini, anthropic, ollama, private, local
    display_name = Column(String(128), nullable=False)
    model_name = Column(String(128), nullable=False)
    model_version = Column(String(64), nullable=True, default="default")
    endpoint_url = Column(String(256), nullable=True)
    api_key_encrypted = Column(Text, nullable=True)
    priority = Column(Integer, nullable=False, default=10)
    is_enabled = Column(Boolean, default=True)
    is_local = Column(Boolean, default=False)
    timeout_seconds = Column(Float, default=15.0)
    max_tokens = Column(Integer, default=1024)
    health_status = Column(String(32), default="UNCONFIGURED")  # HEALTHY, DEGRADED, OFFLINE, UNCONFIGURED
    last_latency_ms = Column(Float, nullable=True)
    last_error = Column(Text, nullable=True)
    last_checked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "providerType": self.provider_type,
            "displayName": self.display_name,
            "modelName": self.model_name,
            "modelVersion": self.model_version or "default",
            "endpointUrl": self.endpoint_url,
            "hasApiKey": bool(self.api_key_encrypted),
            "priority": self.priority,
            "isEnabled": bool(self.is_enabled),
            "isLocal": bool(self.is_local),
            "timeoutSeconds": self.timeout_seconds,
            "maxTokens": self.max_tokens,
            "healthStatus": self.health_status,
            "lastLatencyMs": self.last_latency_ms,
            "lastError": self.last_error,
            "lastCheckedAt": self.last_checked_at.isoformat() if self.last_checked_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class AIUsageMetricModel(Base):
    __tablename__ = "ai_usage_metrics"

    id = Column(String(64), primary_key=True, default=lambda: f"AIU-{uuid.uuid4().hex[:10].upper()}")
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    provider_type = Column(String(32), nullable=False)
    model_name = Column(String(128), nullable=False)
    model_version = Column(String(64), default="default")
    operation = Column(String(64), nullable=False, index=True)  # triage, investigate, nl_search, report
    cache_hit = Column(Boolean, default=False)
    fallback_used = Column(Boolean, default=False)
    prompt_tokens = Column(Integer, default=0)
    completion_tokens = Column(Integer, default=0)
    total_tokens = Column(Integer, default=0)
    estimated_cost_usd = Column(Float, default=0.0)
    latency_ms = Column(Float, default=0.0)
    citation_total = Column(Integer, default=0)
    citation_valid = Column(Integer, default=0)
    models_disagreed = Column(Boolean, default=False)
    status = Column(String(32), default="SUCCESS")  # SUCCESS, FALLBACK, ERROR
    created_at = Column(DateTime, default=utc_now, index=True)


class AIResponseCacheModel(Base):
    __tablename__ = "ai_response_cache"

    cache_key = Column(String(128), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    provider_type = Column(String(32), nullable=False)
    model_name = Column(String(128), nullable=False)
    response_json = Column(Text, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    created_at = Column(DateTime, default=utc_now)


class EvaluationSampleModel(Base):
    __tablename__ = "ai_evaluation_samples"

    id = Column(String(64), primary_key=True, default=lambda: f"EVS-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    dataset_split = Column(String(16), nullable=False, default="holdout", index=True)  # tuning | holdout
    event_id = Column(String(64), nullable=True, index=True)
    alert_id = Column(String(64), nullable=True, index=True)
    ground_truth_label = Column(String(32), nullable=False)  # MALICIOUS | BENIGN | UNCERTAIN
    predicted_label = Column(String(32), nullable=False)  # ALERT_POSITIVE | NO_ALERT_NEGATIVE | INSUFFICIENT_EVIDENCE | REQUIRES_HUMAN_REVIEW
    evaluation_category = Column(String(32), nullable=False, index=True)  # TRUE_POSITIVE, FALSE_POSITIVE, TRUE_NEGATIVE, FALSE_NEGATIVE, INSUFFICIENT_EVIDENCE, REQUIRES_HUMAN_REVIEW
    analyst_time_seconds = Column(Float, nullable=True)
    ai_time_seconds = Column(Float, nullable=True)
    model_version = Column(String(64), default="default")
    reviewed_by = Column(String(128), nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "datasetSplit": self.dataset_split,
            "eventId": self.event_id,
            "alertId": self.alert_id,
            "groundTruthLabel": self.ground_truth_label,
            "predictedLabel": self.predicted_label,
            "evaluationCategory": self.evaluation_category,
            "analystTimeSeconds": self.analyst_time_seconds,
            "aiTimeSeconds": self.ai_time_seconds,
            "modelVersion": self.model_version,
            "reviewedBy": self.reviewed_by,
            "notes": self.notes or "",
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class TemporaryAccessGrantModel(Base):
    __tablename__ = "temporary_access_grants"

    id = Column(String(64), primary_key=True, default=lambda: f"TAG-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, index=True)
    user_id = Column(String(64), nullable=False, index=True)
    permission_code = Column(String(64), nullable=False)
    granted_by = Column(String(128), nullable=False)
    approved_by = Column(String(128), nullable=True)
    reason = Column(Text, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "userId": self.user_id,
            "permissionCode": self.permission_code,
            "grantedBy": self.granted_by,
            "approvedBy": self.approved_by,
            "reason": self.reason,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None,
            "revokedAt": self.revoked_at.isoformat() if self.revoked_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class PlaybookDefinitionModel(Base):
    __tablename__ = "playbook_definitions"

    id = Column(String(64), primary_key=True, index=True)
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    name = Column(String(128), nullable=False)
    category = Column(String(64), default="RESPONSE")
    version = Column(String(32), default="1.0.0")
    description = Column(Text, default="")
    trigger_type = Column(String(64), default="ALERT")
    nodes_json = Column(Text, default="[]")
    edges_json = Column(Text, default="[]")
    requires_approval = Column(Boolean, default=True)
    approval_role = Column(String(64), default="L3_ANALYST")
    require_supervisor_approval = Column(Boolean, default=False)
    is_enabled = Column(Boolean, default=True)
    is_emergency_stopped = Column(Boolean, default=False)
    created_by = Column(String(128), default="SYSTEM")
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "category": self.category,
            "version": self.version,
            "description": self.description,
            "triggerType": self.trigger_type,
            "nodes": json.loads(self.nodes_json) if self.nodes_json else [],
            "edges": json.loads(self.edges_json) if self.edges_json else [],
            "requiresApproval": bool(self.requires_approval),
            "approvalRoleRequired": self.approval_role,
            "requireSupervisorApproval": bool(self.require_supervisor_approval),
            "isEnabled": bool(self.is_enabled),
            "isEmergencyStopped": bool(self.is_emergency_stopped),
            "createdBy": self.created_by,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None,
        }


class SOAREmergencyStopModel(Base):
    __tablename__ = "soar_emergency_stops"

    org_id = Column(String(64), primary_key=True)
    active = Column(Boolean, default=False)
    reason = Column(Text, nullable=True)
    toggled_by = Column(String(128), nullable=True)
    toggled_at = Column(DateTime, default=utc_now)


class EvidenceAccessLinkModel(Base):
    __tablename__ = "evidence_access_links"

    token_hash = Column(String(64), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    evidence_id = Column(String(64), nullable=False, index=True)
    created_by = Column(String(128), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    max_downloads = Column(Integer, default=3)
    downloads_count = Column(Integer, default=0)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)


class GraphAnnotationModel(Base):
    __tablename__ = "graph_annotations"

    id = Column(String(64), primary_key=True, default=lambda: f"GANN-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, index=True)
    case_id = Column(String(64), nullable=True, index=True)
    node_id = Column(String(128), nullable=False, index=True)
    epistemic_type = Column(String(32), nullable=False, default="CONFIRMED_OBSERVATION")
    content = Column(Text, nullable=False)
    evidence_ids_json = Column(Text, default="[]")
    author = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "caseId": self.case_id,
            "nodeId": self.node_id,
            "epistemicType": self.epistemic_type,
            "content": self.content,
            "evidenceIds": json.loads(self.evidence_ids_json) if self.evidence_ids_json else [],
            "author": self.author,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
        }


class ChatPresenceModel(Base):
    __tablename__ = "chat_presence"

    user_id = Column(String(64), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    status = Column(String(32), default="ONLINE")  # ONLINE, BUSY, AWAY, OFFLINE
    last_seen_at = Column(DateTime, default=utc_now, onupdate=utc_now)


class PlaybookRunModel(Base):
    __tablename__ = "playbook_runs"

    id = Column(String(64), primary_key=True, default=lambda: f"RUN-{uuid.uuid4().hex[:8].upper()}", index=True)
    org_id = Column(String(64), nullable=False, index=True)
    playbook_id = Column(String(64), nullable=False, index=True)
    playbook_name = Column(String(256), nullable=False)
    playbook_version = Column(String(32), default="1.0.0")
    incident_id = Column(String(64), nullable=False, index=True)
    target_entity = Column(String(128), nullable=False)
    mode = Column(String(32), default="MANUAL")  # MANUAL, AI_ASSISTED, AUTO_EXECUTE
    status = Column(String(32), default="REQUESTED")  # REQUESTED, APPROVED, RUNNING, PAUSED, MANUAL_TAKEOVER, ACCEPTED, COMPLETED, VERIFIED, FAILED, PARTIALLY_COMPLETED, ROLLED_BACK, STOPPED
    current_step_index = Column(Integer, default=0)
    active_step_in_flight = Column(Integer, nullable=True)
    takeover_requested = Column(Boolean, default=False)
    owner_type = Column(String(32), default="HUMAN")  # HUMAN | AUTOMATION
    owner_actor = Column(String(128), nullable=False)
    ownership_history_json = Column(Text, default="[]")
    steps_state_json = Column(Text, default="[]")
    ai_suggestions_json = Column(Text, default="{}")
    manual_notes_json = Column(Text, default="[]")
    error_message = Column(Text, nullable=True)
    started_by = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)
    completed_at = Column(DateTime, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "playbookId": self.playbook_id,
            "playbookName": self.playbook_name,
            "playbookVersion": self.playbook_version,
            "incidentId": self.incident_id,
            "targetEntity": self.target_entity,
            "mode": self.mode,
            "status": self.status,
            "currentStepIndex": self.current_step_index,
            "activeStepInFlight": self.active_step_in_flight,
            "takeoverRequested": bool(self.takeover_requested),
            "ownerType": self.owner_type,
            "ownerActor": self.owner_actor,
            "ownershipHistory": json.loads(self.ownership_history_json) if self.ownership_history_json else [],
            "steps": json.loads(self.steps_state_json) if self.steps_state_json else [],
            "aiSuggestions": json.loads(self.ai_suggestions_json) if self.ai_suggestions_json else {},
            "manualNotes": json.loads(self.manual_notes_json) if self.manual_notes_json else [],
            "errorMessage": self.error_message,
            "startedBy": self.started_by,
            "createdAt": self.created_at.isoformat() + "Z" if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() + "Z" if self.updated_at else None,
            "completedAt": self.completed_at.isoformat() + "Z" if self.completed_at else None,
        }


class EvaluationDatasetModel(Base):
    __tablename__ = "evaluation_datasets"

    id = Column(String(64), primary_key=True, default=lambda: f"DS-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    version = Column(String(32), default="1.0.0")
    dataset_split = Column(String(32), default="holdout")
    sample_count = Column(Integer, default=0)
    sha256_manifest = Column(String(64), nullable=False)
    sample_ids_json = Column(Text, default="[]")
    created_by = Column(String(128), default="SYSTEM")
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "name": self.name,
            "version": self.version,
            "datasetSplit": self.dataset_split,
            "sampleCount": self.sample_count,
            "sha256Manifest": self.sha256_manifest,
            "sampleIds": json.loads(self.sample_ids_json) if self.sample_ids_json else [],
            "createdBy": self.created_by,
            "createdAt": self.created_at.isoformat() + "Z" if self.created_at else None,
        }


class ModelPromotionModel(Base):
    __tablename__ = "model_promotions"

    id = Column(String(64), primary_key=True, default=lambda: f"PROMO-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, index=True)
    candidate_version = Column(String(64), nullable=False)
    baseline_version = Column(String(64), nullable=False)
    dataset_id = Column(String(64), nullable=True)
    status = Column(String(32), default="CANDIDATE_EVALUATED")  # CANDIDATE_EVALUATED | PENDING_APPROVAL | APPROVED_PROMOTED | ROLLED_BACK | REJECTED
    candidate_metrics_json = Column(Text, default="{}")
    baseline_metrics_json = Column(Text, default="{}")
    approved_by = Column(String(128), nullable=True)
    decision_note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "candidateVersion": self.candidate_version,
            "baselineVersion": self.baseline_version,
            "datasetId": self.dataset_id,
            "status": self.status,
            "candidateMetrics": json.loads(self.candidate_metrics_json) if self.candidate_metrics_json else {},
            "baselineMetrics": json.loads(self.baseline_metrics_json) if self.baseline_metrics_json else {},
            "approvedBy": self.approved_by,
            "decisionNote": self.decision_note,
            "createdAt": self.created_at.isoformat() + "Z" if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() + "Z" if self.updated_at else None,
        }


class NotificationPreferenceModel(Base):
    __tablename__ = "notification_preferences"

    user_id = Column(String(64), primary_key=True)
    org_id = Column(String(64), nullable=False, index=True)
    chat_mentions = Column(Boolean, default=True)
    direct_messages = Column(Boolean, default=True)
    war_room_alerts = Column(Boolean, default=True)
    email_digest = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)


class CTIFeedSyncModel(Base):
    __tablename__ = "cti_feed_syncs"

    id = Column(String(64), primary_key=True, default=lambda: f"CTI-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    provider = Column(String(64), nullable=False, index=True)  # CISA_KEV | FIRST_EPSS | MITRE_ATTACK | TAXII_STIX | SIGMA_HQ
    feed_version = Column(String(128), nullable=False)
    source_url = Column(String(512), nullable=True)
    record_count = Column(Integer, default=0)
    new_count = Column(Integer, default=0)
    expired_count = Column(Integer, default=0)
    payload_sha256 = Column(String(64), nullable=False)
    status = Column(String(32), default="SYNCED")  # SYNCED | FAILED_FALLBACK_LKG | ROLLED_BACK
    snapshot_json = Column(Text, default="{}")
    error_message = Column(Text, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    synced_at = Column(DateTime, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "provider": self.provider,
            "feedVersion": self.feed_version,
            "sourceUrl": self.source_url,
            "recordCount": self.record_count,
            "newCount": self.new_count,
            "expiredCount": self.expired_count,
            "payloadSha256": self.payload_sha256,
            "status": self.status,
            "errorMessage": self.error_message,
            "expiresAt": self.expires_at.isoformat() + "Z" if self.expires_at else None,
            "syncedAt": self.synced_at.isoformat() + "Z" if self.synced_at else None,
        }


class MITRECatalogSnapshotModel(Base):
    __tablename__ = "mitre_catalog_snapshots"

    id = Column(String(64), primary_key=True, default=lambda: f"MATCK-{uuid.uuid4().hex[:8].upper()}")
    version = Column(String(32), nullable=False, index=True)
    source_url = Column(String(512), nullable=True)
    technique_count = Column(Integer, default=0)
    techniques_json = Column(Text, default="[]")
    is_active = Column(Boolean, default=False, index=True)
    rolled_back_from = Column(String(64), nullable=True)
    activated_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "version": self.version,
            "sourceUrl": self.source_url,
            "techniqueCount": self.technique_count,
            "isActive": bool(self.is_active),
            "rolledBackFrom": self.rolled_back_from,
            "activatedAt": self.activated_at.isoformat() + "Z" if self.activated_at else None,
        }


class DatasetRegistryModel(Base):
    __tablename__ = "dataset_registry"

    id = Column(String(64), primary_key=True, default=lambda: f"DSREG-{uuid.uuid4().hex[:8].upper()}")
    dataset_key = Column(String(64), nullable=False, index=True)  # OTRF_SECURITY | SPLUNK_BOTS | MICROSOFT_GUIDE | LANL_CYBER | INTERNAL_FEEDBACK | ORG_BASELINE
    name = Column(String(128), nullable=False)
    source_url = Column(String(512), nullable=True)
    download_status = Column(String(64), nullable=False)  # VERIFIED_LOCAL | DOWNLOADED_LIVE | AUTH_REQUIRED | BLOCKED | NOT_DOWNLOADED
    record_count = Column(Integer, default=0)
    size_bytes = Column(Integer, default=0)
    dataset_version = Column(String(64), nullable=False)
    license_name = Column(String(128), nullable=False)
    field_mapping_json = Column(Text, default="{}")
    label_distribution_json = Column(Text, default="{}")
    training_eligible = Column(Boolean, default=False)
    evaluation_eligible = Column(Boolean, default=False)
    local_path = Column(String(512), nullable=True)
    last_synced_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "datasetKey": self.dataset_key,
            "name": self.name,
            "sourceUrl": self.source_url,
            "downloadStatus": self.download_status,
            "recordCount": self.record_count,
            "sizeBytes": self.size_bytes,
            "datasetVersion": self.dataset_version,
            "license": self.license_name,
            "fieldMapping": json.loads(self.field_mapping_json or "{}"),
            "labelDistribution": json.loads(self.label_distribution_json or "{}"),
            "trainingEligible": bool(self.training_eligible),
            "evaluationEligible": bool(self.evaluation_eligible),
            "localPath": self.local_path,
            "lastSyncedAt": self.last_synced_at.isoformat() + "Z" if self.last_synced_at else None,
        }


class MLModelArtifactModel(Base):
    __tablename__ = "ml_model_artifacts"

    id = Column(String(64), primary_key=True, default=lambda: f"MDL-{uuid.uuid4().hex[:8].upper()}")
    org_id = Column(String(64), nullable=False, default="ORG-CYBERSHARK", index=True)
    model_name = Column(String(64), nullable=False, index=True)  # logistic_regression | hist_gradient_boosting | isolation_forest | mlp_neural | autoencoder
    model_family = Column(String(64), nullable=False)
    dataset_version = Column(String(64), nullable=False)
    artifact_path = Column(String(512), nullable=False)
    artifact_size_bytes = Column(Integer, default=0)
    artifact_sha256 = Column(String(64), nullable=False)
    train_command = Column(Text, nullable=False)
    train_count = Column(Integer, default=0)
    val_count = Column(Integer, default=0)
    eval_count = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    peak_memory_mb = Column(Float, default=0.0)
    metrics_json = Column(Text, default="{}")
    inference_latency_ms = Column(Float, default=0.0)
    status = Column(String(32), default="TRAINED")  # TRAINED | ACTIVE | ROLLED_BACK
    created_at = Column(DateTime, default=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "orgId": self.org_id,
            "modelName": self.model_name,
            "modelFamily": self.model_family,
            "datasetVersion": self.dataset_version,
            "artifactPath": self.artifact_path,
            "artifactSizeBytes": self.artifact_size_bytes,
            "artifactSha256": self.artifact_sha256,
            "trainCommand": self.train_command,
            "trainCount": self.train_count,
            "valCount": self.val_count,
            "evalCount": self.eval_count,
            "durationSeconds": self.duration_seconds,
            "peakMemoryMb": self.peak_memory_mb,
            "metrics": json.loads(self.metrics_json or "{}"),
            "inferenceLatencyMs": self.inference_latency_ms,
            "status": self.status,
            "createdAt": self.created_at.isoformat() + "Z" if self.created_at else None,
        }
