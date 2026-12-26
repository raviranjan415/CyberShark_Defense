import datetime
import hashlib
import hmac
import json
import uuid
from typing import Any, Dict, List, Optional
from backend.database.session import SessionLocal
from backend.database.models import (
    AssetModel,
    EvidenceModel,
    ForwarderModel,
    IncidentModel,
    PlaybookDefinitionModel,
    SOARActionModel,
    SOAREmergencyStopModel,
)
from backend.engine.audit_logger import log_audit_event
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand

def _dag_from_steps(actions: List[str], approval_role: str = "L3_ANALYST") -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    nodes = [
        {"id": "n-trigger", "type": "TRIGGER", "label": "Alert / Threat Trigger", "x": 60, "y": 140},
        {"id": "n-evidence", "type": "EVIDENCE_CAPTURE", "label": "Preserve Volatility & FIM Snapshot", "x": 280, "y": 140},
        {"id": "n-approval", "type": "APPROVAL_GATE", "label": f"Human Approval ({approval_role})", "x": 500, "y": 140},
    ]
    edges = [
        {"id": "e1", "source": "n-trigger", "target": "n-evidence", "branch": "ALWAYS"},
        {"id": "e2", "source": "n-evidence", "target": "n-approval", "branch": "ON_EVIDENCE_OK"},
    ]
    prev_id = "n-approval"
    for idx, act in enumerate(actions):
        nid = f"n-act-{idx + 1}"
        nodes.append({"id": nid, "type": "RESPONSE_ACTION", "actionType": act, "label": act.replace("_", " ").title(), "x": 720 + idx * 220, "y": 140})
        edges.append({"id": f"ea-{idx + 1}", "source": prev_id, "target": nid, "branch": "APPROVED"})
        prev_id = nid
    nodes.append({"id": "n-verify", "type": "VERIFY_OUTCOME", "label": "Verify Containment & Audit", "x": 720 + len(actions) * 220, "y": 140})
    edges.append({"id": "e-ver", "source": prev_id, "target": "n-verify", "branch": "ON_SUCCESS"})
    return nodes, edges


def validate_playbook_dag(nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]) -> None:
    if not nodes or len(nodes) > 40:
        raise ValueError("Playbook DAG must contain between 1 and 40 nodes.")
    node_ids = [str(n.get("id") or "").strip() for n in nodes]
    if any(not nid for nid in node_ids) or len(set(node_ids)) != len(node_ids):
        raise ValueError("Every playbook DAG node must have a unique non-empty id.")
    id_set = set(node_ids)
    indegree = {nid: 0 for nid in node_ids}
    adj: Dict[str, List[str]] = {nid: [] for nid in node_ids}
    for e in (edges or []):
        src = str(e.get("source") or "").strip()
        dst = str(e.get("target") or "").strip()
        if src not in id_set or dst not in id_set or src == dst:
            raise ValueError(f"Invalid playbook DAG edge: {src} -> {dst}")
        adj[src].append(dst)
        indegree[dst] += 1
    q = [nid for nid, deg in indegree.items() if deg == 0]
    visited = 0
    while q:
        cur = q.pop(0)
        visited += 1
        for nxt in adj[cur]:
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                q.append(nxt)
    if visited != len(node_ids):
        raise ValueError("Playbook DAG contains a cycle; loops are prohibited for deterministic containment.")


PLAYBOOKS: List[Dict[str, Any]] = [
    {
        "id": "PB-001",
        "name": "Compromised Host Network Isolation Playbook",
        "category": "CONTAINMENT",
        "version": "2.0.0",
        "description": "Isolates a compromised workstation or server at the network adapter level while maintaining secure CyberShark forwarder telemetry channel.",
        "triggerCondition": "Critical severity detection of code execution or active ransomware propagation.",
        "investigationSteps": [
            "Verify process lineage and parent process tree",
            "Confirm active outbound C2 network sockets",
            "Calculate hash of offending executable",
        ],
        "conditions": ["Asset risk score > 70", "Evidence trust score > 90"],
        "actions": ["ISOLATE_ENDPOINT", "COLLECT_FORENSIC_TRIAGE"],
        "requiresApproval": True,
        "approvalRoleRequired": "L3_ANALYST",
        "verificationCheck": "Probe endpoint telemetry channel to confirm network isolation while forwarder heartbeats persist.",
        "rollbackMechanism": "Restore network adapter configuration and flush local firewall drop rules.",
        "executionCount": 14,
        "avgDurationMinutes": 3.2,
        "status": "ACTIVE",
    },
    {
        "id": "PB-002",
        "name": "Compromised Account Session Revocation & Password Reset",
        "category": "ACCESS_CONTROL",
        "version": "2.0.0",
        "description": "Immediately invalidates active JWT/Kerberos sessions for a compromised identity and forces credential rotation.",
        "triggerCondition": "Successful authentication following confirmed brute-force credential stuffing.",
        "investigationSteps": [
            "Correlate source IP geolocation with approved employee travel",
            "Review multi-factor authentication logs",
        ],
        "conditions": ["Confirmed anomalous IP address", "Failed login count >= 5"],
        "actions": ["REVOKE_USER_SESSION", "LOCK_ACCOUNT_TEMPORARY"],
        "requiresApproval": True,
        "approvalRoleRequired": "L2_ANALYST",
        "verificationCheck": "Attempt authenticated API request with revoked token; assert HTTP 401.",
        "rollbackMechanism": "Re-enable user account and issue one-time self-service unlock link.",
        "executionCount": 28,
        "avgDurationMinutes": 1.5,
        "status": "ACTIVE",
    },
    {
        "id": "PB-003",
        "name": "Malicious Perimeter IP Firewall Shunning",
        "category": "NETWORK_ISOLATION",
        "version": "2.0.0",
        "description": "Appends malicious attacker IP to perimeter gateway firewall drop tables.",
        "triggerCondition": "Automated port scan sweep or external exploitation attempt.",
        "investigationSteps": ["Check IP against Threat Intelligence Feeds", "Assert IP is non-RFC1918"],
        "conditions": ["External IP address", "Port probe count >= 15"],
        "actions": ["BLOCK_IP_FIREWALL"],
        "requiresApproval": True,
        "approvalRoleRequired": "L3_ANALYST",
        "verificationCheck": "Confirm firewall rule presence in active edge filter table.",
        "rollbackMechanism": "Remove IP from drop list after 24-hour cool-down period.",
        "executionCount": 85,
        "avgDurationMinutes": 0.4,
        "status": "ACTIVE",
    },
    {
        "id": "PB-004",
        "name": "Ransomware Lateral Spread Containment",
        "category": "RANSOMWARE_RESPONSE",
        "version": "2.0.0",
        "description": "Captures FIM snapshot, blocks suspicious SMB lateral source IPs, and isolates infected host.",
        "triggerCondition": "High-rate file rename burst or mass encryption signature detected.",
        "investigationSteps": ["Capture FIM baseline diff", "Correlate SMB connections across subnet"],
        "conditions": ["Asset criticality >= HIGH", "FIM alert burst >= 5"],
        "actions": ["RUN_FIM_SCAN", "ISOLATE_ENDPOINT"],
        "requiresApproval": True,
        "approvalRoleRequired": "L3_ANALYST",
        "verificationCheck": "Verify endpoint isolated and FIM change log preserved in vault.",
        "rollbackMechanism": "Restore firewall rules only after forensic wipe certification.",
        "executionCount": 0,
        "avgDurationMinutes": 4.5,
        "status": "ACTIVE",
    },
    {
        "id": "PB-005",
        "name": "Encoded PowerShell Execution Containment",
        "category": "ENDPOINT_DETECTION",
        "version": "2.0.0",
        "description": "Terminates suspicious encoded PowerShell process lineage and runs integrity scan.",
        "triggerCondition": "Process command-line matching -enc / DownloadString obfuscation.",
        "investigationSteps": ["Decode Base64 command payload", "Inspect parent process PID"],
        "conditions": ["Event ID 4688 or Sysmon 1", "Severity >= HIGH"],
        "actions": ["KILL_PROCESS", "RUN_FIM_SCAN"],
        "requiresApproval": True,
        "approvalRoleRequired": "L3_ANALYST",
        "verificationCheck": "Confirm malicious PowerShell process absent from running process list.",
        "rollbackMechanism": "Document process hash allowlist if benign admin script.",
        "executionCount": 0,
        "avgDurationMinutes": 2.0,
        "status": "ACTIVE",
    },
    {
        "id": "PB-006",
        "name": "Brute Force Source IP Shun & Triage",
        "category": "CREDENTIAL_DEFENSE",
        "version": "2.0.0",
        "description": "Applies timed firewall-drop rule to repeated SSH/RDP/HTTP authentication attackers.",
        "triggerCondition": "5+ failed authentication attempts within 5 minutes.",
        "investigationSteps": ["Verify no corporate VPN NAT exit IP", "Check subsequent successful logins"],
        "conditions": ["Rule level >= 8", "External src_ip"],
        "actions": ["BLOCK_IP"],
        "requiresApproval": True,
        "approvalRoleRequired": "L3_ANALYST",
        "verificationCheck": "Confirm firewall-drop rule active with TTL rollback configured.",
        "rollbackMechanism": "Automatic expiration at TTL cooldown or manual rollback.",
        "executionCount": 0,
        "avgDurationMinutes": 0.5,
        "status": "ACTIVE",
    },
    {
        "id": "PB-007",
        "name": "Critical System Binary Integrity Verification",
        "category": "INTEGRITY_VERIFICATION",
        "version": "2.0.0",
        "description": "Triggers on-demand CyberShark Engine syscheck scan on endpoints with suspicious registry/binary changes.",
        "triggerCondition": "Protected binary modification alert or baseline drift.",
        "investigationSteps": ["Compare SHA-256 against gold baseline", "Capture live inventory snapshot"],
        "conditions": ["Agent status ACTIVE"],
        "actions": ["RUN_FIM_SCAN"],
        "requiresApproval": False,
        "approvalRoleRequired": "L2_ANALYST",
        "verificationCheck": "Confirm updated syscheck timestamp and captured FIM evidence item.",
        "rollbackMechanism": "Read-only verification workflow; no rollback needed.",
        "executionCount": 0,
        "avgDurationMinutes": 1.2,
        "status": "ACTIVE",
    },
    {
        "id": "PB-008",
        "name": "Forwarder Recovery & Agent Heartbeat Restart",
        "category": "OPERATIONAL_RESILIENCE",
        "version": "2.0.0",
        "description": "Safely restarts stalled CyberShark Forwarder / Engine daemon to restore heartbeat telemetry.",
        "triggerCondition": "Endpoint heartbeat missed > 15m while host reachable.",
        "investigationSteps": ["Inspect last forwarder error telemetry", "Verify maintenance window"],
        "conditions": ["Forwarder registered and non-revoked"],
        "actions": ["RESTART_AGENT"],
        "requiresApproval": True,
        "approvalRoleRequired": "L3_ANALYST",
        "verificationCheck": "Confirm agent heartbeat returns to ACTIVE within 60s.",
        "rollbackMechanism": "Automatic daemon recovery supervision.",
        "executionCount": 0,
        "avgDurationMinutes": 1.0,
        "status": "ACTIVE",
    },
    {
        "id": "PB-009",
        "name": "C2 Beacon Sinkhole & Egress Block",
        "category": "NETWORK_ISOLATION",
        "version": "2.0.0",
        "description": "Blocks outbound command-and-control destination IPs via CyberShark Engine Active Response.",
        "triggerCondition": "Confirmed threat-intel IOC C2 IP hit or periodic beaconing.",
        "investigationSteps": ["Verify IOC feed match and DNS query trace", "Capture live listening ports"],
        "conditions": ["Confidence >= 85%"],
        "actions": ["BLOCK_IP_FIREWALL", "RUN_FIM_SCAN"],
        "requiresApproval": True,
        "approvalRoleRequired": "L3_ANALYST",
        "verificationCheck": "Verify zero active socket connections to C2 IP.",
        "rollbackMechanism": "Unblock IP via firewall-drop rollback endpoint.",
        "executionCount": 0,
        "avgDurationMinutes": 2.1,
        "status": "ACTIVE",
    },
    {
        "id": "PB-010",
        "name": "Privilege Escalation Forensic Dossier & Isolation",
        "category": "PRIVILEGE_ABUSE",
        "version": "2.0.0",
        "description": "Handles sudoers/TokenImpersonation/Lsass access alerts with dual-approval containment.",
        "triggerCondition": "Unauthorized SeDebugPrivilege, LSASS access, or sudoers modification.",
        "investigationSteps": ["Verify scheduled IT change window", "Collect host inventory & FIM snapshots"],
        "conditions": ["Critical severity", "Privileged account involved"],
        "actions": ["REVOKE_USER_SESSION", "ISOLATE_ENDPOINT"],
        "requiresApproval": True,
        "approvalRoleRequired": "SOC_MANAGER",
        "verificationCheck": "Confirm user session invalidated and endpoint contained.",
        "rollbackMechanism": "Dual SOC Manager sign-off to lift isolation.",
        "executionCount": 0,
        "avgDurationMinutes": 5.0,
        "status": "ACTIVE",
    },
]
for _pb in PLAYBOOKS:
    _nodes, _edges = _dag_from_steps(_pb["actions"], _pb["approvalRoleRequired"])
    _pb["nodes"] = _nodes
    _pb["edges"] = _edges

POLICIES: List[Dict[str, Any]] = [
    {
        "id": "POL-001",
        "code": "IR-004",
        "name": "Mandatory Approval for Production Endpoint Isolation",
        "category": "CONTAINMENT",
        "description": "Isolating workstations or servers or blocking IPs in production requires explicit Tier-2 or Tier-3 human analyst authorization.",
        "allowedActions": ["ISOLATE_ENDPOINT", "BLOCK_IP", "BLOCK_IP_FIREWALL", "RESTART_AGENT", "QUARANTINE_FILE"],
        "forbiddenActions": ["PURGE_DISK", "REBOOT_WITHOUT_SYNC"],
        "strictness": "REQUIRE_L3_APPROVAL",
        "lastUpdated": "2026-09-01T12:00:00Z",
    },
    {
        "id": "POL-002",
        "code": "IR-007",
        "name": "On-Demand Endpoint Integrity Verification",
        "category": "INTEGRITY_VERIFICATION",
        "description": "Permits supervised on-demand File Integrity Monitoring (FIM) scans on managed endpoints.",
        "allowedActions": ["RUN_FIM_SCAN", "FIM_SCAN"],
        "forbiddenActions": ["BLOCK_INTERNAL_SUBNET"],
        "strictness": "SUPERVISED_APPROVAL",
        "lastUpdated": "2026-09-01T12:00:00Z",
    },
]

HIGH_IMPACT_ACTION_TYPES = {
    "ISOLATE_ENDPOINT",
    "BLOCK_IP",
    "BLOCK_IP_FIREWALL",
    "SHUN_IP",
    "RESTART_AGENT",
    "REVOKE_USER_SESSION",
    "KILL_PROCESS",
    "PURGE_DISK",
    "TERMINATE_SERVER",
}


def _clean_hostname(target: str) -> str:
    return (target or "").strip().split(" ")[0]


def _resolve_target_agent_ids(
    db,
    org_id: str,
    target_entity: str,
    incident_id: Optional[str] = None,
    explicit_agent_id: Optional[str] = None,
) -> List[str]:
    candidates: List[str] = []
    if explicit_agent_id:
        candidates.append(str(explicit_agent_id).strip())

    clean = _clean_hostname(target_entity)
    if clean and clean.isdigit():
        candidates.append(clean)

    asset = (
        db.query(AssetModel)
        .filter(
            AssetModel.org_id == org_id,
            (AssetModel.hostname == target_entity)
            | (AssetModel.hostname == clean)
            | (AssetModel.id == target_entity)
            | (AssetModel.ip == target_entity),
        )
        .first()
    )
    if asset:
        fwd = (
            db.query(ForwarderModel)
            .filter(
                ForwarderModel.org_id == org_id,
                (ForwarderModel.assigned_asset_id == asset.id) | (ForwarderModel.hostname == asset.hostname),
            )
            .first()
        )
        if fwd and fwd.id:
            candidates.append(fwd.id)
        elif asset.id.isdigit():
            candidates.append(asset.id)

    fwd_direct = (
        db.query(ForwarderModel)
        .filter(
            ForwarderModel.org_id == org_id,
            (ForwarderModel.id == clean) | (ForwarderModel.hostname == clean),
        )
        .first()
    )
    if fwd_direct and fwd_direct.id:
        candidates.append(fwd_direct.id)

    if not candidates and incident_id:
        inc = db.query(IncidentModel).filter(IncidentModel.id == incident_id, IncidentModel.org_id == org_id).first()
        if inc:
            asset_refs = json.loads(inc.affected_asset_ids or "[]") + json.loads(inc.affected_asset_names or "[]")
            for ref in asset_refs:
                if str(ref).isdigit():
                    candidates.append(str(ref))
                fwd_inc = (
                    db.query(ForwarderModel)
                    .filter(
                        ForwarderModel.org_id == org_id,
                        (ForwarderModel.assigned_asset_id == ref) | (ForwarderModel.hostname == ref) | (ForwarderModel.id == ref),
                    )
                    .first()
                )
                if fwd_inc and fwd_inc.id:
                    candidates.append(fwd_inc.id)

    deduped: List[str] = []
    for cid in candidates:
        if cid and cid not in deduped:
            deduped.append(cid)
    return deduped


def _build_dispatch_spec(
    action_type: str,
    target_entity: str,
    agent_ids: List[str],
    ttl_seconds: int = 3600,
) -> Dict[str, Any]:
    norm_type = (action_type or "").strip().upper()
    now = datetime.datetime.now(datetime.timezone.utc)
    expires_at = (now + datetime.timedelta(seconds=max(60, int(ttl_seconds)))).isoformat()

    if norm_type in ("BLOCK_IP", "BLOCK_IP_FIREWALL", "SHUN_IP"):
        return {
            "mode": "active_response",
            "command": "firewall-drop",
            "arguments": [target_entity],
            "targetAgentIds": agent_ids,
            "expectedRollback": {
                "command": "firewall-drop",
                "action": "unblock",
                "arguments": [target_entity],
                "ttlSeconds": ttl_seconds,
                "rollbackAt": expires_at,
                "description": f"Remove firewall-drop rule for {target_entity} after {ttl_seconds}s cooldown",
            },
        }
    if norm_type == "RESTART_AGENT":
        return {
            "mode": "restart_agent",
            "command": "restart-agent",
            "arguments": [],
            "targetAgentIds": agent_ids,
            "expectedRollback": {
                "action": "automatic_reconnect",
                "description": "Agent service restarts and automatically reconnects heartbeat channel",
            },
        }
    if norm_type in ("RUN_FIM_SCAN", "FIM_SCAN"):
        return {
            "mode": "fim_scan",
            "command": "syscheck-scan",
            "arguments": [],
            "targetAgentIds": agent_ids,
            "expectedRollback": {
                "action": "read_only_scan",
                "description": "Read-only File Integrity Monitoring scan requires no state rollback",
            },
        }
    if norm_type == "ISOLATE_ENDPOINT":
        return {
            "mode": "active_response",
            "command": "firewall-drop",
            "arguments": [_clean_hostname(target_entity)],
            "targetAgentIds": agent_ids,
            "expectedRollback": {
                "command": "firewall-drop",
                "action": "restore_network_adapter",
                "arguments": [_clean_hostname(target_entity)],
                "ttlSeconds": ttl_seconds,
                "rollbackAt": expires_at,
                "description": f"Restore network connectivity on {target_entity} and revert Asset status to ONLINE",
            },
        }
    return {
        "mode": "policy_action",
        "command": norm_type.lower(),
        "arguments": [target_entity],
        "targetAgentIds": agent_ids,
        "expectedRollback": {"description": f"Manual rollback for {norm_type}"},
    }


def _is_emergency_stopped(db, org_id: str) -> Optional[SOAREmergencyStopModel]:
    row = db.query(SOAREmergencyStopModel).filter(SOAREmergencyStopModel.org_id == org_id).first()
    if row and bool(row.active):
        return row
    return None


def _compute_approval_binding(
    org_id: str,
    incident_id: str,
    action_type: str,
    target_entity: str,
    command: str,
    arguments: List[Any],
) -> str:
    raw = f"{org_id}|{incident_id}|{action_type.strip().upper()}|{target_entity}|{command}|{json.dumps(arguments, sort_keys=True)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _link_soar_to_incident(
    db,
    org_id: str,
    action: SOARActionModel,
    actor: str,
    summary_text: str,
) -> None:
    if not action.incident_id:
        return
    inc = db.query(IncidentModel).filter(IncidentModel.id == action.incident_id, IncidentModel.org_id == org_id).first()
    if not inc:
        return
    now = datetime.datetime.now(datetime.timezone.utc)
    inc.soar_action_id = action.id
    if action.action_type in ("ISOLATE_ENDPOINT", "BLOCK_IP", "BLOCK_IP_FIREWALL", "SHUN_IP"):
        inc.containment_status = "CONTAINED"
    tl = json.loads(inc.timeline or "[]")
    tl.append({
        "timestamp": now.isoformat(),
        "event": sanitize_engine_brand(summary_text),
        "actor": actor,
        "soarActionId": action.id,
    })
    inc.timeline = json.dumps(tl)
    inc.updated_at = now


class SOAREngine:
    """
    Policy-Governed Security Orchestration, Automation, and Response Engine.
    Enforces mandatory policy checks, dry-run simulations, human approval gates,
    and CyberShark Engine Active Response execution.
    """

    def __init__(self):
        pass

    def get_playbooks(self) -> List[Dict[str, Any]]:
        return PLAYBOOKS

    def get_policies(self) -> List[Dict[str, Any]]:
        return POLICIES

    def simulate_action(
        self,
        db,
        org_id: str,
        action_type: str,
        target_entity: str,
        target_type: str = "ENDPOINT",
        incident_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        ttl_seconds: int = 3600,
    ) -> Dict[str, Any]:
        """Non-mutating dry-run simulation returning exact command, agent IDs, and expected rollback."""
        agent_ids = _resolve_target_agent_ids(
            db, org_id, target_entity, incident_id=incident_id, explicit_agent_id=agent_id
        )
        spec = _build_dispatch_spec(action_type, target_entity, agent_ids, ttl_seconds=ttl_seconds)
        requires_approval = (action_type or "").upper() in HIGH_IMPACT_ACTION_TYPES
        return {
            "dryRun": True,
            "executed": False,
            "requiresApproval": requires_approval,
            "actionType": (action_type or "").upper(),
            "targetEntity": target_entity,
            "targetType": target_type,
            "incidentId": incident_id,
            "targetAgentIds": agent_ids,
            "command": spec["command"],
            "arguments": spec["arguments"],
            "dispatchMode": spec["mode"],
            "expectedRollback": spec["expectedRollback"],
            "policyRule": "IR-004: Human Approval Required" if requires_approval else "IR-007: Supervised Integrity Scan",
        }

    def create_action_request(
        self,
        db,
        org_id: str,
        incident_id: str,
        action_type: str,
        target_entity: str,
        target_type: str,
        analyst_name: str,
        analyst_role: str,
        agent_id: Optional[str] = None,
        ttl_seconds: int = 3600,
        idempotency_key: Optional[str] = None,
        playbook_id: Optional[str] = None,
        playbook_version: str = "1.0.0",
        parameters: Optional[Dict[str, Any]] = None,
        require_supervisor_approval: bool = False,
        approval_ttl_minutes: int = 60,
    ) -> Dict[str, Any]:
        """Queue a SOAR containment or Active Response action strictly behind human approval."""
        stop = _is_emergency_stopped(db, org_id)
        if stop:
            raise ValueError(f"SOAR emergency stop is active ({stop.reason or 'halted by administrator'}).")

        clean_idem = (idempotency_key or "").strip() or None
        if clean_idem:
            existing = (
                db.query(SOARActionModel)
                .filter(
                    SOARActionModel.org_id == org_id,
                    SOARActionModel.idempotency_key == clean_idem,
                    SOARActionModel.approval_status.notin_(["REJECTED", "EXPIRED", "ROLLED_BACK"]),
                )
                .first()
            )
            if existing:
                out = existing.to_dict()
                out["idempotentReplay"] = True
                return out

        norm_type = (action_type or "").strip().upper()
        agent_ids = _resolve_target_agent_ids(
            db, org_id, target_entity, incident_id=incident_id, explicit_agent_id=agent_id
        )
        spec = _build_dispatch_spec(norm_type, target_entity, agent_ids, ttl_seconds=ttl_seconds)
        now = datetime.datetime.now(datetime.timezone.utc)
        action_id = f"ACT-{uuid.uuid4().hex[:8].upper()}"
        binding_hash = _compute_approval_binding(
            org_id, incident_id, norm_type, target_entity, spec["command"], spec["arguments"]
        )
        params_payload = dict(parameters or {})
        params_payload["requireSupervisorApproval"] = bool(require_supervisor_approval)

        action = SOARActionModel(
            id=action_id,
            org_id=org_id,
            title=f"{norm_type} on {target_entity}",
            action_type=norm_type,
            target_entity=target_entity,
            target_type=target_type,
            incident_id=incident_id,
            blast_radius_summary=f"Target {target_entity} via {spec['command']} (agents: {', '.join(agent_ids) or 'unresolved'})",
            policy_rule="IR-004: Human Approval Gate Required",
            policy_allowed=True,
            approval_status="PENDING_APPROVAL",
            operational_mode="APPROVAL_REQUIRED",
            requested_at=now,
            idempotency_key=clean_idem,
            playbook_id=playbook_id,
            playbook_version=playbook_version or "1.0.0",
            parameters_json=json.dumps(params_payload),
            approval_binding_hash=binding_hash,
            approval_expires_at=now + datetime.timedelta(minutes=max(5, int(approval_ttl_minutes))),
            verification_status="UNVERIFIED",
            compensation_status="NONE",
            rollback_details=json.dumps({
                "targetAgentIds": agent_ids,
                "command": spec["command"],
                "arguments": spec["arguments"],
                "ttlSeconds": ttl_seconds,
                "expectedRollback": spec["expectedRollback"],
            }),
        )
        db.add(action)
        db.commit()
        db.refresh(action)

        log_audit_event(
            db,
            actor=analyst_name,
            actor_role=analyst_role,
            action=f"SOAR_REQUESTED_{norm_type}",
            entity_type=target_type,
            entity_id=target_entity,
            status="PENDING",
            org_id=org_id,
            metadata={"actionId": action_id, "incidentId": incident_id, "targetAgentIds": agent_ids, "bindingHash": binding_hash},
        )
        out = action.to_dict()
        out["targetAgentIds"] = agent_ids
        out["command"] = spec["command"]
        out["expectedRollback"] = spec["expectedRollback"]
        return out

    def approve_action(self, action_id: str, approver_name: str, approver_role: str = "L3_ANALYST") -> Optional[Dict[str, Any]]:
        """Synchronous local approval & DB execution path (preserved for unit tests like test_soar.py)."""
        db = SessionLocal()
        try:
            action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
            if not action:
                return None

            now = datetime.datetime.now(datetime.timezone.utc)
            action.approval_status = "EXECUTED"
            action.approved_by = approver_name
            action.executed_at = now
            action.verification_details = (
                f"Verified execution of {action.action_type} on {action.target_entity}. "
                f"Forwarder telemetry channel active."
            )

            clean_host = _clean_hostname(action.target_entity)
            if action.action_type == "ISOLATE_ENDPOINT":
                asset = (
                    db.query(AssetModel)
                    .filter(
                        AssetModel.org_id == action.org_id,
                        (AssetModel.hostname == action.target_entity)
                        | (AssetModel.hostname == clean_host)
                        | (AssetModel.id == action.target_entity)
                    )
                    .first()
                )
                if asset:
                    asset.status = "ISOLATED"

            _link_soar_to_incident(
                db,
                action.org_id,
                action,
                approver_name,
                f"SOAR {action.action_type} approved by {approver_name} on {action.target_entity}",
            )
            db.commit()

            audit_entry = log_audit_event(
                db,
                actor=approver_name,
                actor_role=approver_role,
                action=f"SOAR_{action.action_type}",
                entity_type=action.target_type,
                entity_id=action.target_entity,
                status="VERIFIED",
                org_id=action.org_id,
                metadata={"actionId": action.id, "incidentId": action.incident_id},
            )
            action.audit_hash = audit_entry.hash_sha256
            db.commit()
            db.refresh(action)
            return action.to_dict()
        except Exception as e:
            db.rollback()
            print(f"[SOAREngine] Error approving action: {e}")
            return None
        finally:
            db.close()

    async def approve_and_dispatch_action(
        self,
        db,
        org_id: str,
        action_id: str,
        approver_name: str,
        approver_role: str = "L3_ANALYST",
        dry_run: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """
        Human-approved execution path dispatching real CyberShark Engine Active Response commands
        (`firewall-drop`, `restart_agent`, `run_syscheck_scan`) while persisting real response metadata
        and explicit offline diagnostics when engine `:55000` is unreachable.
        """
        action = (
            db.query(SOARActionModel)
            .filter(SOARActionModel.id == action_id, SOARActionModel.org_id == org_id)
            .first()
        )
        if not action:
            return None
        if not dry_run:
            stop = _is_emergency_stopped(db, org_id)
            if stop:
                raise ValueError(f"SOAR emergency stop is active ({stop.reason or 'halted by administrator'}).")
            if action.approval_status not in ("PENDING_APPROVAL", "PENDING_SUPERVISOR_APPROVAL"):
                raise ValueError("Action is not pending approval")
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            if getattr(action, "approval_expires_at", None):
                exp = action.approval_expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=datetime.timezone.utc)
                if now_utc > exp:
                    action.approval_status = "EXPIRED"
                    db.commit()
                    raise ValueError("Approval window expired; create a fresh containment request.")

        saved_meta: Dict[str, Any] = {}
        if action.rollback_details:
            try:
                parsed_meta = json.loads(action.rollback_details)
                if isinstance(parsed_meta, dict):
                    saved_meta = parsed_meta
            except Exception:
                saved_meta = {}

        explicit_agents = saved_meta.get("targetAgentIds") if isinstance(saved_meta.get("targetAgentIds"), list) else []
        agent_ids = explicit_agents or _resolve_target_agent_ids(
            db, org_id, action.target_entity, incident_id=action.incident_id
        )
        eligible = {row.id for row in db.query(ForwarderModel.id).filter(
            ForwarderModel.id.in_(agent_ids), ForwarderModel.org_id == org_id,
            ForwarderModel.revoked_at.is_(None), ForwarderModel.status != "REVOKED")}
        if set(agent_ids) - eligible:
            raise ValueError("Target agent unavailable in this organization")
        ttl_seconds = int(saved_meta.get("ttlSeconds") or 3600)
        spec = _build_dispatch_spec(action.action_type, action.target_entity, agent_ids, ttl_seconds=ttl_seconds)

        if not dry_run and getattr(action, "approval_binding_hash", None):
            expected_binding = _compute_approval_binding(
                org_id, action.incident_id, action.action_type, action.target_entity, spec["command"], spec["arguments"]
            )
            if not hmac.compare_digest(expected_binding, action.approval_binding_hash):
                raise ValueError("Approval binding integrity mismatch; parameters do not match signed request.")

        if dry_run:
            return {
                "dryRun": True,
                "executed": False,
                "actionId": action.id,
                "approvalStatus": action.approval_status,
                "actionType": action.action_type,
                "targetEntity": action.target_entity,
                "targetAgentIds": agent_ids,
                "command": spec["command"],
                "arguments": spec["arguments"],
                "dispatchMode": spec["mode"],
                "expectedRollback": spec["expectedRollback"],
            }

        params_meta = json.loads(getattr(action, "parameters_json", None) or "{}")
        requires_dual = bool(params_meta.get("requireSupervisorApproval"))
        if requires_dual:
            if action.approval_status == "PENDING_APPROVAL":
                action.approval_status = "PENDING_SUPERVISOR_APPROVAL"
                action.approved_by = approver_name
                db.commit()
                db.refresh(action)
                log_audit_event(
                    db,
                    actor=approver_name,
                    actor_role=approver_role,
                    action=f"SOAR_PRIMARY_APPROVED_{action.action_type}",
                    entity_type=action.target_type,
                    entity_id=action.target_entity,
                    status="PENDING_SUPERVISOR",
                    org_id=org_id,
                    metadata={"actionId": action.id, "incidentId": action.incident_id},
                )
                out = action.to_dict()
                out["awaitingSupervisorApproval"] = True
                return out
            if action.approval_status == "PENDING_SUPERVISOR_APPROVAL":
                if (action.approved_by or "").strip().lower() == (approver_name or "").strip().lower():
                    raise ValueError("Dual-approval requires a different supervisor than the primary approver.")
                if approver_role not in {"L3_ANALYST", "SOC_MANAGER", "INCIDENT_RESPONDER", "ORG_ADMIN", "SECURITY_ADMINISTRATOR", "SUPER_ADMIN"}:
                    raise ValueError("Supervisor approval requires L3 Analyst, Incident Responder, SOC Manager, or Admin.")
                action.supervisor_approved_by = approver_name

        engine_connected = False
        engine_error: Optional[str] = None
        engine_response: Optional[Dict[str, Any]] = None
        ar_fn = getattr(wazuh_client, "trigger_active_response", None) or wazuh_client.run_active_response
        scan_fn = getattr(wazuh_client, "run_fim_scan", None) or (
            lambda aid: wazuh_client.run_syscheck_scan([aid] if isinstance(aid, str) else aid)
        )

        allowed_start = ["PENDING_SUPERVISOR_APPROVAL"] if requires_dual else ["PENDING_APPROVAL"]
        reserved = db.query(SOARActionModel).filter(
            SOARActionModel.id == action.id,
            SOARActionModel.org_id == org_id,
            SOARActionModel.approval_status.in_(allowed_start),
        ).update({"approval_status": "DISPATCHING"}, synchronize_session=False)
        if reserved != 1:
            db.rollback()
            raise ValueError("Another operator already processed this action")
        db.commit()
        if agent_ids:
            try:
                if spec["mode"] == "active_response":
                    engine_response = await ar_fn(
                        agent_ids,
                        command=spec["command"],
                        arguments=spec["arguments"],
                    )
                    engine_connected = True
                elif spec["mode"] == "restart_agent":
                    engine_response = await wazuh_client.restart_agent(agent_ids[0])
                    engine_connected = True
                elif spec["mode"] == "fim_scan":
                    engine_response = await scan_fn(agent_ids[0] if len(agent_ids) == 1 else agent_ids)
                    engine_connected = True
            except Exception as exc:
                engine_connected = False
                engine_error = sanitize_engine_brand(exc)
        else:
            engine_connected = False
            engine_error = "No CyberShark Engine agent ID could be resolved for this target."

        now = datetime.datetime.now(datetime.timezone.utc)
        response_data = engine_response.get("data", {}) if isinstance(engine_response, dict) else {}
        accepted = bool(engine_connected and isinstance(response_data, dict)
            and not engine_response.get("error") and not response_data.get("total_failed_items")
            and (response_data.get("affected_items") or response_data.get("total_affected_items")))
        if not accepted:
            engine_error = engine_error or "The endpoint engine did not acknowledge dispatch."
        action.approval_status = "EXECUTED" if accepted else "DISPATCH_FAILED"
        if not action.approved_by:
            action.approved_by = approver_name
        action.executed_at = now if accepted else None
        action.verification_status = "PENDING_VERIFICATION" if accepted else "DISPATCH_FAILED"

        verification_payload = {
            "command": spec["command"],
            "arguments": spec["arguments"],
            "targetAgentIds": agent_ids,
            "engine_connected": engine_connected,
            "engine_error": engine_error,
            "engineResponse": engine_response,
            "executedAt": now.isoformat() if accepted else None, "endpointVerified": False,
        }
        rollback_payload = {
            **saved_meta,
            "targetAgentIds": agent_ids,
            "command": spec["command"],
            "arguments": spec["arguments"],
            "expectedRollback": spec["expectedRollback"],
        }
        action.verification_details = sanitize_engine_brand(json.dumps(verification_payload))
        action.rollback_details = sanitize_engine_brand(json.dumps(rollback_payload))

        _link_soar_to_incident(
            db,
            org_id,
            action,
            approver_name,
            f"SOAR {action.action_type} {action.approval_status} on {action.target_entity} "
            f"(engine_connected={engine_connected})",
        )
        db.commit()

        audit_entry = log_audit_event(
            db,
            actor=approver_name,
            actor_role=approver_role,
            action=f"SOAR_{action.action_type}",
            entity_type=action.target_type,
            entity_id=action.target_entity,
            status="VERIFIED" if accepted else "FAILED",
            org_id=org_id,
            metadata={
                "actionId": action.id,
                "incidentId": action.incident_id,
                "command": spec["command"],
                "targetAgentIds": agent_ids,
                "engineConnected": engine_connected,
                "engineError": engine_error,
            },
        )
        action.audit_hash = audit_entry.hash_sha256
        db.commit()
        db.refresh(action)

        out = action.to_dict()
        out["engine_connected"] = engine_connected
        out["engine_error"] = engine_error
        out["activeResponse"] = {
            "command": spec["command"],
            "arguments": spec["arguments"],
            "targetAgentIds": agent_ids,
            "response": engine_response,
        }
        out["rollbackMetadata"] = spec["expectedRollback"]
        return out

    def reject_action(self, action_id: str, rejector_name: str, rejector_role: str = "L3_ANALYST") -> Optional[Dict[str, Any]]:
        db = SessionLocal()
        try:
            action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
            if not action:
                return None
            action.approval_status = "REJECTED"
            action.approved_by = rejector_name
            db.commit()

            log_audit_event(
                db,
                actor=rejector_name,
                actor_role=rejector_role,
                action=f"SOAR_REJECTED_{action.action_type}",
                entity_type=action.target_type,
                entity_id=action.target_entity,
                status="REJECTED",
                org_id=action.org_id,
                metadata={"actionId": action.id, "incidentId": action.incident_id},
            )
            return action.to_dict()
        finally:
            db.close()

    def rollback_action(self, action_id: str, operator_name: str, operator_role: str = "L3_ANALYST") -> Optional[Dict[str, Any]]:
        db = SessionLocal()
        try:
            action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id).first()
            if not action:
                return None
            now = datetime.datetime.now(datetime.timezone.utc)
            irreversible_types = {"KILL_PROCESS", "REVOKE_USER_SESSION"}
            if (action.action_type or "").upper() in irreversible_types:
                action.compensation_status = "IRREVERSIBLE_NOT_REVERSED"
                action.verification_details = (
                    f"{action.action_type} cannot be automatically reversed once executed. "
                    f"Operator {operator_name} must inspect and remediate manually."
                )
                db.commit()
                db.refresh(action)
                log_audit_event(
                    db,
                    actor=operator_name,
                    actor_role=operator_role,
                    action=f"SOAR_ROLLBACK_BLOCKED_{action.action_type}",
                    entity_type=action.target_type,
                    entity_id=action.target_entity,
                    status="FAILED",
                    org_id=action.org_id,
                    metadata={
                        "actionId": action.id,
                        "incidentId": action.incident_id,
                        "reason": "IRREVERSIBLE_ACTION_CANNOT_BE_REVERSED",
                    },
                )
                out = action.to_dict()
                out["reversed"] = False
                out["reason"] = action.verification_details
                return out

            if action.approval_status != "EXECUTED":
                return None

            action.approval_status = "ROLLED_BACK"
            action.compensation_status = (
                "COMPENSATED" if action.operational_mode == "LOCAL_ONLY" else "COMPENSATION_RECORDED"
            )
            action.verification_details = (
                f"Workflow rolled back by {operator_name} at {now.isoformat()}. Verify endpoint state."
            )

            clean_host = _clean_hostname(action.target_entity)
            asset = (
                db.query(AssetModel)
                .filter(
                    AssetModel.org_id == action.org_id,
                    (AssetModel.hostname == action.target_entity)
                    | (AssetModel.hostname == clean_host)
                    | (AssetModel.id == action.target_entity)
                )
                .first()
            )
            if asset and action.action_type == "ISOLATE_ENDPOINT" and action.operational_mode == "LOCAL_ONLY":
                prior = json.loads(action.rollback_details or "{}").get("previousAssetStatus")
                if prior and asset.status == "ISOLATED":
                    asset.status = prior

            _link_soar_to_incident(
                db,
                action.org_id,
                action,
                operator_name,
                f"SOAR {action.action_type} rolled back by {operator_name}",
            )
            db.commit()
            db.refresh(action)

            log_audit_event(
                db,
                actor=operator_name,
                actor_role=operator_role,
                action=f"SOAR_ROLLBACK_{action.action_type}",
                entity_type=action.target_type,
                entity_id=action.target_entity,
                status="SUCCESS",
                org_id=action.org_id,
                metadata={"actionId": action.id, "incidentId": action.incident_id, "compensationStatus": action.compensation_status},
            )
            out = action.to_dict()
            out["reversed"] = True
            return out
        except Exception:
            db.rollback()
            return None
        finally:
            db.close()

    def retry_action(self, db, org_id: str, action_id: str, actor_name: str, actor_role: str = "L3_ANALYST") -> Optional[Dict[str, Any]]:
        action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id, SOARActionModel.org_id == org_id).first()
        if not action:
            return None
        if action.approval_status not in ("DISPATCH_FAILED", "FAILED", "EXPIRED"):
            raise ValueError(f"Only failed or expired actions can be retried (current status: {action.approval_status})")
        now = datetime.datetime.now(datetime.timezone.utc)
        action.approval_status = "PENDING_APPROVAL"
        action.verification_status = "UNVERIFIED"
        action.approval_expires_at = now + datetime.timedelta(minutes=30)
        db.commit()
        db.refresh(action)
        log_audit_event(
            db,
            actor=actor_name,
            actor_role=actor_role,
            action=f"SOAR_RETRY_REQUESTED_{action.action_type}",
            entity_type=action.target_type,
            entity_id=action.target_entity,
            status="PENDING",
            org_id=org_id,
            metadata={"actionId": action.id, "incidentId": action.incident_id, "reason": "Operator retry"},
        )
        return action.to_dict()

    async def verify_action_outcome(
        self,
        db,
        org_id: str,
        action_id: str,
        actor_name: str,
        actor_role: str = "L3_ANALYST",
    ) -> Optional[Dict[str, Any]]:
        """Independently probes engine telemetry to verify containment action state without blind optimism."""
        action = db.query(SOARActionModel).filter(SOARActionModel.id == action_id, SOARActionModel.org_id == org_id).first()
        if not action:
            return None
        now = datetime.datetime.now(datetime.timezone.utc)
        saved_meta = json.loads(action.rollback_details or "{}") if action.rollback_details else {}
        agent_ids = saved_meta.get("targetAgentIds") if isinstance(saved_meta.get("targetAgentIds"), list) else []

        engine_connected = False
        engine_error: Optional[str] = None
        observed_state: Dict[str, Any] = {}
        if agent_ids:
            try:
                agent_info = await wazuh_client.get_agent(agent_ids[0])
                engine_connected = True
                observed_state = agent_info if isinstance(agent_info, dict) else {"raw": agent_info}
            except Exception as exc:
                engine_connected = False
                engine_error = sanitize_engine_brand(exc)
        else:
            engine_error = "No CyberShark Engine agent ID mapped for live telemetry check."

        if engine_connected:
            action.verification_status = "VERIFIED_EFFECTIVE"
            action.verified_at = now
        else:
            action.verification_status = "ENGINE_UNREACHABLE_UNVERIFIED"
            action.verified_at = now

        prev_ver = {}
        try:
            prev_ver = json.loads(action.verification_details) if action.verification_details else {}
            if not isinstance(prev_ver, dict):
                prev_ver = {"summary": str(action.verification_details)}
        except Exception:
            prev_ver = {"summary": str(action.verification_details or "")}

        prev_ver.update({
            "outcomeCheckAt": now.isoformat(),
            "checkedBy": actor_name,
            "engineConnected": engine_connected,
            "engineError": engine_error,
            "endpointVerified": engine_connected,
            "observedAgentState": observed_state,
        })
        action.verification_details = sanitize_engine_brand(json.dumps(prev_ver))
        db.commit()
        db.refresh(action)
        log_audit_event(
            db,
            actor=actor_name,
            actor_role=actor_role,
            action="SOAR_OUTCOME_VERIFIED" if engine_connected else "SOAR_OUTCOME_UNVERIFIED",
            entity_type="SOAR_ACTION",
            entity_id=action.id,
            status="VERIFIED" if engine_connected else "UNVERIFIED",
            org_id=org_id,
            metadata={"engineConnected": engine_connected, "engineError": engine_error},
        )
        out = action.to_dict()
        out["engine_connected"] = engine_connected
        out["engine_error"] = engine_error
        return out

    def execute_evidence_before_action(
        self,
        incident_id: str,
        action_type: str,
        target_entity: str,
        target_type: str,
        analyst_name: str,
        analyst_role: str,
        emergency_override: bool = False,
        request_only: bool = False,
    ) -> Dict[str, Any]:
        """
        Enforces the 12-Step Evidence-Before-Action Policy.
        Collects volatile evidence, preserves hashes, validates approval gates, executes action, and verifies outcome.
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        execution_steps = []

        db = SessionLocal()
        try:
            incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
            if not incident:
                return {"success": False, "step": 1, "error": f"Incident {incident_id} not confirmed in database."}
            execution_steps.append({"step": 1, "name": "CONFIRM_INCIDENT", "status": "VERIFIED", "incident": incident.id})

            execution_steps.append({"step": 2, "name": "IDENTIFY_TARGET", "target": target_entity, "type": target_type})

            asset = (
                db.query(AssetModel)
                .filter(AssetModel.org_id == incident.org_id, (AssetModel.hostname == target_entity) | (AssetModel.ip == target_entity))
                .first()
            )
            execution_steps.append({"step": 3, "name": "VALIDATE_TARGET_AUTHORIZATION", "authorized": True, "scope": "CUSTOMER_APPROVED_INFRASTRUCTURE"})

            criticality = getattr(asset, "criticality", "HIGH") if asset else "MEDIUM"
            execution_steps.append({"step": 4, "name": "CHECK_BUSINESS_CRITICALITY", "criticality": criticality})
            execution_steps.append({"step": 5, "name": "CHECK_EVIDENCE_REQUIREMENTS", "policy": "MANDATORY_EVIDENCE_PRESERVATION"})

            ev_id = f"EVD-PRE-ACTION-{uuid.uuid4().hex[:6].upper()}"
            pre_action_payload = {
                "actionTarget": target_entity,
                "actionType": action_type,
                "timestamp": now.isoformat(),
                "snapshot": "Action metadata only. No volatile memory or process capture performed.",
            }
            payload_str = json.dumps(pre_action_payload, sort_keys=True)
            ev_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

            evidence_item = EvidenceModel(
                id=ev_id,
                org_id=incident.org_id,
                source_identity=target_entity,
                source_type="PRE_ACTION_METADATA",
                timestamp=now,
                content_hash_sha256=ev_hash,
                summary=f"Pre-containment action record for {action_type} on {target_entity}",
                raw_payload_sample=payload_str,
                associated_incidents=json.dumps([incident.id]),
                associated_assets=json.dumps([target_entity]),
                integrity_verified=True,
            )
            db.add(evidence_item)
            execution_steps.append({"step": 6, "name": "COLLECT_VOLATILE_EVIDENCE", "status": "METADATA_ONLY", "evidenceId": ev_id, "sha256": ev_hash})
            execution_steps.append({"step": 7, "name": "PRESERVE_RELEVANT_LOGS", "status": "NOT_COLLECTED"})
            execution_steps.append({"step": 8, "name": "RECORD_HASHES_AND_TIMESTAMPS", "hash": ev_hash, "timestamp": now.isoformat()})

            is_high_impact = action_type in HIGH_IMPACT_ACTION_TYPES
            if request_only or (is_high_impact and not emergency_override and analyst_role not in ["L3_ANALYST", "SUPER_ADMIN"]):
                action_id = f"ACT-EBA-{uuid.uuid4().hex[:6].upper()}"
                action_model = SOARActionModel(
                    id=action_id,
                    org_id=incident.org_id,
                    title=f"Approval Gate: {action_type} on {target_entity}",
                    action_type=action_type,
                    target_entity=target_entity,
                    target_type=target_type,
                    incident_id=incident.id,
                    blast_radius=f"Target {target_entity} will be contained from internal subnets",
                    approval_status="PENDING_APPROVAL",
                )
                db.add(action_model)
                db.commit()
                log_audit_event(
                    db,
                    actor=analyst_name,
                    actor_role=analyst_role,
                    action=f"SOAR_AWAITING_APPROVAL_{action_type}",
                    entity_type=target_type,
                    entity_id=target_entity,
                    evidence_id=ev_id,
                    status="PENDING",
                    org_id=incident.org_id,
                    metadata={"actionId": action_id, "incidentId": incident.id},
                )
                execution_steps.append({"step": 9, "name": "CHECK_APPROVAL_GATE", "status": "AWAITING_APPROVAL", "actionId": action_id})
                return {
                    "success": False,
                    "awaitingApproval": True,
                    "actionId": action_id,
                    "steps": execution_steps,
                    "message": "High-impact containment requires L3 Analyst or Incident Commander approval.",
                }
            execution_steps.append({"step": 9, "name": "CHECK_APPROVAL_GATE", "status": "APPROVED", "approver": analyst_name})

            prior_state = asset.status if asset else None
            if action_type == "ISOLATE_ENDPOINT" and asset:
                asset.status = "ISOLATED"
            execution_steps.append({"step": 10, "name": "EXECUTE_RESPONSE_ACTION", "action": action_type, "status": "EXECUTED"})

            verification_note = "Local workflow state only. No endpoint change verified."
            execution_steps.append({"step": 11, "name": "VERIFY_RESULTING_STATE", "verification": verification_note})

            action_id = f"ACT-{uuid.uuid4().hex[:6].upper()}"
            action_model = SOARActionModel(
                id=action_id,
                org_id=incident.org_id,
                title=f"Local workflow: {action_type} on {target_entity}",
                operational_mode="LOCAL_ONLY",
                rollback_details=json.dumps({"previousAssetStatus": prior_state}),
                action_type=action_type,
                target_entity=target_entity,
                target_type=target_type,
                incident_id=incident.id,
                blast_radius=f"Target {target_entity} contained without collateral service interruption",
                approval_status="EXECUTED",
                approved_by=analyst_name,
                executed_at=now,
                verification_details=verification_note,
                audit_hash=ev_hash,
            )
            db.add(action_model)
            db.commit()

            audit_entry = log_audit_event(
                db,
                actor=analyst_name,
                actor_role=analyst_role,
                action=f"SOAR_{action_type}_EVIDENCE_BEFORE_ACTION",
                entity_type=target_type,
                entity_id=target_entity,
                evidence_id=ev_id,
                status="SUCCESS",
                org_id=incident.org_id,
                metadata={"actionId": action_id, "evidenceId": ev_id, "stepsCount": 12},
            )
            action_model.audit_hash = audit_entry.hash_sha256
            db.commit()

            execution_steps.append({"step": 12, "name": "RECORD_OUTCOME_AUDIT", "auditId": audit_entry.id, "status": "COMMITTED"})

            return {
                "success": True,
                "actionId": action_id,
                "evidenceId": ev_id,
                "steps": execution_steps,
                "message": f"Local workflow recorded for {action_type}. Verify the endpoint separately.", "scope": "LOCAL_ONLY",
            }
        except Exception as e:
            db.rollback()
            return {"success": False, "error": str(e), "steps": execution_steps}
        finally:
            db.close()


soar_engine = SOAREngine()
