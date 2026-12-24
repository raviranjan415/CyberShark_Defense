"""
CyberShark Defense AI — End-to-End Acceptance Test Suite
Verifies the 4 mandatory enterprise DFIR, SOAR, Evidence Intelligence, and Incident Response Workflows:

Workflow A: End-to-End Forensic Investigation Lifecycle (14 Steps)
Workflow B: Multi-Tier Analyst Escalation & Triage (12 Steps)
Workflow C: Policy-Governed SOAR with 12-Step Evidence-Before-Action
Workflow D: Edge-Case, Tamper-Detection, and Resilience Scenarios
"""

import datetime
import json
import time
import uuid
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.database.session import SessionLocal, Base, engine
from backend.database.models import (
    UserModel,
    AssetModel,
    IncidentModel,
    EvidenceModel,
    AlertModel,
    SOARActionModel,
    AuditEntryModel,
    ForensicJobModel,
    ForensicReportModel,
    MITRETechniqueModel,
    MITREMappingModel,
    EvidenceGraphNodeModel,
    EvidenceGraphEdgeModel,
    EscalationRecordModel,
    ChainOfCustodyEntryModel,
)

client = TestClient(app)

@pytest.fixture(scope="module")
def admin_token():
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cybershark.defense", "password": "@Lpucap1970"},
    )
    assert resp.status_code == 200, f"Admin login failed: {resp.text}"
    return resp.json()["accessToken"]

@pytest.fixture(scope="module")
def l3_token():
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "marcus.chen@cybershark.defense", "password": "@Lpucap1970"},
    )
    assert resp.status_code == 200, f"L3 login failed: {resp.text}"
    return resp.json()["accessToken"]

@pytest.fixture(scope="module")
def l2_token():
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "elena.rostova@cybershark.defense", "password": "@Lpucap1970"},
    )
    assert resp.status_code == 200, f"L2 login failed: {resp.text}"
    return resp.json()["accessToken"]

@pytest.fixture(scope="module")
def l1_token():
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "devon.miles@cybershark.defense", "password": "@Lpucap1970"},
    )
    assert resp.status_code == 200, f"L1 login failed: {resp.text}"
    return resp.json()["accessToken"]


# ==============================================================================
# WORKFLOW A: END-TO-END FORENSIC INVESTIGATION LIFECYCLE (14 STEPS)
# ==============================================================================
def test_workflow_a_forensic_investigation_lifecycle(l2_token, l3_token):
    headers_l2 = {"Authorization": f"Bearer {l2_token}"}
    headers_l3 = {"Authorization": f"Bearer {l3_token}"}

    # Step 1: Create incident INC-FORENSIC-001
    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers_l2,
        json={
            "title": "Suspected Cobalt Strike Beacon on Finance Workstation",
            "severity": "CRITICAL",
            "priority": "P1",
            "businessImpact": "HIGH",
            "summary": "Suspicious rundll32.exe process spawned from MS Word macro beaconing to untrusted IP.",
            "affectedAssetIds": ["DESKTOP-001"],
            "attackerIps": ["198.51.100.24"],
            "mitreTechniques": ["T1059.001", "T1071.001"],
        },
    )
    assert inc_resp.status_code == 200, f"Incident creation failed: {inc_resp.text}"
    incident_id = inc_resp.json()["id"]

    # Step 2: Ensure L2 analyst assignment & triage stage transition
    trans_resp = client.post(
        f"/api/v1/incidents/{incident_id}/transition-stage",
        headers=headers_l2,
        json={"newStage": "TRIAGE", "notes": "Initial triage commenced by L2 analyst."},
    )
    assert trans_resp.status_code == 200
    assert trans_resp.json()["lifecyclePhase"] == "TRIAGE"

    # Move to INVESTIGATION stage
    trans_inv = client.post(
        f"/api/v1/incidents/{incident_id}/transition-stage",
        headers=headers_l2,
        json={"newStage": "INVESTIGATION", "notes": "Moving to in-depth forensic investigation."},
    )
    assert trans_inv.status_code == 200
    assert trans_inv.json()["lifecyclePhase"] == "INVESTIGATION"

    # Step 3: Verify registered forensic adapters discovery
    adapters_resp = client.get("/api/v1/dfir/adapters", headers=headers_l2)
    assert adapters_resp.status_code == 200
    adapters = adapters_resp.json()
    assert len(adapters) >= 6
    adapter_ids = [a["adapterId"] for a in adapters]
    assert "CYBERSHARK_ENDPOINT_COLLECTOR" in adapter_ids
    assert "CYBERSHARK_MEMORY_ANALYZER" in adapter_ids
    assert "CYBERSHARK_DISK_ANALYZER" in adapter_ids
    assert "CYBERSHARK_NETWORK_ANALYZER" in adapter_ids
    assert "CYBERSHARK_MALWARE_ANALYZER" in adapter_ids
    assert "CYBERSHARK_TIMELINE_RECONSTRUCTOR" in adapter_ids

    # Step 4: Submit live endpoint forensic collection job
    job_submit_resp = client.post(
        "/api/v1/dfir/jobs",
        headers=headers_l2,
        json={
            "moduleType": "ENDPOINT_COLLECTION",
            "toolAdapter": "CYBERSHARK_ENDPOINT_COLLECTOR",
            "caseId": incident_id,
            "endpointId": "DESKTOP-001",
            "parameters": {"collection_scope": ["RUNNING_PROCESSES", "NETWORK_CONNECTIONS", "LOGGED_IN_USERS"]},
        },
    )
    assert job_submit_resp.status_code == 200, f"Job submission failed: {job_submit_resp.text}"
    job_data = job_submit_resp.json()
    job_id = job_data["id"]
    assert job_data["status"] in ["QUEUED", "PENDING", "IN_PROGRESS", "COMPLETED", "RUNNING"]

    # Step 5: Wait for asynchronous background job completion (poll up to 5s)
    for _ in range(20):
        time.sleep(0.2)
        poll_resp = client.get(f"/api/v1/dfir/jobs/{job_id}", headers=headers_l2)
        assert poll_resp.status_code == 200
        poll_data = poll_resp.json()
        if poll_data["status"] == "COMPLETED":
            break
    assert poll_data["status"] == "COMPLETED"
    assert poll_data["progressPercent"] == 100
    assert len(poll_data["extractedEvidenceIds"]) > 0

    evidence_id = poll_data["extractedEvidenceIds"][0]

    # Step 6: Verify evidence registration & cryptographic SHA-256 hash
    ev_resp = client.get(f"/api/v1/evidence/{evidence_id}", headers=headers_l2)
    assert ev_resp.status_code == 200
    ev_data = ev_resp.json()
    assert ev_data["contentHash"]
    assert ev_data["integrityStatus"] == "VERIFIED"

    # Verify tamper check via POST /api/v1/evidence/{id}/verify-integrity
    verify_resp = client.post(
        f"/api/v1/evidence/{evidence_id}/verify-integrity",
        headers=headers_l2,
        json={},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["isIntegrityIntact"] is True
    assert verify_resp.json()["status"] == "TAMPER_CHECK_PASSED"

    # Step 7: Create a non-destructive working copy of evidence for analysis
    copy_resp = client.post(
        f"/api/v1/evidence/{evidence_id}/working-copy",
        headers=headers_l2,
        json={"objective": "String deobfuscation and memory artifact extraction"},
    )
    assert copy_resp.status_code == 200
    wc_data = copy_resp.json()
    assert wc_data["isOriginal"] is False
    assert wc_data["parentEvidenceId"] == evidence_id
    assert wc_data["contentHash"] == ev_data["contentHash"]

    # Step 8: Apply Legal Hold to the original forensic evidence
    hold_resp = client.post(
        f"/api/v1/evidence/{evidence_id}/legal-hold",
        headers=headers_l3,
        json={"enabled": True, "reason": "Regulatory litigation hold pursuant to SEC cybersecurity disclosure rules."},
    )
    assert hold_resp.status_code == 200
    assert hold_resp.json()["legalHold"] is True

    # Step 9: Reconstruct forensic timeline
    timeline_submit = client.post(
        "/api/v1/dfir/jobs",
        headers=headers_l2,
        json={
            "moduleType": "TIMELINE_RECONSTRUCTION",
            "toolAdapter": "CYBERSHARK_TIMELINE_RECONSTRUCTOR",
            "caseId": incident_id,
            "endpointId": "DESKTOP-001",
            "parameters": {"evidence_id": evidence_id},
        },
    )
    assert timeline_submit.status_code == 200
    tl_job_id = timeline_submit.json()["id"]

    for _ in range(20):
        time.sleep(0.2)
        tl_poll = client.get(f"/api/v1/dfir/jobs/{tl_job_id}", headers=headers_l2)
        if tl_poll.json()["status"] == "COMPLETED":
            break
    assert tl_poll.json()["status"] == "COMPLETED"

    # Step 10: Map findings to MITRE ATT&CK Enterprise v15.1
    map_resp = client.post(
        "/api/v1/mitre/map",
        headers=headers_l2,
        json={
            "incidentId": incident_id,
            "techniqueId": "T1059.001",
            "evidenceId": evidence_id,
            "confidenceScore": 95.0,
            "findingDescription": "Encrypted PowerShell command executed via rundll32.exe spawning net.exe.",
            "detectionContext": {"process": "rundll32.exe", "child": "powershell.exe"},
        },
    )
    assert map_resp.status_code == 200
    assert map_resp.json()["techniqueId"] == "T1059.001"

    # Verify MITRE Coverage report
    coverage_resp = client.get("/api/v1/mitre/coverage", headers=headers_l2)
    assert coverage_resp.status_code == 200
    cov = coverage_resp.json()
    assert cov["totalCatalogTechniques"] > 0
    assert "coveragePercentage" in cov

    # Step 11: Add nodes and relationships to Evidence Graph
    node_resp = client.post(
        "/api/v1/dfir/graph/nodes",
        headers=headers_l2,
        json={
            "incidentId": incident_id,
            "entityType": "PROCESS",
            "entityValue": "rundll32.exe:4812",
            "label": "rundll32.exe (PID 4812)",
            "evidenceId": evidence_id,
            "confidenceScore": 95.0,
        },
    )
    assert node_resp.status_code == 200

    # Step 12: Retrieve case evidence graph
    graph_resp = client.get(f"/api/v1/evidence/graph?caseId={incident_id}", headers=headers_l2)
    assert graph_resp.status_code == 200
    graph_data = graph_resp.json()
    assert "nodes" in graph_data
    assert "links" in graph_data

    # Step 13: Generate Comprehensive 22-Section Forensic Report
    report_resp = client.post(
        "/api/v1/dfir/reports",
        headers=headers_l2,
        json={
            "caseId": incident_id,
            "investigationObjective": "Determine entry vector, lateral spread, and data exfiltration from DESKTOP-001.",
            "jobId": job_id,
            "analystConclusion": "Cobalt Strike beacon successfully identified and isolated before active lateral movement.",
            "recommendedActions": [
                "Re-image DESKTOP-001 from verified gold image",
                "Reset Active Directory credentials for compromised user account",
                "Deploy YARA rule CS-BEACON-2026 across endpoint fleet",
            ],
        },
    )
    assert report_resp.status_code == 200, f"Report generation failed: {report_resp.text}"
    report_data = report_resp.json()
    report_id = report_data["id"]
    assert report_data["caseId"] == incident_id
    assert "ISO/IEC 27037" in report_data["methodologyStandard"]

    # Step 14: Export Report to Markdown and verify 22 sections & epistemic categorization
    export_resp = client.get(f"/api/v1/dfir/reports/{report_id}/export/markdown", headers=headers_l2)
    assert export_resp.status_code == 200
    md = export_resp.json()["markdown"]
    assert "# CYBERSHARK DEFENSE AI — DIGITAL FORENSIC INVESTIGATION REPORT" in md
    assert "## 1. Executive Summary" in md
    assert "## 7. Acquisition Methodology" in md
    assert "## 11. Extracted Artefacts" in md
    assert "## 12. Analysis Findings" in md
    assert "## 14. Timeline" in md
    assert "## 16. MITRE ATT&CK Mapping" in md
    assert "## 20. Analyst Conclusion" in md
    assert "## 21. Chain of Custody History" in md
    assert "## 22. Appendix" in md

    # Generate court-ready export manifest
    manifest_resp = client.post(
        "/api/v1/evidence/export-manifest",
        headers=headers_l2,
        json={"evidenceIds": [evidence_id, wc_data["id"]]},
    )
    assert manifest_resp.status_code == 200
    manifest = manifest_resp.json()
    assert manifest["evidenceCount"] == 2
    assert "manifestSignatureSha256" in manifest


# ==============================================================================
# WORKFLOW B: MULTI-TIER ANALYST ESCALATION & TRIAGE (12 STEPS)
# ==============================================================================
def test_workflow_b_multi_tier_analyst_escalation(l1_token, l2_token, l3_token):
    headers_l1 = {"Authorization": f"Bearer {l1_token}"}
    headers_l2 = {"Authorization": f"Bearer {l2_token}"}
    headers_l3 = {"Authorization": f"Bearer {l3_token}"}

    # Step 1: Verify strict RBAC blocks L1_ANALYST from direct incident creation (403);
    # authorized L2_ANALYST creates the initial escalated incident before L1 triage escalation.
    l1_denied = client.post(
        "/api/v1/incidents",
        headers=headers_l1,
        json={
            "title": "Unauthorized L1 Direct Incident Creation Probe",
            "severity": "HIGH",
            "priority": "P2",
            "businessImpact": "CRITICAL",
            "summary": "Verify L1 direct creation remains blocked under hardened RBAC.",
            "affectedAssetIds": ["DC-01"],
            "attackerIps": ["203.0.113.88"],
        },
    )
    assert l1_denied.status_code == 403

    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers_l2,
        json={
            "title": "Anomalous Outbound SSH Traffic from Domain Controller",
            "severity": "HIGH",
            "priority": "P2",
            "businessImpact": "CRITICAL",
            "summary": "High volume encrypted SSH tunnel detected from DC-01 towards external VPS.",
            "affectedAssetIds": ["DC-01"],
            "attackerIps": ["203.0.113.88"],
        },
    )
    assert inc_resp.status_code == 200
    incident_id = inc_resp.json()["id"]

    # Step 2: L1 reviews alert and determines forensic memory inspection is required
    # Step 3: L1 triggers escalation to L2_ANALYST with context snapshot
    esc_resp = client.post(
        f"/api/v1/incidents/{incident_id}/escalate",
        headers=headers_l1,
        json={
            "toRole": "L2_ANALYST",
            "reason": "Traffic pattern indicates potential Kerberos ticket extraction and SSH tunneling beyond L1 triage scope.",
            "triggerType": "INSUFFICIENT_EVIDENCE_FOR_L1_RESOLUTION",
            "riskSummary": "Immediate risk of complete Active Directory domain forest compromise.",
            "recommendedNextActions": "Execute volatile memory capture and isolate non-DC replication channels.",
        },
    )
    assert esc_resp.status_code == 200, f"Escalation failed: {esc_resp.text}"
    esc_data = esc_resp.json()
    escalation_id = esc_data["id"]
    assert esc_data["status"] == "PENDING_ACK"
    assert esc_data["toRole"] == "L2_ANALYST"
    assert esc_data["contextSnapshot"]["incidentTitle"] == "Anomalous Outbound SSH Traffic from Domain Controller"

    # Step 4: L2 acknowledges escalation and assumes ownership
    ack_resp = client.post(
        f"/api/v1/incidents/escalations/{escalation_id}/acknowledge",
        headers=headers_l2,
    )
    assert ack_resp.status_code == 200
    ack_data = ack_resp.json()
    assert ack_data["status"] == "ACKNOWLEDGED"

    # Verify incident is now assigned to Elena Rostova (L2)
    inc_after_ack = client.get(f"/api/v1/incidents/{incident_id}", headers=headers_l2).json()
    assert inc_after_ack["assignedAnalyst"] == "Elena Rostova"
    assert inc_after_ack["escalationLevel"] in ["L2", "L2_ANALYST"]

    # Step 5: L2 launches memory analysis job
    mem_job = client.post(
        "/api/v1/dfir/jobs",
        headers=headers_l2,
        json={
            "moduleType": "MEMORY_FORENSICS",
            "toolAdapter": "CYBERSHARK_MEMORY_ANALYZER",
            "caseId": incident_id,
            "endpointId": "DC-01",
            "parameters": {
                "image_path": "C:\\Forensics\\dc01_mem.dmp",
                "image_hash_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                "extract_injected_code": True,
            },
        },
    )
    assert mem_job.status_code == 200
    mem_job_id = mem_job.json()["id"]

    for _ in range(20):
        time.sleep(0.2)
        poll = client.get(f"/api/v1/dfir/jobs/{mem_job_id}", headers=headers_l2)
        if poll.json()["status"] == "COMPLETED":
            break
    assert poll.json()["status"] == "COMPLETED"

    # Step 6: Memory analysis confirms in-memory Mimikatz lsass.exe injection
    # L2 escalates to L3_ANALYST / Incident Commander for enterprise disaster response
    esc3_resp = client.post(
        f"/api/v1/incidents/{incident_id}/escalate",
        headers=headers_l2,
        json={
            "toRole": "L3_ANALYST",
            "reason": "Confirmed LSASS memory injection on Primary Domain Controller. Active Golden Ticket forgery suspected.",
            "triggerType": "HIGH_SEVERITY_CONFIRMED",
            "riskSummary": "Enterprise identity fabric compromised. Requires forest-wide Kerberos KRBTGT password rotation.",
            "recommendedNextActions": "Formulate crisis response team, coordinate Active Directory containment.",
        },
    )
    assert esc3_resp.status_code == 200
    esc3_id = esc3_resp.json()["id"]

    # Step 7: L3 acknowledges escalation
    ack3_resp = client.post(
        f"/api/v1/incidents/escalations/{esc3_id}/acknowledge",
        headers=headers_l3,
    )
    assert ack3_resp.status_code == 200

    # Step 8: L3 transitions lifecycle to CONTAINMENT
    trans_cont = client.post(
        f"/api/v1/incidents/{incident_id}/transition-stage",
        headers=headers_l3,
        json={"newStage": "CONTAINMENT", "notes": "Commencing DC network segmentation."},
    )
    assert trans_cont.status_code == 200
    assert trans_cont.json()["lifecyclePhase"] == "CONTAINMENT"

    # Step 9: L3 transitions to ERADICATION
    trans_erad = client.post(
        f"/api/v1/incidents/{incident_id}/transition-stage",
        headers=headers_l3,
        json={"newStage": "ERADICATION", "notes": "Injected modules purged; KRBTGT key rotation round 1 completed."},
    )
    assert trans_erad.status_code == 200

    # Step 10: Transition to RECOVERY
    trans_rec = client.post(
        f"/api/v1/incidents/{incident_id}/transition-stage",
        headers=headers_l3,
        json={"newStage": "RECOVERY", "notes": "DC-01 integrity verified; replication traffic normal."},
    )
    assert trans_rec.status_code == 200

    # Step 11: Transition to CLOSURE with verified checklist
    trans_close = client.post(
        f"/api/v1/incidents/{incident_id}/transition-stage",
        headers=headers_l3,
        json={
            "newStage": "CLOSURE",
            "notes": "All indicators cleared, monitoring alert thresholds normalized.",
            "closureChecklist": {
                "all_iocs_blocked": True,
                "evidence_chain_verified": True,
                "forensic_report_signed": True,
                "stakeholder_briefed": True,
            },
        },
    )
    assert trans_close.status_code == 200
    assert trans_close.json()["lifecyclePhase"] == "CLOSURE"

    # Step 12: Record Lessons Learned
    lessons_resp = client.post(
        f"/api/v1/incidents/{incident_id}/lessons-learned",
        headers=headers_l3,
        json={"lessonsLearned": "Enforce LSASS RunAsPPL protection via GPO and restrict remote SSH administrative access on all DCs."},
    )
    assert lessons_resp.status_code == 200
    assert "Enforce LSASS RunAsPPL" in lessons_resp.json()["lessonsLearned"]


# ==============================================================================
# WORKFLOW C: AUTONOMOUS SOAR WITH 12-STEP EVIDENCE-BEFORE-ACTION
# ==============================================================================
def test_workflow_c_autonomous_soar_evidence_before_action(mock_accepted_response, l3_token, l1_token):
    headers_l3 = {"Authorization": f"Bearer {l3_token}"}
    headers_l1 = {"Authorization": f"Bearer {l1_token}"}

    # Ensure target asset exists in DB
    db = SessionLocal()
    asset = db.query(AssetModel).filter(AssetModel.hostname == "SRV-FINANCE-01").first()
    if not asset:
        asset = AssetModel(
            id="ASSET-FIN-01",
            org_id="ORG-CYBERSHARK",
            hostname="SRV-FINANCE-01",
            ip="10.0.10.50",
            os="Windows Server 2022",
            type="SERVER",
            location="Primary Datacenter",
            status="ONLINE",
            risk_score=88.0,
            evidence_trust_score=95.0,
        )
        db.add(asset)
        db.commit()
    db.close()

    # Create incident for SOAR containment
    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers_l3,
        json={
            "title": "Active Ransomware Encryption Sweep Detected on SRV-FINANCE-01",
            "severity": "CRITICAL",
            "priority": "P1",
            "businessImpact": "CRITICAL",
            "summary": "Rapid file extension renaming (.locked) observed in shared volumes.",
            "affectedAssetIds": ["SRV-FINANCE-01"],
            "attackerIps": ["185.220.101.5"],
        },
    )
    assert inc_resp.status_code == 200
    incident_id = inc_resp.json()["id"]

    # Step 1: L1 analyst attempts high-impact isolation without approval
    # Policy POL-001 requires L3 approval -> action must enter AWAITING_APPROVAL
    l1_attempt = client.post(
        "/api/v1/soar/evidence-before-action",
        headers=headers_l1,
        json={
            "incidentId": incident_id,
            "actionType": "ISOLATE_ENDPOINT",
            "targetEntity": "SRV-FINANCE-01",
            "targetType": "ENDPOINT",
            "emergencyOverride": False,
        },
    )
    assert l1_attempt.status_code == 200
    res_l1 = l1_attempt.json()
    assert res_l1["awaitingApproval"] is True
    pending_action_id = res_l1["actionId"]

    # Step 2: L3 analyst approves the action request
    approve_resp = client.post(
        f"/api/v1/soar/actions/{pending_action_id}/approve",
        headers=headers_l3,
        json={"approverName": "Marcus Chen"},
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["approvalStatus"] == "EXECUTED"

    # Step 3: Now L3 executes the complete 12-Step Evidence-Before-Action sequence directly
    eba_resp = client.post(
        "/api/v1/soar/evidence-before-action",
        headers=headers_l3,
        json={
            "incidentId": incident_id,
            "actionType": "ISOLATE_ENDPOINT",
            "targetEntity": "SRV-FINANCE-01",
            "targetType": "ENDPOINT",
            "emergencyOverride": False,
        },
    )
    assert eba_resp.status_code == 200, f"EBA failed: {eba_resp.text}"
    eba_data = eba_resp.json()
    assert eba_data["success"] is True
    assert "evidenceId" in eba_data
    assert len(eba_data["steps"]) == 12

    step_names = [s["name"] for s in eba_data["steps"]]
    assert "CONFIRM_INCIDENT" in step_names
    assert "IDENTIFY_TARGET" in step_names
    assert "VALIDATE_TARGET_AUTHORIZATION" in step_names
    assert "CHECK_BUSINESS_CRITICALITY" in step_names
    assert "CHECK_EVIDENCE_REQUIREMENTS" in step_names
    assert "COLLECT_VOLATILE_EVIDENCE" in step_names
    assert "PRESERVE_RELEVANT_LOGS" in step_names
    assert "RECORD_HASHES_AND_TIMESTAMPS" in step_names
    assert "CHECK_APPROVAL_GATE" in step_names
    assert "EXECUTE_RESPONSE_ACTION" in step_names
    assert "VERIFY_RESULTING_STATE" in step_names
    assert "RECORD_OUTCOME_AUDIT" in step_names

    # Step 4: Verify target asset is marked ISOLATED
    db = SessionLocal()
    updated_asset = db.query(AssetModel).filter(AssetModel.hostname == "SRV-FINANCE-01").first()
    assert updated_asset.status == "ISOLATED"
    db.close()

    # Step 5: Test rollback capability
    rollback_resp = client.post(
        f"/api/v1/soar/actions/{eba_data['actionId']}/rollback",
        headers=headers_l3,
        json={"approverName": "Marcus Chen"},
    )
    assert rollback_resp.status_code == 200
    assert rollback_resp.json()["approvalStatus"] == "ROLLED_BACK"

    # Verify asset is restored to ONLINE
    db = SessionLocal()
    restored_asset = db.query(AssetModel).filter(AssetModel.hostname == "SRV-FINANCE-01").first()
    assert restored_asset.status == "ONLINE"
    db.close()


# ==============================================================================
# WORKFLOW D: FAILURE, TAMPER-DETECTION & RESILIENCE SCENARIOS
# ==============================================================================
def test_workflow_d_failure_and_resilience_scenarios(l2_token, l3_token):
    headers_l2 = {"Authorization": f"Bearer {l2_token}"}
    headers_l3 = {"Authorization": f"Bearer {l3_token}"}

    # Scenario 1: Unregistered or invalid adapter rejection
    invalid_adapter_resp = client.post(
        "/api/v1/dfir/jobs",
        headers=headers_l2,
        json={
            "moduleType": "UNKNOWN_MODULE",
            "toolAdapter": "NON_EXISTENT_TOOL_ADAPTER",
            "endpointId": "SRV-01",
        },
    )
    assert invalid_adapter_resp.status_code == 400

    # Scenario 2: Register evidence and verify tamper detection
    reg_resp = client.post(
        "/api/v1/evidence",
        headers=headers_l2,
        json={
            "sourceIdentity": "SRV-FINANCE-01",
            "sourceType": "SECURITY_LOG",
            "summary": "Authentic Windows Security Event Log snapshot",
            "payload": {"EventID": 4624, "User": "Administrator", "LogonType": 10},
        },
    )
    assert reg_resp.status_code == 200
    ev_id = reg_resp.json()["id"]

    # Intentionally pass altered payload to simulate tampering
    tampered_resp = client.post(
        f"/api/v1/evidence/{ev_id}/verify-integrity",
        headers=headers_l2,
        json={"currentPayload": {"EventID": 4624, "User": "MODIFIED_TAMPERED_USER", "LogonType": 10}},
    )
    assert tampered_resp.status_code == 200
    tamper_result = tampered_resp.json()
    assert tamper_result["isIntegrityIntact"] is False
    assert tamper_result["status"] == "INTEGRITY_COMPROMISED"

    # Check evidence item status in database updated to COMPROMISED
    db = SessionLocal()
    ev_item = db.query(EvidenceModel).filter(EvidenceModel.id == ev_id).first()
    assert ev_item.integrity_status == "COMPROMISED"
    db.close()

    # Scenario 3: Incident closure rejection when closure checklist is missing
    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers_l3,
        json={
            "title": "Premature Closure Incident",
            "severity": "LOW",
            "summary": "Testing checklist failure on premature closure attempt.",
        },
    )
    inc_id = inc_resp.json()["id"]

    fail_close_resp = client.post(
        f"/api/v1/incidents/{inc_id}/transition-stage",
        headers=headers_l3,
        json={
            "newStage": "CLOSURE",
            "notes": "Attempting closure without verifying checklist.",
            "closureChecklist": {
                "all_iocs_blocked": False,  # Failing condition!
                "evidence_chain_verified": True,
            },
        },
    )
    assert fail_close_resp.status_code == 400
    assert "Closure criteria checklist item 'all_iocs_blocked' not satisfied" in fail_close_resp.text

    # Scenario 4: Unauthorized user escalation to non-existent role
    invalid_role_esc = client.post(
        f"/api/v1/incidents/{inc_id}/escalate",
        headers=headers_l2,
        json={
            "toRole": "NON_EXISTENT_ROLE",
            "reason": "Invalid escalation target test.",
            "riskSummary": "Testing validation error.",
            "recommendedNextActions": "None",
        },
    )
    assert invalid_role_esc.status_code == 400
