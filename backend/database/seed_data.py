import datetime
import json
import hashlib
import uuid
from sqlalchemy.orm import Session
from backend.database.models import (
    OrganizationModel,
    UserModel,
    UserEmailModel,
    RoleModel,
    PermissionModel,
    RolePermissionModel,
    UserRoleAssignmentModel,
    SessionModel,
    TrustedDeviceModel,
    AssetModel,
    AlertModel,
    IncidentModel,
    EvidenceModel,
    SOARActionModel,
    AuditEntryModel,
    ForwarderModel,
    ConnectorModel,
    DetectionRuleModel,
    SavedSearchModel,
    ReportRecordModel,
    ThreatIntelligenceModel,
    VulnerabilityModel,
    PlaybookModel,
    ModelFeedbackModel,
    InvestigationModel,
)
from backend.api.deps import hash_password, ROLE_PERMISSIONS
from backend.config import settings

def hash_pw(password: str) -> str:
    return hash_password(password)

def _resolve_seed_password() -> str:
    """Seed-account password. A published, hard-coded password for SUPER_ADMIN is a critical flaw, so
    it is only allowed in test/development/demo. Elsewhere: CYBERSHARK_SEED_PASSWORD, else a random
    per-install password written once to data/initial_credentials.txt (mode 0600)."""
    import os, secrets
    from pathlib import Path
    explicit = os.getenv("CYBERSHARK_SEED_PASSWORD", "").strip()
    if explicit:
        return explicit
    if str(settings.ENVIRONMENT).lower() in ("test", "demo"):
        return "@Lpucap1970"
    path = Path(os.getenv("CYBERSHARK_SECRETS_DIR", "./data")) / "initial_credentials.txt"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("password="):
                return line.split("=", 1)[1].strip()
    pw = secrets.token_urlsafe(18) + "aA1!"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("# CyberShark initial credentials - change immediately, then delete this file.\npassword=" + pw + "\n")
    return pw


def seed_database(db: Session):
    first_install = db.query(UserModel.id).first() is None
    fixtures = settings.is_demo or settings.is_test
    default_password_hash = hash_pw(_resolve_seed_password()) if first_install else None

    # 1. Seed Multi-Tenant Organizations
    org_cyber = db.query(OrganizationModel).filter(OrganizationModel.id == "ORG-CYBERSHARK").first()
    if not org_cyber:
        db.add(OrganizationModel(
            id="ORG-CYBERSHARK",
            name="CyberShark Defense Enterprise",
            slug="cybershark",
            domain="cybershark.defense",
            plan="ENTERPRISE_SOC",
            status="ACTIVE",
            settings_json=json.dumps({"retentionDays": 365, "mfaRequired": True, "csqlEnabled": True}),
        ))

    org_tenant2 = db.query(OrganizationModel).filter(OrganizationModel.id == "ORG-TENANT2").first()
    if fixtures and not org_tenant2:
        db.add(OrganizationModel(
            id="ORG-TENANT2",
            name="Apex Financial Security",
            slug="apex-fin",
            domain="apexfin.com",
            plan="COMMERCIAL",
            status="ACTIVE",
            settings_json=json.dumps({"retentionDays": 90, "mfaRequired": True, "csqlEnabled": True}),
        ))
    db.commit()

    # 1B. Seed canonical roles and Permission Matrix
    canonical_roles = [
        {"id": "SUPER_ADMIN", "name": "Super Administrator", "displayName": "System Administrator", "desc": "Full unconstrained administrative authority across platform configuration, IAM, and all tenants."},
        {"id": "ORG_ADMIN", "name": "Organization Administrator", "displayName": "Organization Administrator", "desc": "Manages organization policies, users, connectors, and security operations within tenant scope."},
        {"id": "SOC_MANAGER", "name": "SOC Operations Manager", "displayName": "SOC Manager", "desc": "Oversees security incidents, shifts, playbooks, rule approvals, and reporting."},
        {"id": "L3_ANALYST", "name": "Lead SOC Analyst", "displayName": "SOC Analyst L3", "desc": "Performs deep forensic investigations, proactive threat hunting, and SOAR execution."},
        {"id": "L2_ANALYST", "name": "Senior SOC Analyst", "displayName": "SOC Analyst L2", "desc": "Handles incident investigation, entity correlation, containment, and initial threat triage."},
        {"id": "L1_ANALYST", "name": "Junior SOC Analyst", "displayName": "SOC Analyst L1", "desc": "Monitors alert queue, performs initial log triage, and escalates potential threats."},
        {"id": "DETECTION_ENGINEER", "name": "Detection Engineer", "displayName": "Detection Engineer", "desc": "Authors, tunes, and evaluates detection rules, MITRE ATT&CK coverage, and CSQL queries."},
        {"id": "THREAT_HUNTER", "name": "Threat Hunter", "displayName": "Threat Hunter", "desc": "Executes proactive hypothesis-driven threat hunting across indexed enterprise telemetry."},
        {"id": "INCIDENT_RESPONDER", "name": "Incident Responder", "displayName": "Incident Responder", "desc": "Leads incident containment, mitigation playbook execution, and forensic dossier reporting."},
        {"id": "AUDITOR", "name": "Compliance Auditor", "displayName": "Read-only Auditor", "desc": "Read-only access to audit logs, cryptographic evidence provenance, and compliance reports."},
    ]
    for code in sorted(set(ROLE_PERMISSIONS) - {r["id"] for r in canonical_roles}):
        name = code.replace("_", " ").title()
        canonical_roles.append(dict(id=code, name=name, displayName=name, desc=name))
    for r in canonical_roles:
        existing_role = db.query(RoleModel).filter(RoleModel.id == r["id"]).first()
        if not existing_role:
            db.add(RoleModel(
                id=r["id"],
                org_id="ORG-CYBERSHARK",
                name=r["name"],
                display_name=r["displayName"],
                description=r["desc"],
                is_system=True,
            ))

    all_perm_codes = set()
    for role_code, p_list in ROLE_PERMISSIONS.items():
        all_perm_codes.update(p_list)
        for p_code in p_list:
            rp_exists = db.query(RolePermissionModel).filter(
                RolePermissionModel.role_id == role_code,
                RolePermissionModel.permission_code == p_code,
            ).first()
            if not rp_exists:
                db.add(RolePermissionModel(
                    role_id=role_code,
                    permission_code=p_code,
                ))

    for p_code in all_perm_codes:
        p_exists = db.query(PermissionModel).filter(PermissionModel.code == p_code).first()
        if not p_exists:
            cat = "General"
            if "USER" in p_code or "ROLE" in p_code or "ORG" in p_code:
                cat = "Administration & IAM"
            elif "ALERT" in p_code or "INCIDENT" in p_code:
                cat = "Incident Management"
            elif "SEARCH" in p_code or "EVENT" in p_code or "LOG" in p_code:
                cat = "Search & Telemetry"
            elif "RULE" in p_code or "DETECTION" in p_code:
                cat = "Detection Engineering"
            elif "SOAR" in p_code or "PLAYBOOK" in p_code:
                cat = "Automation & SOAR"
            elif "AUDIT" in p_code or "PROVENANCE" in p_code or "REPORT" in p_code:
                cat = "Audit & Reporting"
            db.add(PermissionModel(
                code=p_code,
                name=p_code.replace("_", " ").title(),
                category=cat,
                description=f"Authorizes {p_code.replace('_', ' ').lower()} operations.",
            ))
    db.commit()

    # 2. Seed Users across roles & tenants
    users_data = [
        {
            "id": "CSDSADMIN_1011",
            "org_id": "ORG-CYBERSHARK",
            "name": "SOC Master Administrator",
            "email": "admin@cybershark.defense",
            "password_hash": default_password_hash,
            "role": "SUPER_ADMIN",
            "department": "Global Security Operations & Engineering",
            "status": "ACTIVE",
            "permissions": json.dumps([
                "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
                "ASSIGN_INCIDENTS", "THREAT_HUNTING", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
                "VIEW_AUDIT", "VIEW_PROVENANCE", "MANAGE_USERS", "MANAGE_POLICIES",
                "MANAGE_SETTINGS", "MANAGE_CONNECTORS", "MANAGE_FORWARDERS", "GENERATE_REPORTS",
                "SEARCH", "VIEW_EVENTS", "EXPORT_EVENTS", "MANAGE_RULES", "APPROVE_RULES",
                "EXECUTE_PLAYBOOKS", "MANAGE_ORGANIZATIONS"
            ]),
        },
        {
            "id": "CSDSL3_1012",
            "org_id": "ORG-CYBERSHARK",
            "name": "Marcus Chen",
            "email": "marcus.chen@cybershark.defense",
            "password_hash": default_password_hash,
            "role": "L3_ANALYST",
            "department": "Advanced Threat Hunting & Incident Response",
            "status": "ACTIVE",
            "permissions": json.dumps([
                "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
                "ASSIGN_INCIDENTS", "THREAT_HUNTING", "SOAR_EXECUTE_ACTION", "SOAR_APPROVE_ACTION",
                "VIEW_AUDIT", "VIEW_PROVENANCE", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS",
                "EXPORT_EVENTS", "EXECUTE_PLAYBOOKS"
            ]),
        },
        {
            "id": "CSDSL2_1013",
            "org_id": "ORG-CYBERSHARK",
            "name": "Elena Rostova",
            "email": "elena.rostova@cybershark.defense",
            "password_hash": default_password_hash,
            "role": "L2_ANALYST",
            "department": "SOC Tier-2 Investigations",
            "status": "ACTIVE",
            "permissions": json.dumps([
                "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS",
                "ASSIGN_INCIDENTS", "THREAT_HUNTING", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS",
                "EXPORT_EVENTS", "SOAR_EXECUTE_ACTION"
            ]),
        },
        {
            "id": "CSDSL1_1014",
            "org_id": "ORG-CYBERSHARK",
            "name": "Devon Miles",
            "email": "devon.miles@cybershark.defense",
            "password_hash": default_password_hash,
            "role": "L1_ANALYST",
            "department": "SOC Tier-1 Triage",
            "status": "ACTIVE",
            "permissions": json.dumps([
                "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"
            ]),
        },
        {
            "id": "CSDSAUDITOR_1015",
            "org_id": "ORG-CYBERSHARK",
            "name": "Claire Beauchamp",
            "email": "claire.beauchamp@cybershark.defense",
            "password_hash": default_password_hash,
            "role": "AUDITOR",
            "department": "Compliance, Trust & Provenance Office",
            "status": "ACTIVE",
            "permissions": json.dumps([
                "VIEW_AUDIT", "VIEW_PROVENANCE", "VIEW_LOGS", "GENERATE_REPORTS", "SEARCH", "VIEW_EVENTS"
            ]),
        },
        {
            "id": "CSDSEMPLOYEE_1016",
            "org_id": "ORG-CYBERSHARK",
            "name": "Alex Rivera",
            "email": "alex.rivera@cybershark.defense",
            "password_hash": default_password_hash,
            "role": "EMPLOYEE",
            "department": "IT Infrastructure & Operations",
            "status": "ACTIVE",
            "permissions": json.dumps(["VIEW_LOGS"]),
        },
        {
            "id": "CSDS_TENANT2_USER",
            "org_id": "ORG-TENANT2",
            "name": "Apex SOC Analyst",
            "email": "secops@apexfin.com",
            "password_hash": default_password_hash,
            "role": "L2_ANALYST",
            "department": "Apex Security Operations",
            "status": "ACTIVE",
            "permissions": json.dumps([
                "VIEW_ALERTS", "VIEW_LOGS", "BASIC_AI_QUERY", "INVESTIGATE_INCIDENTS", "SEARCH", "VIEW_EVENTS"
            ]),
        },
    ]

    # Never recreate removed identities or reset passwords, roles or suspensions on restart.
    if first_install:
        for u_spec in (users_data if fixtures else users_data[:1]):
            new_u = UserModel(
                user_uuid=str(uuid.uuid4()),
                **u_spec
            )
            db.add(new_u)
            target_uid = u_spec["id"]

            # Ensure primary email record exists
            uem = db.query(UserEmailModel).filter(UserEmailModel.email == u_spec["email"]).first()
            if not uem:
                db.add(UserEmailModel(
                    user_id=target_uid,
                    email=u_spec["email"],
                    is_primary=True,
                    is_verified=True,
                ))
    
            # Ensure role assignment record exists
            ura = db.query(UserRoleAssignmentModel).filter(
                UserRoleAssignmentModel.user_id == target_uid,
                UserRoleAssignmentModel.role_id == u_spec["role"],
            ).first()
            if not ura:
                db.add(UserRoleAssignmentModel(
                    user_id=target_uid,
                    role_id=u_spec["role"],
                    assigned_by="SYSTEM_BOOTSTRAP",
                ))
    
    
    # Backward compatibility alias for Sarah Vance
    sarah = db.query(UserModel).filter(UserModel.email == "sarah.vance@cybershark.defense").first()
    if first_install and fixtures and not sarah:
        db.add(UserModel(
            id="USR-001",
            org_id="ORG-CYBERSHARK",
            name="Sarah Vance",
            email="sarah.vance@cybershark.defense",
            password_hash=default_password_hash,
            role="SUPER_ADMIN",
            department="Global Security Operations & Engineering",
            status="ACTIVE",
            permissions=users_data[0]["permissions"]
        ))
    db.commit()

    # 3. Seed Assets (demo/test only — never create fake devices in production)
    if (settings.is_demo or settings.is_test) and not db.query(AssetModel).first():
        assets = [
            AssetModel(
                id="AST-001",
                org_id="ORG-CYBERSHARK",
                hostname="WEB-SRV-01",
                ip="10.10.2.45",
                mac_address="00:1A:2B:3C:4D:5E",
                os="Ubuntu 22.04 LTS",
                type="SERVER",
                location="DMZ",
                risk_score=78,
                evidence_trust_score=94,
                status="ONLINE",
                open_ports=json.dumps([
                    {"port": 80, "protocol": "TCP", "service": "HTTP Nginx", "state": "OPEN"},
                    {"port": 443, "protocol": "TCP", "service": "HTTPS TLSv1.3", "state": "OPEN"},
                    {"port": 22, "protocol": "TCP", "service": "OpenSSH 8.9p1", "state": "OPEN"}
                ]),
                active_services=json.dumps(["nginx", "sshd", "cybershark-forwarder"]),
                tags=json.dumps(["Production", "Web Tier", "Internet Facing"]),
                incident_count=1,
            ),
            AssetModel(
                id="AST-002",
                org_id="ORG-CYBERSHARK",
                hostname="DESKTOP-001",
                ip="10.10.4.112",
                mac_address="70:85:C2:55:A1:02",
                os="Windows 11 Enterprise 23H2",
                type="WORKSTATION",
                location="INTERNAL_HQ",
                risk_score=92,
                evidence_trust_score=98,
                status="WARNING",
                open_ports=json.dumps([
                    {"port": 135, "protocol": "TCP", "service": "MSRPC", "state": "OPEN"},
                    {"port": 445, "protocol": "TCP", "service": "SMBv3", "state": "OPEN"}
                ]),
                active_services=json.dumps(["WinDefend", "Sysmon", "cybershark-forwarder"]),
                tags=json.dumps(["Finance Workstation", "High Privileges"]),
                incident_count=2,
            ),
            AssetModel(
                id="AST-003",
                org_id="ORG-CYBERSHARK",
                hostname="DB-PRIMARY-02",
                ip="10.10.3.15",
                mac_address="52:54:00:8A:FE:91",
                os="Red Hat Enterprise Linux 9.3",
                type="DATABASE",
                location="INTERNAL_HQ",
                risk_score=15,
                evidence_trust_score=99,
                status="ONLINE",
                open_ports=json.dumps([
                    {"port": 5432, "protocol": "TCP", "service": "PostgreSQL 16", "state": "OPEN"},
                    {"port": 22, "protocol": "TCP", "service": "OpenSSH", "state": "OPEN"}
                ]),
                active_services=json.dumps(["postgresql", "auditd", "cybershark-forwarder"]),
                tags=json.dumps(["Critical Data", "PII Tier"]),
                incident_count=0,
            ),
            AssetModel(
                id="AST-004",
                org_id="ORG-CYBERSHARK",
                hostname="FW-GATEWAY-EDGE",
                ip="10.10.1.1",
                mac_address="00:0C:29:4F:8E:1A",
                os="OPNsense 24.1",
                type="FIREWALL",
                location="DMZ",
                risk_score=40,
                evidence_trust_score=96,
                status="ONLINE",
                open_ports=json.dumps([
                    {"port": 443, "protocol": "TCP", "service": "Admin Portal", "state": "FILTERED"}
                ]),
                active_services=json.dumps(["suricata", "unbound", "pf"]),
                tags=json.dumps(["Perimeter Security", "IDS Active"]),
                incident_count=1,
            ),
            AssetModel(
                id="AST-005",
                org_id="ORG-CYBERSHARK",
                hostname="HQ-FILE-01",
                ip="10.10.4.50",
                mac_address="00:15:5D:01:14:2C",
                os="Windows Server 2022",
                type="SERVER",
                location="INTERNAL_HQ",
                risk_score=25,
                evidence_trust_score=95,
                status="ONLINE",
                open_ports=json.dumps([
                    {"port": 445, "protocol": "TCP", "service": "SMB", "state": "OPEN"}
                ]),
                active_services=json.dumps(["lanmanserver", "cybershark-forwarder"]),
                tags=json.dumps(["File Server", "Internal"]),
                incident_count=0,
            ),
            # Tenant 2 Asset
            AssetModel(
                id="AST-TENANT2-001",
                org_id="ORG-TENANT2",
                hostname="APEX-PROD-APP01",
                ip="172.16.10.5",
                mac_address="00:50:56:B2:01:FE",
                os="Red Hat Enterprise Linux 8.8",
                type="SERVER",
                location="APEX_AWS_EAST",
                risk_score=35,
                evidence_trust_score=90,
                status="ONLINE",
                open_ports=json.dumps([{"port": 8080, "protocol": "TCP", "service": "API Gateway"}]),
                active_services=json.dumps(["apex-service", "cybershark-forwarder"]),
                tags=json.dumps(["Apex Core", "Production"]),
                incident_count=0,
            ),
        ]
        db.add_all(assets)
        db.commit()

    # 4. Seed Registered Forwarders (demo/test only — never create fake forwarders in production)
    if (settings.is_demo or settings.is_test) and not db.query(ForwarderModel).first():
        forwarders = [
            ForwarderModel(
                id="FWD-WIN-01",
                org_id="ORG-CYBERSHARK",
                hostname="DESKTOP-001",
                ip_address="10.10.4.112",
                os_type="Windows 11 Enterprise",
                version="1.2.0",
                config_version="1.0",
                auth_token_hash=hashlib.sha256("FWD-TOKEN-VALID".encode("utf-8")).hexdigest(),
                status="ACTIVE",
                events_collected=1420,
                events_delivered=1420,
                events_failed=0,
                pending_events=0,
                buffer_utilization=0.0,
                last_heartbeat=datetime.datetime.now(datetime.timezone.utc),
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                assigned_asset_id="AST-002",
                collection_policies=json.dumps(["windows_security", "sysmon", "powershell_audit"]),
                monitored_sources=json.dumps(["Security:4624,4625,4688", "Microsoft-Windows-Sysmon/Operational"]),
            ),
            ForwarderModel(
                id="FWD-LINUX-01",
                org_id="ORG-CYBERSHARK",
                hostname="WEB-SRV-01",
                ip_address="10.10.2.45",
                os_type="Linux Ubuntu 22.04 LTS",
                version="1.2.0",
                config_version="1.0",
                auth_token_hash=hashlib.sha256("FWD-LINUX-TOKEN-VALID".encode("utf-8")).hexdigest(),
                status="ACTIVE",
                events_collected=8950,
                events_delivered=8950,
                events_failed=0,
                pending_events=0,
                buffer_utilization=2.4,
                last_heartbeat=datetime.datetime.now(datetime.timezone.utc),
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                assigned_asset_id="AST-001",
                collection_policies=json.dumps(["auth_log", "syslog", "nginx_access", "auditd"]),
                monitored_sources=json.dumps(["/var/log/auth.log", "/var/log/syslog", "/var/log/nginx/access.log"]),
            ),
            ForwarderModel(
                id="FWD-TENANT2-01",
                org_id="ORG-TENANT2",
                hostname="APEX-PROD-APP01",
                ip_address="172.16.10.5",
                os_type="RHEL 8.8",
                version="1.2.0",
                config_version="1.0",
                auth_token_hash=hashlib.sha256("FWD-APEX-TOKEN".encode("utf-8")).hexdigest(),
                status="ACTIVE",
                events_collected=3400,
                events_delivered=3400,
                events_failed=0,
                pending_events=0,
                buffer_utilization=1.1,
                last_heartbeat=datetime.datetime.now(datetime.timezone.utc),
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                assigned_asset_id="AST-TENANT2-001",
                collection_policies=json.dumps(["secure_log", "system_journal"]),
                monitored_sources=json.dumps(["/var/log/secure", "/var/log/messages"]),
            ),
        ]
        db.add_all(forwarders)
        db.commit()

    # 5. Seed Connectors across 5 Categories (demo/test only — never create fake connectors in production)
    if (settings.is_demo or settings.is_test) and not db.query(ConnectorModel).first():
        connectors = [
            ConnectorModel(
                id="CON-001",
                org_id="ORG-CYBERSHARK",
                name="AWS CloudTrail Audit Stream",
                type="AWS_CLOUDTRAIL",
                category="Cloud",
                status="CONNECTED",
                eps=42.5,
                lag_seconds=1.2,
                events_received=125430,
                events_processed=125428,
                events_failed=2,
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                config_json=json.dumps({"region": "us-east-1", "queue_arn": "arn:aws:sqs:us-east-1:123456789012:cloudtrail-sqs"}),
                parser="json_aws_cloudtrail",
                health_details="Authenticated via STS AssumeRole; receiving real-time API call events.",
            ),
            ConnectorModel(
                id="CON-002",
                org_id="ORG-CYBERSHARK",
                name="Windows Event & Sysmon Forwarder Stream",
                type="WINDOWS_EVENT",
                category="Operating systems",
                status="CONNECTED",
                eps=125.0,
                lag_seconds=0.4,
                events_received=458900,
                events_processed=458900,
                events_failed=0,
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                config_json=json.dumps({"channels": ["Security", "System", "Microsoft-Windows-Sysmon/Operational"]}),
                parser="windows_eventlog_xml",
                health_details="TLS mutual authentication active; 1 workstation reporting.",
            ),
            ConnectorModel(
                id="CON-003",
                org_id="ORG-CYBERSHARK",
                name="Linux Production Syslog & Auditd Receiver",
                type="LINUX_AUTH",
                category="Operating systems",
                status="CONNECTED",
                eps=88.0,
                lag_seconds=0.8,
                events_received=312400,
                events_processed=312395,
                events_failed=5,
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                config_json=json.dumps({"listen_port": 5140, "protocol": "TCP_TLS"}),
                parser="rfc5424_syslog",
                health_details="Syslog pipeline active on port 5140/TCP.",
            ),
            ConnectorModel(
                id="CON-004",
                org_id="ORG-CYBERSHARK",
                name="Wazuh EDR Manager Integration",
                type="WAZUH",
                category="Security products",
                status="CONNECTED",
                eps=15.2,
                lag_seconds=2.1,
                events_received=58200,
                events_processed=58200,
                events_failed=0,
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                config_json=json.dumps({"api_endpoint": "https://wazuh-manager.internal:55000", "auth_type": "BEARER"}),
                parser="wazuh_alerts_json",
                health_details="REST webhook connected; streaming alerts level 7 and above.",
            ),
            ConnectorModel(
                id="CON-005",
                org_id="ORG-CYBERSHARK",
                name="Nginx Edge Reverse Proxy Logs",
                type="NGINX",
                category="Applications",
                status="CONNECTED",
                eps=64.0,
                lag_seconds=0.5,
                events_received=189200,
                events_processed=189200,
                events_failed=0,
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                config_json=json.dumps({"log_format": "combined_vhost", "file_path": "/var/log/nginx/access.log"}),
                parser="nginx_combined",
                health_details="Tail monitoring active; zero parse dropouts.",
            ),
            ConnectorModel(
                id="CON-006",
                org_id="ORG-CYBERSHARK",
                name="Perimeter Firewall & Suricata IDS (OPNsense)",
                type="FIREWALL",
                category="Network",
                status="CONNECTED",
                eps=110.0,
                lag_seconds=0.3,
                events_received=610400,
                events_processed=610400,
                events_failed=0,
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                config_json=json.dumps({"format": "CEF", "network_segment": "DMZ_EXTERNAL"}),
                parser="cef_syslog",
                health_details="High-throughput stream healthy; dropped packet telemetry active.",
            ),
            # Tenant 2 Connector
            ConnectorModel(
                id="CON-TENANT2-001",
                org_id="ORG-TENANT2",
                name="Apex AWS CloudTrail",
                type="AWS_CLOUDTRAIL",
                category="Cloud",
                status="CONNECTED",
                eps=18.0,
                lag_seconds=1.5,
                events_received=45000,
                events_processed=45000,
                events_failed=0,
                last_event_time=datetime.datetime.now(datetime.timezone.utc),
                config_json=json.dumps({"region": "eu-central-1"}),
                parser="json_aws_cloudtrail",
                health_details="Tenant 2 Isolated stream connected.",
            ),
        ]
        db.add_all(connectors)
        db.commit()

    # 6. Seed Detection Rules with Quality Metrics & MITRE Mapping
    if not db.query(DetectionRuleModel).first():
        rules = [
            DetectionRuleModel(
                id="DET-001",
                org_id="ORG-CYBERSHARK",
                name="Suspicious Encoded PowerShell Invocation",
                description="Detects execution of PowerShell with base64 encoded parameters commonly used to bypass endpoint inspection.",
                author="CyberShark Detection Lab",
                severity="critical",
                confidence=96.5,
                mitre_tactics=json.dumps(["Execution", "Defense Evasion"]),
                mitre_techniques=json.dumps(["Command and Scripting Interpreter: PowerShell", "Obfuscated Files or Information"]),
                technique_id="T1059.001",
                rule_type="SIGMA",
                logic="process == 'powershell.exe' and (command_line contains ' -enc ' or command_line contains ' -ec ' or command_line contains '-EncodedCommand' or (command_line contains 'bypass' and command_line contains 'hidden'))",
                schedule="*/1 * * * *",
                status="ENABLED",
                precision_score=96.2,
                recall_score=92.5,
                true_positives=48,
                false_positives=2,
                alert_count=50,
                last_run=datetime.datetime.now(datetime.timezone.utc),
            ),
            DetectionRuleModel(
                id="DET-002",
                org_id="ORG-CYBERSHARK",
                name="Repeated Failed Authentication Followed by Success",
                description="Identifies potential brute force attacks where multiple consecutive authentication failures are succeeded by a valid logon.",
                author="CyberShark Threat Lab",
                severity="high",
                confidence=94.0,
                mitre_tactics=json.dumps(["Credential Access"]),
                mitre_techniques=json.dumps(["Brute Force: Password Guessing"]),
                technique_id="T1110.001",
                rule_type="CSQL",
                logic='search event_type="auth_failure" | stats count by user, src_ip | where count >= 5',
                schedule="*/3 * * * *",
                status="ENABLED",
                precision_score=94.1,
                recall_score=89.0,
                true_positives=32,
                false_positives=2,
                alert_count=34,
                last_run=datetime.datetime.now(datetime.timezone.utc),
            ),
            DetectionRuleModel(
                id="DET-003",
                org_id="ORG-CYBERSHARK",
                name="Outbound Connection to Known Malicious C2 IP",
                description="Flags outbound network connections to high-confidence adversary Command and Control infrastructure.",
                author="Threat Intel Unit",
                severity="critical",
                confidence=98.5,
                mitre_tactics=json.dumps(["Command and Control"]),
                mitre_techniques=json.dumps(["Application Layer Protocol"]),
                technique_id="T1071.001",
                rule_type="THRESHOLD",
                logic="dest_ip in threat_intel_feed and direction == 'outbound'",
                schedule="*/1 * * * *",
                status="ENABLED",
                precision_score=98.5,
                recall_score=95.0,
                true_positives=19,
                false_positives=0,
                alert_count=19,
                last_run=datetime.datetime.now(datetime.timezone.utc),
            ),
            DetectionRuleModel(
                id="DET-004",
                org_id="ORG-CYBERSHARK",
                name="Linux Sudo Privilege Escalation Anomaly",
                description="Monitors /var/log/auth.log for unauthorized sudo executions by service accounts or non-wheel users.",
                author="Host Security Team",
                severity="medium",
                confidence=91.0,
                mitre_tactics=json.dumps(["Privilege Escalation"]),
                mitre_techniques=json.dumps(["Abuse Elevation Control Mechanism: Sudo and Sudo Caching"]),
                technique_id="T1548.003",
                rule_type="CSQL",
                logic='search log_source="auth.log" message contains "COMMAND=/bin/bash" or message contains "COMMAND=/bin/sh"',
                schedule="*/5 * * * *",
                status="ENABLED",
                precision_score=91.0,
                recall_score=88.5,
                true_positives=14,
                false_positives=1,
                alert_count=15,
                last_run=datetime.datetime.now(datetime.timezone.utc),
            ),
            DetectionRuleModel(
                id="DET-005",
                org_id="ORG-CYBERSHARK",
                name="AWS Root Account Console Login Without MFA",
                description="Triggers immediate alert when AWS root user logs into AWS Management Console without multi-factor authentication.",
                author="Cloud Security Team",
                severity="critical",
                confidence=100.0,
                mitre_tactics=json.dumps(["Initial Access"]),
                mitre_techniques=json.dumps(["Valid Accounts: Cloud Accounts"]),
                technique_id="T1078.004",
                rule_type="SIGMA",
                logic="event_source == 'signin.amazonaws.com' and user_identity.type == 'Root' and additional_event_data.MFAUsed == 'No'",
                schedule="*/2 * * * *",
                status="ENABLED",
                precision_score=100.0,
                recall_score=100.0,
                true_positives=6,
                false_positives=0,
                alert_count=6,
                last_run=datetime.datetime.now(datetime.timezone.utc),
            ),
        ]
        db.add_all(rules)
        db.commit()

    # 7. Seed Threat Intelligence Indicators (demo/test only)
    if (settings.is_demo or settings.is_test) and not db.query(ThreatIntelligenceModel).first():
        threats = [
            ThreatIntelligenceModel(
                id="IOC-001",
                org_id="ORG-CYBERSHARK",
                indicator="198.51.100.24",
                indicator_type="IP",
                name="FIN7 Staging & C2 IP",
                threat_actor="FIN7 (Carbanak)",
                campaign="Operation HighRoll",
                severity="critical",
                confidence=98,
                tags=json.dumps(["C2", "FIN7", "Malicious-IP", "Active-Campaign"]),
                description="Known external command and control host targeting financial and administrative endpoints.",
                first_seen=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=14),
                last_seen=datetime.datetime.now(datetime.timezone.utc),
                related_asset_ids=json.dumps(["AST-002"]),
                related_incident_ids=json.dumps(["INC-2026-0881"]),
                evidence_ids=json.dumps(["EV-10234"]),
                mitre_techniques=json.dumps(["T1071.001", "T1110.001"]),
                ioc_count=1,
                source="CyberShark Global Threat Feed",
            ),
            ThreatIntelligenceModel(
                id="IOC-002",
                org_id="ORG-CYBERSHARK",
                indicator="update-microsoft-security.net",
                indicator_type="DOMAIN",
                name="Lazarus Phishing & Staging Domain",
                threat_actor="Lazarus Group (APT38)",
                campaign="TraderTraitor",
                severity="high",
                confidence=94,
                tags=json.dumps(["Typosquatting", "Credential-Theft", "Lazarus"]),
                description="Masquerading Microsoft update host delivering trojanized payloads.",
                first_seen=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=30),
                last_seen=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1),
                related_asset_ids=json.dumps([]),
                related_incident_ids=json.dumps([]),
                evidence_ids=json.dumps([]),
                mitre_techniques=json.dumps(["T1566.002"]),
                ioc_count=1,
                source="CISA Known Exploited Indicators",
            ),
            ThreatIntelligenceModel(
                id="IOC-003",
                org_id="ORG-CYBERSHARK",
                indicator="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                indicator_type="HASH_SHA256",
                name="Cobalt Strike HTTPS Beacon Stager",
                threat_actor="Multiple APT Groups",
                campaign="Widespread Cobalt Strike Deployments",
                severity="critical",
                confidence=99,
                tags=json.dumps(["CobaltStrike", "Beacon", "In-Memory"]),
                description="Cryptographic hash of reflective DLL loader injecting encrypted beacon shellcode.",
                first_seen=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=60),
                last_seen=datetime.datetime.now(datetime.timezone.utc),
                related_asset_ids=json.dumps(["AST-002"]),
                related_incident_ids=json.dumps(["INC-2026-0881"]),
                evidence_ids=json.dumps(["EV-10235"]),
                mitre_techniques=json.dumps(["T1059.001", "T1055.001"]),
                ioc_count=1,
                source="VirusTotal & AlienVault OTX",
            ),
        ]
        db.add_all(threats)
        db.commit()

    # 8. Seed Vulnerabilities (demo/test only)
    if (settings.is_demo or settings.is_test) and not db.query(VulnerabilityModel).first():
        vulns = [
            VulnerabilityModel(
                id="VULN-001",
                org_id="ORG-CYBERSHARK",
                cve_id="CVE-2024-3400",
                title="Palo Alto Networks PAN-OS GlobalProtect Command Injection",
                description="A command injection vulnerability in GlobalProtect feature of PAN-OS software allows an unauthenticated attacker to execute arbitrary code with root privileges.",
                cvss_score=10.0,
                severity="critical",
                status="OPEN",
                exploit_available=True,
                affected_asset_ids=json.dumps(["AST-004"]),
                affected_asset_names=json.dumps(["FW-GATEWAY-EDGE"]),
                remediation_plan="Apply emergency patch PAN-OS 11.1.2-h3 immediately or disable device telemetry as interim mitigation.",
                mitre_techniques=json.dumps(["T1190 - Exploit Public-Facing Application"]),
                evidence_ids=json.dumps([]),
            ),
            VulnerabilityModel(
                id="VULN-002",
                org_id="ORG-CYBERSHARK",
                cve_id="CVE-2023-46805",
                title="Ivanti Connect Secure Authentication Bypass",
                description="An authentication bypass vulnerability in the web component of Ivanti Connect Secure allows remote attacker to access restricted resources.",
                cvss_score=8.2,
                severity="high",
                status="IN_REMEDIATION",
                exploit_available=True,
                affected_asset_ids=json.dumps(["AST-001"]),
                affected_asset_names=json.dumps(["WEB-SRV-01"]),
                remediation_plan="Import Ivanti mitigation.xml configuration and schedule firmware update to patched build.",
                mitre_techniques=json.dumps(["T1190"]),
                evidence_ids=json.dumps([]),
            ),
            VulnerabilityModel(
                id="VULN-003",
                org_id="ORG-CYBERSHARK",
                cve_id="CVE-2024-21887",
                title="Ivanti Connect Secure Command Injection",
                description="A command injection vulnerability in web components allows an authenticated administrator to execute arbitrary commands with root privileges.",
                cvss_score=9.1,
                severity="critical",
                status="OPEN",
                exploit_available=True,
                affected_asset_ids=json.dumps(["AST-001"]),
                affected_asset_names=json.dumps(["WEB-SRV-01"]),
                remediation_plan="Apply Ivanti system security patch and verify integrity of filesystem using internal integrity checker tool.",
                mitre_techniques=json.dumps(["T1059"]),
                evidence_ids=json.dumps([]),
            ),
        ]
        db.add_all(vulns)
        db.commit()

    # 9. Seed SOAR Playbooks
    if not db.query(PlaybookModel).first():
        playbooks = [
            PlaybookModel(
                id="PB-001",
                org_id="ORG-CYBERSHARK",
                name="Containment: Isolate Endpoint & Revoke Credentials",
                description="Automatically quarantines an infected endpoint from enterprise VLANs and revokes active Kerberos/JWT sessions.",
                trigger_type="INCIDENT_SEVERITY_CRITICAL",
                operational_mode="APPROVAL_REQUIRED",
                steps_json=json.dumps([
                    {"step": 1, "action": "SIMULATE_BLAST_RADIUS", "description": "Verify endpoint isolation does not impact domain controllers."},
                    {"step": 2, "action": "REQUEST_ANALYST_APPROVAL", "description": "Require L2/L3 analyst digital signature."},
                    {"step": 3, "action": "NETWORK_ISOLATE", "description": "Apply endpoint firewall rules keeping forwarder port open."},
                    {"step": 4, "action": "REVOKE_ACTIVE_SESSIONS", "description": "Revoke directory tokens and terminate active RDP/SSH."},
                ]),
                is_enabled=True,
            ),
            PlaybookModel(
                id="PB-002",
                org_id="ORG-CYBERSHARK",
                name="Perimeter Defense: Edge IP Quarantine",
                description="Blocks high-confidence malicious attacker IP address across perimeter edge firewalls and load balancers.",
                trigger_type="THREAT_INTEL_IOC_MATCH",
                operational_mode="AUTO_EXECUTE",
                steps_json=json.dumps([
                    {"step": 1, "action": "VALIDATE_IOC_CONFIDENCE", "description": "Verify threat confidence score >= 90."},
                    {"step": 2, "action": "PUSH_FIREWALL_BLOCK", "description": "Add drop rule to OPNsense/Palo Alto edge table."},
                    {"step": 3, "action": "AUDIT_LOG_ACTION", "description": "Record immutable SHA-256 audit entry."},
                ]),
                is_enabled=True,
            ),
        ]
        db.add_all(playbooks)
        db.commit()

    # 10. Seed Saved Searches (demo/test only)
    if (settings.is_demo or settings.is_test) and not db.query(SavedSearchModel).first():
        saved_searches = [
            SavedSearchModel(
                id="SAV-001",
                org_id="ORG-CYBERSHARK",
                user_id="CSDSADMIN_1011",
                title="Failed Authentication Spikes by Source IP",
                description="Top source IP addresses generating authentication failures across Windows and Linux fleets.",
                mode="CSQL",
                query='search event_type="auth_failure" | stats count by user, src_ip | where count > 3 | sort -count',
                time_range="Last 24 Hours",
                schedule_cron="0 */1 * * *",
                alert_on_match=True,
            ),
            SavedSearchModel(
                id="SAV-002",
                org_id="ORG-CYBERSHARK",
                user_id="CSDSL3_1012",
                title="Obfuscated PowerShell Executions",
                description="Detects CLI instances with encoded commands or bypass execution policies.",
                mode="CSQL",
                query='search process="powershell.exe" | fields timestamp, host, user, command_line | sort -timestamp',
                time_range="Last 7 Days",
                schedule_cron="*/15 * * * *",
                alert_on_match=True,
            ),
            SavedSearchModel(
                id="SAV-003",
                org_id="ORG-CYBERSHARK",
                user_id="CSDSADMIN_1011",
                title="High Outbound Network Data Transfer",
                description="Identifies potential data exfiltration by aggregating outbound byte counts.",
                mode="CSQL",
                query='search category="network" direction="outbound" | stats sum(bytes) as total_bytes by dest_ip | sort -total_bytes | head 10',
                time_range="Last 24 Hours",
                alert_on_match=False,
            ),
        ]
        db.add_all(saved_searches)
        db.commit()

    # 11. Seed Reports (demo/test only)
    if (settings.is_demo or settings.is_test) and not db.query(ReportRecordModel).first():
        reports = [
            ReportRecordModel(
                id="REP-001",
                org_id="ORG-CYBERSHARK",
                title="Executive Security Posture & Threat Index",
                report_type="POSTURE",
                generated_by="Sarah Vance (CISO)",
                status="READY",
                file_format="PDF",
                size_bytes=420000,
                summary="Comprehensive evaluation of enterprise posture, notable event velocity, MTTR, and MITRE matrix coverage.",
                parameters_json=json.dumps({"timeRange": "Last 30 Days", "includeCompliance": True}),
            ),
            ReportRecordModel(
                id="REP-002",
                org_id="ORG-CYBERSHARK",
                title="Forensic Incident Dossier: INC-2026-0881",
                report_type="INCIDENT",
                generated_by="Marcus Chen (L3 Analyst)",
                status="READY",
                file_format="PDF",
                size_bytes=312000,
                summary="Full forensic chronology, cryptographic evidence provenance, MITRE TTPs, and containment verification for DESKTOP-001.",
                parameters_json=json.dumps({"incidentId": "INC-2026-0881", "includeRawPayloads": True}),
            ),
            ReportRecordModel(
                id="REP-003",
                org_id="ORG-CYBERSHARK",
                title="MITRE ATT&CK Enterprise Coverage Matrix",
                report_type="MITRE",
                generated_by="CyberShark Detection Lab",
                status="READY",
                file_format="JSON",
                size_bytes=158000,
                summary="Mapping of all active detection rules and telemetry connectors across MITRE ATT&CK Enterprise matrix.",
                parameters_json=json.dumps({"frameworkVersion": "v14.1"}),
            ),
            ReportRecordModel(
                id="REP-004",
                org_id="ORG-CYBERSHARK",
                title="SOC Weekly Operations & Forwarder EPS Log",
                report_type="SOC_OPS",
                generated_by="System Scheduler",
                status="READY",
                file_format="CSV",
                size_bytes=98000,
                summary="Weekly aggregated metrics on forwarder heartbeats, connector EPS, buffer utilization, and alert false positive rates.",
                parameters_json=json.dumps({"timeRange": "Last 7 Days"}),
            ),
        ]
        db.add_all(reports)
        db.commit()

    # 12. Seed Investigation Workspaces (demo/test only)
    if (settings.is_demo or settings.is_test) and not db.query(InvestigationModel).first():
        investigation = InvestigationModel(
            id="INV-2026-001",
            org_id="ORG-CYBERSHARK",
            title="Lateral Movement & Obfuscated PowerShell Intrusion on DESKTOP-001",
            status="IN_PROGRESS",
            priority="HIGH",
            assigned_analyst="Sarah Vance",
            incident_ids=json.dumps(["INC-2026-0881"]),
            alert_ids=json.dumps(["ALT-901", "ALT-902"]),
            evidence_ids=json.dumps(["EV-10234", "EV-10235"]),
            entity_graph_json=json.dumps({
                "nodes": [
                    {"id": "DESKTOP-001", "type": "ASSET", "label": "DESKTOP-001 (10.10.4.112)"},
                    {"id": "198.51.100.24", "type": "IP", "label": "198.51.100.24 (External C2)"},
                    {"id": "administrator", "type": "USER", "label": "administrator"},
                    {"id": "powershell.exe", "type": "PROCESS", "label": "powershell.exe (-enc SQBF...)"},
                ],
                "edges": [
                    {"from": "198.51.100.24", "to": "DESKTOP-001", "label": "Brute Force RDP/SMB"},
                    {"from": "administrator", "to": "powershell.exe", "label": "Executed By"},
                    {"from": "powershell.exe", "to": "198.51.100.24", "label": "Outbound Beacon"},
                ]
            }),
            timeline_json=json.dumps([
                {"time": "2026-10-25T21:14:00Z", "stage": "Initial Access", "event": "Consecutive failed logon attempts from 198.51.100.24"},
                {"time": "2026-10-25T21:16:45Z", "stage": "Credential Access", "event": "Logon success for user administrator"},
                {"time": "2026-10-25T21:18:22Z", "stage": "Execution", "event": "Obfuscated powershell.exe executed with bypass flag"},
            ]),
            notes_json=json.dumps([
                {"author": "Sarah Vance", "timestamp": "2026-10-25T21:20:00Z", "note": "Host isolated via SOAR containment playbook. Forensics memory dump requested."},
                {"author": "Marcus Chen", "timestamp": "2026-10-25T21:25:00Z", "note": "Confirmed C2 IP belongs to FIN7 threat group infrastructure. Firewall block active."},
            ]),
        )
        db.add(investigation)
        db.commit()

    # 13. Seed Incidents, Alerts, Evidence, SOAR Action, Audit Entries (demo/test only)
    if (settings.is_demo or settings.is_test) and not db.query(IncidentModel).first():
        incident = IncidentModel(
            id="INC-2026-0881",
            org_id="ORG-CYBERSHARK",
            title="Credential Access & Suspicious PowerShell Execution on DESKTOP-001",
            severity="critical",
            status="ACTIVE",
            confidence=96.5,
            assigned_analyst="Sarah Vance",
            affected_asset_ids=json.dumps(["AST-002"]),
            affected_asset_names=json.dumps(["DESKTOP-001"]),
            attacker_ips=json.dumps(["198.51.100.24"]),
            mitre_techniques=json.dumps(["T1110.001 - Brute Force", "T1059.001 - PowerShell"]),
            evidence_ids=json.dumps(["EV-10234", "EV-10235"]),
            alert_ids=json.dumps(["ALT-901", "ALT-902"]),
            summary="Repeated failed authentications originating from 198.51.100.24 targeting user administrator, followed by successful logon and invocation of obfuscated PowerShell script with bypass flags.",
            timeline=json.dumps([
                {
                    "id": "TL-01",
                    "timestamp": "2026-10-25T21:14:00Z",
                    "title": "Multiple Failed Authentication Attempts",
                    "stage": "Initial Access",
                    "description": "5 consecutive failed logon attempts from 198.51.100.24",
                    "severity": "high",
                    "source": "Windows Security Log",
                    "evidenceId": "EV-10234",
                    "status": "confirmed"
                },
                {
                    "id": "TL-02",
                    "timestamp": "2026-10-25T21:18:22Z",
                    "title": "Encoded PowerShell Process Spawning",
                    "stage": "Execution",
                    "description": "powershell.exe executed with -enc parameter and bypass flag",
                    "severity": "critical",
                    "source": "Sysmon",
                    "evidenceId": "EV-10235",
                    "status": "confirmed"
                }
            ]),
            recommended_action_ids=json.dumps(["SOAR-ACT-001"]),
            containment_status="PENDING_APPROVAL",
            soar_action_id="SOAR-ACT-001",
        )
        db.add(incident)

    if (settings.is_demo or settings.is_test) and not db.query(AlertModel).first():
        alerts = [
            AlertModel(
                id="ALT-901",
                org_id="ORG-CYBERSHARK",
                title="Brute Force Authentication Anomaly Detected",
                severity="high",
                category="Credential Access",
                source="Windows",
                asset_id="AST-002",
                asset_hostname="DESKTOP-001",
                mitre_tactic="Credential Access",
                mitre_technique="Brute Force: Password Guessing",
                technique_id="T1110.001",
                status="INVESTIGATING",
                confidence_score=94.0,
                evidence_ids=json.dumps(["EV-10234"]),
                description="5 failed authentication attempts observed within 180 seconds from IP 198.51.100.24.",
            ),
            AlertModel(
                id="ALT-902",
                org_id="ORG-CYBERSHARK",
                title="Suspicious Encoded PowerShell Execution",
                severity="critical",
                category="Execution",
                source="EDR",
                asset_id="AST-002",
                asset_hostname="DESKTOP-001",
                mitre_tactic="Execution",
                mitre_technique="Command and Scripting Interpreter: PowerShell",
                technique_id="T1059.001",
                status="OPEN",
                confidence_score=98.5,
                evidence_ids=json.dumps(["EV-10235"]),
                description="powershell.exe executed with obfuscated base64 payload and executionpolicy bypass flag.",
            ),
        ]
        db.add_all(alerts)

    if (settings.is_demo or settings.is_test) and not db.query(EvidenceModel).first():
        ev1 = EvidenceModel(
            id="EV-10234",
            org_id="ORG-CYBERSHARK",
            source_identity="DESKTOP-001/SecurityLog",
            source_type="Windows",
            spatial_scope="Internal HQ VLAN 4",
            temporal_scope="2026-10-25 21:14:00Z",
            content_hash_sha256=hashlib.sha256("EV10234-Payload-LogonFailureSequence".encode("utf-8")).hexdigest(),
            trust_score=97.0,
            associated_incidents=json.dumps(["INC-2026-0881"]),
            associated_assets=json.dumps(["AST-002"]),
            summary="Windows Event 4625 (Logon Failure) audit trail documenting brute force from 198.51.100.24.",
            raw_payload_sample='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><Computer>DESKTOP-001</Computer></System><EventData><Data Name="TargetUserName">administrator</Data><Data Name="IpAddress">198.51.100.24</Data><Data Name="Status">0xC000006D</Data></EventData></Event>',
        )
        ev2 = EvidenceModel(
            id="EV-10235",
            org_id="ORG-CYBERSHARK",
            source_identity="DESKTOP-001/Sysmon",
            source_type="EDR",
            spatial_scope="Internal HQ VLAN 4",
            temporal_scope="2026-10-25 21:18:22Z",
            content_hash_sha256=hashlib.sha256("EV10235-Sysmon-ProcessCreate-Powershell".encode("utf-8")).hexdigest(),
            trust_score=99.0,
            associated_incidents=json.dumps(["INC-2026-0881"]),
            associated_assets=json.dumps(["AST-002"]),
            summary="Sysmon Event 1 (Process Create) documenting powershell.exe invoking obfuscated payload.",
            raw_payload_sample='SYSMON: EventID=1 Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" CommandLine="powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAA=" ParentImage="C:\\Windows\\explorer.exe" User="DESKTOP-001\\administrator"',
        )
        db.add_all([ev1, ev2])

    if (settings.is_demo or settings.is_test) and not db.query(SOARActionModel).first():
        soar_action = SOARActionModel(
            id="SOAR-ACT-001",
            org_id="ORG-CYBERSHARK",
            title="Isolate Compromised Host DESKTOP-001",
            action_type="ISOLATE_ENDPOINT",
            target_entity="DESKTOP-001 (10.10.4.112)",
            target_type="ENDPOINT",
            incident_id="INC-2026-0881",
            ai_confidence=98.0,
            evidence_trust_score=97.5,
            supporting_evidence_ids=json.dumps(["EV-10234", "EV-10235"]),
            blast_radius_summary="Single endpoint affected. Isolates workstation from internal subnet while preserving SOC forwarder channel.",
            blast_radius_count=1,
            policy_rule="IR-004: Mandatory Containment for Verified Malicious Execution",
            policy_allowed=True,
            approval_status="PENDING_APPROVAL",
        )
        db.add(soar_action)

    if (settings.is_demo or settings.is_test) and not db.query(AuditEntryModel).first():
        audit_entry = AuditEntryModel(
            id="AUD-0001",
            org_id="ORG-CYBERSHARK",
            actor="System",
            actor_role="PLATFORM",
            action="DATABASE_INITIALIZED",
            entity_type="SYSTEM",
            entity_id="CYBERSHARK-CORE",
            hash_sha256=hashlib.sha256("CyberSharkSystemInit2026".encode("utf-8")).hexdigest(),
            status="VERIFIED",
            metadata_json=json.dumps({"version": "2.0.0", "environment": "Production-Enterprise"}),
        )
        db.add(audit_entry)

    db.commit()
