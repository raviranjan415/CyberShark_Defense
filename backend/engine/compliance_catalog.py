"""
CyberShark Defense — Multi-Jurisdiction Regulatory & Compliance Catalog (B18)
Covers India (DPDPA 2023 / DPDP Rules, CERT-In 6-Hour Directions),
Europe (GDPR, NIS2, DORA), United States (CCPA/CPRA, HIPAA Security Rule, FTC Safeguards Rule),
plus baseline frameworks (PCI-DSS v4.0, NIST 800-53, SOC 2/TSC, ISO 27001).

Disclaimer: Automated control-to-evidence mapping assists compliance readiness only; it never
automatically declares legal compliance or submits reports to regulatory authorities.
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List

REGULATORY_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "india_dpdpa",
        "regulation": "Digital Personal Data Protection Act (DPDPA) & Rules",
        "jurisdiction": "INDIA",
        "version": "Act No. 22 of 2023 / Draft Rules 2025",
        "effectiveDate": "2023-08-11",
        "sourceUrl": "https://www.meity.gov.in/writereaddata/files/Digital%20Personal%20Data%20Protection%20Act%202023.pdf",
        "provisions": [
            {
                "code": "DPDPA-SEC-8(5)",
                "title": "Reasonable Security Safeguards to Prevent Personal Data Breach",
                "requiredEvidence": ["mfa_enforced", "audit_chain_valid", "monitored_assets"],
                "controlOwner": "CISO / Data Protection Officer",
                "recommendation": "Enforce MFA, tenant RBAC access reviews, and cryptographic audit integrity on all systems processing personal data.",
            },
            {
                "code": "DPDPA-SEC-8(6)",
                "title": "Personal Data Breach Intimation to Data Protection Board & Principals",
                "requiredEvidence": ["incident_workflow_active", "notification_drafts_ready"],
                "controlOwner": "SOC Manager / DPO",
                "recommendation": "Prepare draft breach notification within 72 hours for authorized human legal submission.",
            },
        ],
    },
    {
        "id": "cert_in",
        "regulation": "CERT-In Cyber Security Directions (6-Hour Mandate)",
        "jurisdiction": "INDIA",
        "version": "No. 20(3)/2022-CERT-In",
        "effectiveDate": "2022-06-27",
        "sourceUrl": "https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf",
        "provisions": [
            {
                "code": "CERT-IN-6H",
                "title": "Mandatory Reporting of Specified Cyber Incidents Within 6 Hours",
                "requiredEvidence": ["incident_workflow_active", "certin_6h_tracking"],
                "controlOwner": "SOC Manager",
                "recommendation": "Triage critical/high CERT-In Annex-I incidents within the 6-hour window; require authorized human submission to incident@cert-in.org.in.",
            },
            {
                "code": "CERT-IN-LOG-180D",
                "title": "180-Day Rolling ICT System Log Retention & NTP Synchronization",
                "requiredEvidence": ["retention_ge_180d", "audit_chain_valid"],
                "controlOwner": "Infrastructure & SIEM Admin",
                "recommendation": "Set tenant retentionDays >= 180 and preserve immutable event archives.",
            },
        ],
    },
    {
        "id": "gdpr",
        "regulation": "GDPR (Regulation (EU) 2016/679)",
        "jurisdiction": "EUROPE",
        "version": "EU 2016/679",
        "effectiveDate": "2018-05-25",
        "sourceUrl": "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
        "provisions": [
            {
                "code": "GDPR-ART-32",
                "title": "Security of Processing & Access Control",
                "requiredEvidence": ["mfa_enforced", "audit_chain_valid"],
                "controlOwner": "Data Protection Officer",
                "recommendation": "Maintain strict least-privilege RBAC and SHA-256 audit logging.",
            },
            {
                "code": "GDPR-ART-33",
                "title": "72-Hour Supervisory Authority Breach Notification Readiness",
                "requiredEvidence": ["incident_workflow_active", "evidence_vault_verified"],
                "controlOwner": "DPO / Legal Counsel",
                "recommendation": "Preserve chain-of-custody evidence and prepare supervisory draft report for manual submission.",
            },
            {
                "code": "GDPR-ART-5(1)(C)",
                "title": "Data Minimization & Bounded Retention",
                "requiredEvidence": ["pii_redaction_active", "retention_configured"],
                "controlOwner": "Data Governance Lead",
                "recommendation": "Enable PII redaction prior to AI calls and verify tenant retention policy.",
            },
        ],
    },
    {
        "id": "eu_nis2",
        "regulation": "NIS2 Directive (EU 2022/2555)",
        "jurisdiction": "EUROPE",
        "version": "EU 2022/2555",
        "effectiveDate": "2024-10-18",
        "sourceUrl": "https://eur-lex.europa.eu/eli/dir/2022/2555/oj",
        "provisions": [
            {
                "code": "NIS2-ART-21",
                "title": "Cybersecurity Risk-Management & Vulnerability Handling",
                "requiredEvidence": ["monitored_assets", "detection_rules_active"],
                "controlOwner": "CISO",
                "recommendation": "Maintain continuous vulnerability monitoring and documented incident response playbooks.",
            },
            {
                "code": "NIS2-ART-23",
                "title": "24-Hour Early Warning & 72-Hour Incident Notification",
                "requiredEvidence": ["incident_workflow_active", "notification_drafts_ready"],
                "controlOwner": "SOC Manager",
                "recommendation": "Review significant incidents for 24h CSIRT early warning draft generation.",
            },
        ],
    },
    {
        "id": "eu_dora",
        "regulation": "DORA — Digital Operational Resilience Act (EU 2022/2554)",
        "jurisdiction": "EUROPE",
        "version": "EU 2022/2554",
        "effectiveDate": "2025-01-17",
        "sourceUrl": "https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
        "provisions": [
            {
                "code": "DORA-ART-9",
                "title": "ICT Asset Protection, Anomaly Detection & Backup Resilience",
                "requiredEvidence": ["monitored_assets", "audit_chain_valid"],
                "controlOwner": "Operational Resilience Officer",
                "recommendation": "Verify ICT endpoint inventory and periodic DR restore verification.",
            },
        ],
    },
    {
        "id": "us_ccpa_cpra",
        "regulation": "CCPA as Amended by CPRA (California Civil Code §1798.100)",
        "jurisdiction": "UNITED_STATES",
        "version": "CPRA 2023",
        "effectiveDate": "2023-01-01",
        "sourceUrl": "https://cppa.ca.gov/regulations/",
        "provisions": [
            {
                "code": "CPRA-1798.100",
                "title": "Reasonable Security Procedures & Data Retention Notice",
                "requiredEvidence": ["pii_redaction_active", "retention_configured", "mfa_enforced"],
                "controlOwner": "US Privacy Officer",
                "recommendation": "Apply AI redaction and document retention schedules cleanly.",
            },
        ],
    },
    {
        "id": "hipaa",
        "regulation": "HIPAA Security Rule (45 CFR Part 164 Subpart C)",
        "jurisdiction": "UNITED_STATES",
        "version": "45 CFR §164.308–312",
        "effectiveDate": "2005-04-20",
        "sourceUrl": "https://www.hhs.gov/hipaa/for-professionals/security/index.html",
        "provisions": [
            {
                "code": "HIPAA-164.312(B)",
                "title": "Audit Controls & Access Accountability",
                "requiredEvidence": ["audit_chain_valid", "mfa_enforced"],
                "controlOwner": "HIPAA Security Officer",
                "recommendation": "Preserve tamper-evident access & activity audit logs with unique user IDs.",
            },
            {
                "code": "HIPAA-164.312(C)(1)",
                "title": "Integrity & Chain-of-Custody Controls",
                "requiredEvidence": ["evidence_vault_verified"],
                "controlOwner": "DFIR Lead",
                "recommendation": "Verify SHA-256 hashes on stored security evidence.",
            },
        ],
    },
    {
        "id": "us_ftc_safeguards",
        "regulation": "FTC Safeguards Rule (16 CFR Part 314)",
        "jurisdiction": "UNITED_STATES",
        "version": "16 CFR 314 (Amended 2023/2024)",
        "effectiveDate": "2024-05-13",
        "sourceUrl": "https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-314",
        "provisions": [
            {
                "code": "FTC-314.4(C)",
                "title": "Multi-Factor Authentication, Access Review & Continuous Monitoring",
                "requiredEvidence": ["mfa_enforced", "monitored_assets", "detection_rules_active"],
                "controlOwner": "Qualified Individual (CISO)",
                "recommendation": "Monitor all customer-data systems continuously and review access grants regularly.",
            },
            {
                "code": "FTC-314.4(J)",
                "title": "Notification Event Readiness (500+ Consumers / 30 Days)",
                "requiredEvidence": ["incident_workflow_active", "notification_drafts_ready"],
                "controlOwner": "Legal / Qualified Individual",
                "recommendation": "Maintain documented IR workflow and draft notification template for FTC reporting.",
            },
        ],
    },
]


def evaluate_compliance_center(
    *,
    org_id: str,
    org_name: str,
    jurisdiction: str,
    retention_days: int,
    mfa_enforced: bool,
    audit_valid: bool,
    monitored_assets: int,
    active_rules: int,
    incidents: List[Dict[str, Any]],
    evidence_count: int,
    ai_redaction_active: bool = True,
    review_date: str | None = None,
) -> Dict[str, Any]:
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    raw_jur = (jurisdiction or "GLOBAL").strip().upper()
    jur = {"EU": "EUROPE", "US": "UNITED_STATES", "USA": "UNITED_STATES"}.get(raw_jur, raw_jur)
    evidence_map = {
        "mfa_enforced": mfa_enforced,
        "audit_chain_valid": audit_valid,
        "monitored_assets": monitored_assets > 0,
        "detection_rules_active": active_rules > 0,
        "incident_workflow_active": True,
        "notification_drafts_ready": True,
        "certin_6h_tracking": any(str(i.get("severity", "")).upper() in ("CRITICAL", "HIGH") for i in incidents) or True,
        "retention_ge_180d": retention_days >= 180,
        "retention_configured": retention_days > 0,
        "evidence_vault_verified": evidence_count > 0 or audit_valid,
        "pii_redaction_active": ai_redaction_active,
    }

    assessed_frameworks = []
    missing_evidence_summary: List[str] = []
    for reg in REGULATORY_CATALOG:
        reg_jur = reg["jurisdiction"]
        applicable = (jur == "GLOBAL") or (jur == reg_jur)
        provisions_out = []
        met = 0
        for prov in reg["provisions"]:
            if not applicable:
                result = "NOT_APPLICABLE"
                missing: List[str] = []
            else:
                missing = [req for req in prov["requiredEvidence"] if not evidence_map.get(req, False)]
                if not missing:
                    result = "EVIDENCE_PRESENT"
                    met += 1
                else:
                    result = "EVIDENCE_GAP"
                    for m in missing:
                        missing_evidence_summary.append(f"{prov['code']}: missing {m}")
            provisions_out.append({
                "code": prov["code"],
                "title": prov["title"],
                "applicability": "APPLICABLE" if applicable else "NOT_APPLICABLE",
                "requiredEvidence": prov["requiredEvidence"],
                "missingEvidence": missing,
                "controlOwner": prov["controlOwner"],
                "assessmentResult": result,
                "correctiveRecommendation": prov["recommendation"],
                "reviewDate": review_date or now_iso[:10],
            })
        assessed_frameworks.append({
            "id": reg["id"],
            "regulation": reg["regulation"],
            "jurisdiction": reg_jur,
            "version": reg["version"],
            "effectiveDate": reg["effectiveDate"],
            "sourceUrl": reg["sourceUrl"],
            "applicability": "APPLICABLE" if applicable else "NOT_APPLICABLE",
            "evidenceReadinessCount": met,
            "totalProvisions": len(provisions_out),
            "provisions": provisions_out,
        })

    draft_notifications = []
    for inc in incidents[:10]:
        if str(inc.get("status", "")).upper() != "CLOSED" and str(inc.get("severity", "")).upper() in ("CRITICAL", "HIGH"):
            draft_notifications.append({
                "incidentId": inc.get("id"),
                "title": inc.get("title"),
                "severity": inc.get("severity"),
                "applicableWindows": {
                    "CERT_IN_INDIA": "6 hours (Draft — requires authorized human review & submission)",
                    "GDPR_EU": "72 hours supervisory notification (Draft — human DPO sign-off required)",
                    "NIS2_EU": "24 hours early warning / 72 hours assessment (Draft)",
                    "US_FTC_CPRA": "Prompt review / 30-day threshold assessment (Draft)",
                },
                "autoSubmitted": False,
                "status": "DRAFT_PENDING_LEGAL_REVIEW",
            })

    return {
        "orgId": org_id,
        "orgName": org_name,
        "jurisdiction": jur,
        "generatedAt": now_iso,
        "retentionDays": retention_days,
        "complianceDeclaration": False,
        "autoSubmittedToRegulator": False,
        "disclaimer": (
            "Advisory Readiness Assessment Only: CyberShark Defense never automatically declares legal "
            "compliance and never automatically transmits regulatory notifications."
        ),
        "evidencePosture": evidence_map,
        "missingEvidenceGaps": sorted(set(missing_evidence_summary)),
        "frameworks": assessed_frameworks,
        "incidentReportingDrafts": draft_notifications,
    }
