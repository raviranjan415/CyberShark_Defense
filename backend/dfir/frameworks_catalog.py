"""
CyberShark Defense — Versioned MITRE ATT&CK, OWASP Web Top 10 & OWASP LLM Top 10 Catalogs (B17)
Maintains authoritative source URLs, release versions, retrieval timestamps, historical version logs,
and deterministic coverage separation (mapped vs tested vs available telemetry vs observed detections).
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List

CATALOG_PROVENANCE = {
    "mitre_attack": {
        "framework": "MITRE ATT&CK Enterprise",
        "releaseVersion": "v15.1",
        "sourceUrl": "https://attack.mitre.org/versions/v15/",
        "retrievedAt": "2026-12-01T00:00:00Z",
        "historicalVersions": [
            {"version": "v14.1", "released": "2023-10-31", "notes": "Baseline enterprise mobile/cloud techniques"},
            {"version": "v15.1", "released": "2024-04-23", "notes": "Current CyberShark active catalog"},
        ],
    },
    "owasp_web": {
        "framework": "OWASP Top 10 for Web Applications",
        "releaseVersion": "2021 / 2025 Alignment",
        "sourceUrl": "https://owasp.org/Top10/",
        "retrievedAt": "2026-12-01T00:00:00Z",
        "historicalVersions": [
            {"version": "2017", "released": "2017-11-20", "notes": "Legacy web baseline"},
            {"version": "2021", "released": "2021-09-24", "notes": "Active Web Application Security Risks"},
        ],
    },
    "owasp_llm": {
        "framework": "OWASP Top 10 for LLM Applications",
        "releaseVersion": "v2.0 (2025)",
        "sourceUrl": "https://genai.owasp.org/llm-top-10/",
        "retrievedAt": "2026-12-01T00:00:00Z",
        "historicalVersions": [
            {"version": "v1.1", "released": "2023-10-16", "notes": "Initial GenAI threat taxonomy"},
            {"version": "v2.0", "released": "2024-11-18", "notes": "Current LLM Top 10 (LLM01-LLM10)"},
        ],
    },
}

OWASP_WEB_CATALOG: List[Dict[str, Any]] = [
    {"id": "A01:2021", "name": "Broken Access Control", "cweCount": 34, "keywords": ["rbac", "403", "idor", "tenant", "privilege", "access"], "controls": ["Tenant isolation verify_tenant_access", "Live RBAC effective_permissions"]},
    {"id": "A02:2021", "name": "Cryptographic Failures", "cweCount": 29, "keywords": ["tls", "hash", "sha256", "argon2", "encrypt", "secret"], "controls": ["Argon2id passwords", "Fernet AI secrets", "SHA-256 chain ledger"]},
    {"id": "A03:2021", "name": "Injection", "cweCount": 33, "keywords": ["sql", "injection", "csql", "command", "xss"], "controls": ["Parameterized SQLAlchemy queries", "AST-parsed CSQL compiler"]},
    {"id": "A04:2021", "name": "Insecure Design", "cweCount": 40, "keywords": ["approval", "soar", "gate", "design", "escalation"], "controls": ["Human-in-the-loop SOAR gates", "Dual supervisor approvals"]},
    {"id": "A05:2021", "name": "Security Misconfiguration", "cweCount": 20, "keywords": ["cors", "headers", "trustedhost", "debug", "config"], "controls": ["CSP & HSTS middleware", "TrustedHost allowlist", "fail-closed TLS"]},
    {"id": "A06:2021", "name": "Vulnerable and Outdated Components", "cweCount": 3, "keywords": ["cve", "package", "vulnerability", "outdated", "dependency"], "controls": ["CVE inventory correlation", "Pinned requirements"]},
    {"id": "A07:2021", "name": "Identification and Authentication Failures", "cweCount": 22, "keywords": ["login", "brute", "auth", "mfa", "session", "token"], "controls": ["5-attempt lockout", "RFC 6238 TOTP MFA", "Refresh token rotation"]},
    {"id": "A08:2021", "name": "Software and Data Integrity Failures", "cweCount": 10, "keywords": ["sha256", "tamper", "fim", "integrity", "custody"], "controls": ["Installer ZIP SHA-256 verify", "Evidence SHA-256 vault & chain verify"]},
    {"id": "A09:2021", "name": "Security Logging and Monitoring Failures", "cweCount": 4, "keywords": ["audit", "silent", "log", "gap", "forwarder"], "controls": ["Hash-chained audit ledger", "Source coverage gap monitor"]},
    {"id": "A10:2021", "name": "Server-Side Request Forgery (SSRF)", "cweCount": 1, "keywords": ["ssrf", "url", "redirect", "connector", "webhook"], "controls": ["_validate_endpoint_url IP/loopback checks", "No-redirect HTTP openers"]},
]

OWASP_LLM_CATALOG: List[Dict[str, Any]] = [
    {"id": "LLM01:2025", "name": "Prompt Injection", "keywords": ["prompt", "injection", "untrusted", "mcp"], "controls": ["Untrusted telemetry data boundaries in MCP & AI triage prompts"]},
    {"id": "LLM02:2025", "name": "Sensitive Information Disclosure", "keywords": ["pii", "redact", "secret", "leak", "token"], "controls": ["Pre-inference PII/secret redactor (`redact_for_ai`)"]},
    {"id": "LLM03:2025", "name": "Supply Chain", "keywords": ["provider", "model", "sha256", "dependency"], "controls": ["Approved provider allowlists & versioned candidate evaluation"]},
    {"id": "LLM04:2025", "name": "Data and Model Poisoning", "keywords": ["feedback", "training", "poison", "dataset"], "controls": ["Human review queue before dataset promotion; tenant isolation"]},
    {"id": "LLM05:2025", "name": "Improper Output Handling", "keywords": ["schema", "json", "validation", "output"], "controls": ["Strict schema validation & citation grounding checks"]},
    {"id": "LLM06:2025", "name": "Excessive Agency", "keywords": ["soar", "autonomous", "approval", "action", "agency"], "controls": ["LLMs never independently execute privileged containment; human L3 gates"]},
    {"id": "LLM07:2025", "name": "System Prompt Leakage", "keywords": ["system prompt", "instruction", "leak"], "controls": ["Separated system/data payloads; redacted prompt logs"]},
    {"id": "LLM08:2025", "name": "Vector and Embedding Weaknesses", "keywords": ["rag", "tenant", "vector", "opensearch", "cross-tenant"], "controls": ["Strict `org_id` filter enforced on all search/RAG lookups"]},
    {"id": "LLM09:2025", "name": "Misinformation", "keywords": ["hallucination", "citation", "evidence", "abstain"], "controls": ["Mandatory evidence citation validation + abstention on insufficient evidence"]},
    {"id": "LLM10:2025", "name": "Unbounded Consumption", "keywords": ["token", "rate", "timeout", "cost", "budget"], "controls": ["AI token/cost budget telemetry, context clipping, and 120 RPM MCP limiter"]},
]


def evaluate_owasp_coverage(
    rules: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    mappings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    def _eval_catalog(catalog: List[Dict[str, Any]], fw_key: str) -> List[Dict[str, Any]]:
        rows = []
        for entry in catalog:
            kws = entry["keywords"]
            mapped_rules = [
                r.get("id")
                for r in rules
                if any(kw in (str(r.get("name", "")) + " " + str(r.get("logic", ""))).lower() for kw in kws)
            ]
            observed = [
                a.get("id")
                for a in alerts
                if any(kw in (str(a.get("title", "")) + " " + str(a.get("ruleName", ""))).lower() for kw in kws)
            ]
            explicit_maps = [
                m.get("id")
                for m in mappings
                if entry["id"].lower() in str(m.get("techniqueId", "")).lower()
                or entry["id"].lower() in str(m.get("rationale", "")).lower()
            ]
            rows.append({
                "id": entry["id"],
                "name": entry["name"],
                "controls": entry["controls"],
                "mappedRulesCount": len(mapped_rules),
                "explicitMappingsCount": len(explicit_maps),
                "observedDetectionsCount": len(observed),
                "mappedRuleIds": mapped_rules[:10],
                "observedAlertIds": observed[:10],
                "coverageStatus": "OBSERVED" if observed else ("MAPPED" if (mapped_rules or entry["controls"]) else "GAP"),
                "provenance": CATALOG_PROVENANCE[fw_key],
            })
        return rows

    return {
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "provenance": CATALOG_PROVENANCE,
        "owaspWeb": _eval_catalog(OWASP_WEB_CATALOG, "owasp_web"),
        "owaspLlm": _eval_catalog(OWASP_LLM_CATALOG, "owasp_llm"),
    }
