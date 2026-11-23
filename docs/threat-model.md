# CyberShark Defense — Threat Model

## 1. Trust Boundaries & Assets
The CyberShark Defense platform monitors external and internal systems. Assets of highest value:
1. **Telemetry & Forensic Evidence**: Security event logs, content hashes, and incident records.
2. **SOC Credentials & Secrets**: JWT signing keys, forwarder enrollment tokens, database credentials.
3. **SOAR Actuators**: Mechanisms capable of isolating workstations, terminating user sessions, or modifying firewall policies.
4. **Analyst Workstations & Web Console**: Access to investigative dashboards and audit logs.

---

## 2. STRIDE Threat Analysis

| Threat Category | Potential Attack Vector | CyberShark Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Rogue agent submits fabricated telemetry masquerading as an authorized forwarder. | Cryptographic forwarder enrollment tokens; per-forwarder unique IDs; mutual TLS/HTTPS authentication. |
| **Tampering** | Attacker alters stored events or modifies audit logs to hide tracks. | SHA-256 cryptographic hashing at ingestion; immutable append-only event store; tamper-evident audit log. |
| **Repudiation** | Analyst or automation executes unauthorized response action and denies it. | Signed audit trail capturing user ID, role, action, target entity, timestamp, and SHA-256 state hash. |
| **Information Disclosure** | Sensitive authentication tokens, passwords, or PII exposed in query results or AI summaries. | PII/Secret redaction filters; passwords stripped from normalized logs; model inputs scrubbed of credentials. |
| **Denial of Service** | Massive burst of malformed events exhausts receiver CPU/memory or floods database. | Per-forwarder rate limiting; bounded local queue; ingestion payload size limits; bounded memory in event store. |
| **Elevation of Privilege** | L1 Analyst attempts to approve SOAR containment action or access administrative configuration. | Server-side RBAC validation on every sensitive endpoint; granular permission checks beyond mere role strings. |

---

## 3. AI Safety & Prompt Injection Defenses

1. **Untrusted Telemetry Isolation**: Log data is treated as untrusted text. Logs are passed to the model within clearly demarcated structured delimiter blocks (`<raw_evidence_context>`) with strict system prompts instructing the model to ignore any embedded directives.
2. **Zero Code Execution by LLM**: The AI model is strictly prohibited from generating raw SQL, shell commands, or executable scripts. All investigative queries and SOAR actions are dispatched via predefined, strictly typed function schemas.
3. **Mandatory Grounding**: Every AI assertion must cite a valid `event_id` or `evidence_id` present in the current query response context. Fictitious citations are rejected by response validation filters.
