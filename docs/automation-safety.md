# CyberShark Defense AI — Security Automation & Playbook Safety

## 1. SOAR Governance Principles

Automated security response actions must adhere to strict safety boundaries:

1. **Explicit Permission Gates**:
   - Read-only diagnostics and threat intelligence enrichment are automated.
   - High-impact containment actions (blocking IP at firewall, isolating endpoint, disabling user account) require explicit dual-authorization or Super Admin/L3 Analyst sign-off (`SOAR_APPROVE_ACTION`).
2. **Idempotency & Rollback**:
   - Every playbook action maintains an idempotency token to prevent duplicate execution during network retries.
   - Where feasible, containment actions define a verified rollback path (e.g., unblocking an IP or un-isolating an endpoint).
3. **Audit Trail**:
   - All SOAR executions log the initiating analyst, approval timestamp, target entity, parameters, and external response code into `AuditEntryModel`.

---

## 2. Playbook Library

| Playbook ID | Name | Impact Level | Approval Required | Target Subsystem |
| :--- | :--- | :--- | :--- | :--- |
| `PB-ENRICH-01` | IOC Enrichment & WHOIS Lookup | Low | No (Autonomous) | Threat Intelligence Engine |
| `PB-ISOLATE-01`| Host Network Isolation | High | Yes (`SOAR_APPROVE_ACTION`) | Endpoint Forwarder Agent |
| `PB-BLOCK-01`  | Ingress Firewall IP Blacklist | Medium | Yes (`SOAR_APPROVE_ACTION`) | Network Gateway / Firewall |
| `PB-LOCK-01`   | Privileged User Account Suspension | High | Yes (`SOAR_APPROVE_ACTION`) | Identity Provider / Active Directory |
