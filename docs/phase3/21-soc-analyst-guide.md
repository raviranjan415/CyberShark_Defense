# CyberShark Defense — SOC Analyst Operational Guide

## 1. End-to-End Investigation Workflow
1. **Live Monitoring & Coverage Check (`/live-monitor`, `/forwarders`):** Confirm endpoint `healthState` is `HEALTHY` (not merely `CONNECTED`), verify all 7 pipeline timestamps and `missingEvents == 0` via Source Diagnostics -> Reconciliation, and monitor incoming WebSocket telemetry.
2. **Search, Hunt & Pivot (`/search`, `/logs`, `/threat-hunting`, `/ai-search`):**
   - Execute **CSQL v2** queries (`FROM events WHERE severity = "high" AND host.name = "SRV-01" GROUP BY user.name COUNT()`), use the Visual Query Builder, or translate Natural Language questions (inspecting generated CSQL before running).
   - Run the 17 built-in MITRE ATT&CK Threat Hunts and bookmark critical log rows; promote bookmarks straight into Incidents.
3. **AI Triage & Alert Fatigue Reduction (`/ai-triage`):**
   - Alerts sharing host/user/source/technique/severity collapse into 15-minute review groups while keeping every original alert accessible.
   - Click **Analyze Evidence** to inspect linked log provenance; record human dispositions (`TRUE_POSITIVE`, `FALSE_POSITIVE`, `UNCERTAIN`) with rationale, and review AI Precision/Recall/F1 + drift indicators under the AI Performance panel.
   - Never rely on AI opinions to discard critical alerts; AI never auto-closes incidents or runs containment.
4. **Incident Management (`/incidents`, `/investigations`):**
   - Track incidents across all 9 states (`NEW -> TRIAGED -> ASSIGNED -> IN_PROGRESS -> CONTAINMENT -> ERADICATION -> RECOVERY -> CLOSED -> REOPENED`).
   - Record ownership handoffs, investigation comments, remediation checklists, merge duplicate cases cleanly, and select mandatory closure classification (`True Positive`, `Benign Positive`, `False Positive`).
   - Generate Level-Gated **AI Inventory & History Reports** inside Investigations (`PENDING_ALLOWANCE -> allow -> GENERATED -> Export PDF/JSON/Markdown`).
5. **DFIR Vault & Bounded Evidence Graph (`/evidence`, `/evidence-graph`):**
   - Upload forensic artifacts (up to `100 MB` streamed into `0o444` read-only storage), verify SHA-256 chain of custody, and mint bounded time/download-limited custody links (`access-link`).
   - Inspect interactive `O(V+E)` entity graphs (`host`, `user`, `src_ip`, `process`, `file`, `cve`, `mitre`), filter by epistemic status (`CONFIRMED_OBSERVATION` requires `evidenceIds`), step kill-chain timelines (`Prev`/`Next`), and pivot directly to CSQL.
6. **Internal SOC Collaboration & Controlled SOAR (`/soc-chat`, `/playbooks`):**
   - Share signed reports, incidents, evidence, and CSQL pivots natively inside `DIRECT`, `TEAM`, `DEPARTMENT`, `ANNOUNCEMENT`, or `INVESTIGATION` war rooms (no 3rd-party chat leakage).
   - Execute Visual DAG Playbooks or SOAR containment (`Dry-Run Preview -> Human Approval Gate -> Optional Supervisor Dual Approval -> Active Response -> Verify Outcome`). Use **Emergency Stop** immediately if runaway containment must be frozen (`HTTP 423`).
7. **Compliance Reporting & Cryptographic Audit (`/reports`, `/audit`):**
   - Generate any of `18` report templates across `PDF`, `CSV`, `JSON`, `HTML`, or `DOCX`, pass `DRAFT -> REVIEWED` review gate, and click **Verify Audit Chain Integrity** (`GET /api/v1/audit/verify`).
