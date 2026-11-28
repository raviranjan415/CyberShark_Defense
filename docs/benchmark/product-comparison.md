# CyberShark Defense AI — Four-Product Enterprise Benchmark (Priority 1, Step 1)

**Classification:** INTERNAL ENGINEERING BENCHMARK ONLY  
**Reference Products (GA Capabilities):**
1. **Splunk Enterprise Security (ES)** (Splunk Enterprise / Cloud + ES Premium App)
2. **Microsoft Sentinel** (Azure Cloud-native SIEM + SOAR via Logic Apps)
3. **IBM QRadar SIEM** (On-Premises / QRadar Cloud; QRadar SOAR separate add-on)
4. **Wazuh** (Open-Source / Enterprise Unified XDR & SIEM: Agent + Server + Indexer)

---

## Detailed Subfeature & Deployment Comparison

| Domain | Splunk ES | Microsoft Sentinel | IBM QRadar | Wazuh |
| :--- | :--- | :--- | :--- | :--- |
| **Ingestion & Collection** | Universal Forwarder, HEC (HTTP Event Collector), Syslog (SC4S), Modular Inputs (TAs). License: GB/day or vCPU. | Azure Monitor Agent (AMA), Logs Ingestion API (DCE/DCR), CEF/Syslog forwarder, CCF Cloud Connectors. Cloud-only. | WinCollect, Protocol DSMs (Syslog, JDBC, HTTP Receiver, SFTP). License: EPS/FPM. | Wazuh Agent (Win/Linux/macOS), Syslog, Agentless SSH, Cloud Wodles. Apache 2.0/GPLv2. |
| **Search & Analytics** | SPL (Search Processing Language), Inverted Index, CIM Data Models, Search History, Scheduled Searches & Alerts, Autocomplete. | KQL (Kusto Query Language), ASIM Schema, Query History, Scheduled/NRT Rules, IntelliSense. | AQL (Ariel Query Language), Indexed Properties, Reference Sets, Saved Searches. | OpenSearch DSL/DQL, ECS-aligned Indexer, Saved Searches & Dashboards. |
| **Detection & UEBA** | Correlation Searches, Risk-Based Alerting (RBA), Risk Index, Splunk UBA (ADDON). | Analytics Rules, Entity Behavior (UEBA GA), Fusion ML correlation. | Custom Rule Engine (CRE), Sense Analytics (Offense Magnitude), QRadar UBA (ADDON). | XML Decoders/Rules, CDB IOC Lists, Rule Levels 0–15; UEBA requires EXT. |
| **Endpoint, FIM & SCA** | EXT via EDR TAs & UF `fschange`. | EXT via Microsoft Defender for Endpoint / AMA Change Tracking. | EXT via EDR / Host DSM; Vulnerability Manager (ADDON). | Native Syscollector, Syscheck (FIM), CIS SCA, Rootcheck, Vulnerability Detector. |
| **Incident, Case & SOAR** | Notable Events, Investigation Workbench; Splunk SOAR (Separate License). | Incidents, Tasks, Activity Log, Logic Apps Playbooks (GA). | Offenses, Notes; QRadar SOAR / Incident Forensics (Separate Add-on). | Alert Dashboard + Active Response; Case Mgmt & Playbooks via TheHive/Shuffle (EXT). |
| **IAM, Retention & Backup** | Native RBAC, SAML/LDAP, SmartStore Index Retention, Config Backup. | Entra ID RBAC/MFA/SSO, Log Analytics Archive/Retention. | Security Profiles, Domains, SAML/LDAP, Retention Buckets, Nightly Backup. | OpenSearch Security RBAC/SAML, Index State Management (ISM) Retention. |
