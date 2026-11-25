# Four-Product Functional Benchmark (Internal Engineering Reference)

**Classification:** INTERNAL ENGINEERING BENCHMARK ONLY — Do not include competitor names, trademarks, or product terminology in CyberShark customer-facing UI, branding, or documentation.  
**Target Customer Profile:** Commercial organizations (51–200 employees).  
**Reference Products (GA Capabilities):**
1. **Splunk Enterprise Security (ES)** (on-prem / Splunk Cloud Platform + ES add-on license)
2. **Microsoft Sentinel** (cloud-native SaaS on Azure Monitor / Log Analytics)
3. **Wazuh** (open-source / enterprise agent + server + indexer, on-prem or cloud)
4. **IBM QRadar SIEM** (on-prem / QRadar Cloud, license by EPS/FPM; QRadar SOAR requires separate add-on/license)

> **Availability Legend:** `GA` = Generally Available | `ADDON` = Requires separate license/module | `CLOUD` = Cloud-only | `ONPREM` = On-prem / self-hosted | `EXT` = External integration required.

---

## A. Data Collection
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| Endpoint agents | GA (Universal Forwarder) | GA (Azure Monitor Agent / Defender) | GA (Wazuh Agent: Win/Linux/macOS) | GA (WinCollect; Linux via syslog/auditd) |
| Agentless collection | GA (WMI/WinRM/HEC/Syslog) | GA (CEF/Syslog AMA forwarder, API) | GA (Agentless SSH monitoring) | GA (Protocol-based: JDBC, SFTP, SNMP, Syslog) |
| Windows / Linux / Syslog | GA | GA | GA | GA |
| Network / Firewall / DNS / DHCP / VPN / Proxy | GA (via Splunk Connect for Syslog & TAs) | GA (Data Connectors / CCF / AMA) | GA (Syslog + decoder rulesets) | GA (DSM / Log Source Extensions) |
| Cloud audit & IdP | GA (Splunk Add-on for AWS/Azure/GCP/Okta) | GA (Native Entra ID, AWS, GCP connectors) | GA (AWS/Azure/GCP wodles) | GA (Cloud DSMs + API pollers) |
| HTTP / Webhook / API ingestion | GA (HTTP Event Collector - HEC) | GA (Logs Ingestion API / DCE / DCR) | GA (Integration scripts / API) | GA (HTTP Receiver protocol) |
| Centralized agent config & health | GA (Deployment Server + Monitoring Console) | GA (Data Collection Rules - DCR + Heartbeat) | GA (`agent.conf` centralized groups + API) | GA (WinCollect console + System Health) |
| Agent upgrades | GA (via Deployment Server / packages) | GA (Azure VM extension auto-upgrade) | GA (Remote `wazuh-control` / WPK upgrade) | GA (WinCollect remote patch) |

## B. Search & Analytics
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| Full-text & field search | GA (SPL inverted index) | GA (KQL full-text + schema columns) | GA (OpenSearch DSL / Lucene) | GA (AQL indexed properties) |
| Advanced query language | GA (SPL - Search Processing Language) | GA (KQL - Kusto Query Language) | GA (Lucene / DQL / OpenSearch SQL) | GA (AQL - Ariel Query Language) |
| Autocomplete & syntax highlighting | GA | GA (KQL IntelliSense) | GA (DQL/Dashboards autocomplete) | GA (AQL editor assist) |
| Saved searches, scheduling & cancellation | GA | GA (Saved queries, Alert rules, cancel) | GA (Saved searches, Dashboards) | GA (Saved searches, cancel) |
| Aggregations, timecharts & lookups | GA (`stats`, `timechart`, `lookup`) | GA (`summarize`, `bin`, `externaldata`) | GA (OpenSearch aggregations) | GA (`GROUP BY`, Reference Sets/Maps) |
| Data models / Schema normalization | GA (CIM - Common Information Model) | GA (ASIM - Advanced Security Info Model) | GA (Wazuh ECS-aligned fields) | GA (QRadar Event Categories / QID) |
| Search RBAC & export | GA (Role index/srchFilter + CSV/JSON) | GA (Table-level RBAC + CSV export) | GA (RBAC + CSV export) | GA (Security Profiles + CSV/XML export) |

## C. Detection Engineering
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| Correlation, threshold & sequence rules | GA (Correlation Searches) | GA (Scheduled / NRT Analytics Rules) | GA (XML Decoders + Rules + CDB lists) | GA (CRE - Custom Rule Engine) |
| Risk-based alerting (RBA) & entity scoring | GA (Risk Framework / Risk Index) | GA (Entity Behavior / Fusion) | PARTIAL (Rule levels 0–15) | GA (Sense Analytics / Offense magnitude) |
| Rule versioning, testing & FP tuning | GA (ES Content Mgmt + Suppression) | GA (Content Hub + Automation rules) | GA (Custom `local_rules.xml` + `wazuh-logtest`) | GA (CRE rule test + Building Blocks) |
| MITRE ATT&CK & TI matching | GA (Threat Intelligence Framework) | GA (Threat Intelligence + ATT&CK blade) | GA (MITRE module + CDB IOC lists) | GA (Reference Sets + Use Case Manager) |

## D. Endpoint & Host Protection
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| Endpoint inventory & process monitoring | EXT (requires EDR TA, e.g., Sysmon/CS) | EXT (via Microsoft Defender for Endpoint) | GA (Syscollector + Sysmon/Auditd) | EXT (via EDR DSM / QRadar EDR) |
| File Integrity Monitoring (FIM) | EXT (OSSEC/Sysmon/UF fschange) | EXT (Defender / AMA Change Tracking) | GA (Syscheck real-time FIM) | EXT (Host agent / FIM log source) |
| Vulnerability & Config Assessment (SCA) | EXT (Qualys/Tenable/Nessus TAs) | EXT (Defender Vulnerability Mgmt) | GA (Vulnerability Detector + CIS SCA) | ADDON (QRadar Vulnerability Manager) |
| Malware / Rootkit / Active Response | EXT (SOAR / EDR integration) | EXT (Defender for Endpoint) | GA (Rootcheck + YARA + Active Response) | EXT (QRadar EDR / SOAR) |

## E. Network Analytics
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| Flow analytics & protocol visibility | GA (Splunk Stream / NetFlow TAs) | GA (NSG Flow Logs / ASIM Network) | EXT (Suricata / Zeek log ingestion) | GA (QFlow / NetFlow / IPFIX native) |
| DNS investigation & anomaly detection | GA (DNS data model) | GA (ASIM DNS + TI matching) | EXT (via DNS/Suricata logs) | GA (QRadar DNS Analyzer / Flows) |

## F. Threat Intelligence
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| IOC management & STIX/TAXII | GA (TAXII client + Threat Lists) | GA (STIX/TAXII Data Connector + TI blade) | GA (CDB lists + VirusTotal/MISP scripts) | ADDON (Threat Intelligence App + TAXII) |
| Confidence, expiration & campaign context | GA (Weighting + retention) | GA (Confidence + ValidUntil) | EXT (via MISP / OpenCTI) | GA (Reference Set TTL) |

## G. Incident Management
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| Triage, grouping, assignment & notes | GA (Incident Review / Notable Events) | GA (Incidents queue + Grouping) | PARTIAL (Dashboard / external ticketing) | GA (Offenses + Notes + Assignment) |
| Investigation timeline, tasks, SLA & closure | GA (Investigation Workbench + SLAs) | GA (Tasks + Activity log + Close reason) | EXT (requires TheHive / Shuffle / Jira) | ADDON (Case Management in QRadar SOAR) |

## H. Automation & Response (SOAR)
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| Playbooks, branches, approvals & rollback | ADDON (Splunk SOAR - separate license) | GA (Azure Logic Apps Playbooks) | PARTIAL (Active Response + Shuffle EXT) | ADDON (IBM QRadar SOAR - separate) |
| Retries, timeouts & execution history | ADDON (Splunk SOAR) | GA (Logic Apps run history + retries) | PARTIAL (Active response timeout) | ADDON (QRadar SOAR) |

## I. Governance & Administration
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| RBAC, tenant isolation, MFA/SSO (SAML/OIDC) | GA | GA (Entra ID RBAC, MFA, Lighthouse) | GA (OpenSearch Security RBAC/SAML) | GA (User Roles, Domains, SAML/LDAP) |
| Audit logs, retention, archiving & backup | GA (SmartStore / Index retention) | GA (Log Analytics Archive + Workspace) | GA (Index State Management - ISM) | GA (Retention Buckets + Config Backup) |

## J. Advanced Security Operations
| Capability | Splunk ES | Microsoft Sentinel | Wazuh | IBM QRadar |
| :--- | :--- | :--- | :--- | :--- |
| UEBA & behavioral anomaly detection | ADDON (Splunk UBA) | GA (UEBA built-in) | EXT | ADDON (QRadar UBA app) |
| Threat hunting & visibility gap tracking | GA (ES Content + MITRE) | GA (Hunting notebooks + MITRE blade) | GA (Discover + MITRE) | GA (Use Case Manager) |
| Forensic integration | EXT / ADDON (Splunk SOAR) | EXT (Defender Live Response) | PARTIAL (Agent active response) | EXT (QRadar Incident Forensics ADDON) |
