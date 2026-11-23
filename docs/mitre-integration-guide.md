# CyberShark Defense AI — MITRE ATT&CK Enterprise v15.1 Integration Guide
**Document Identifier:** CSDS-DOC-MITRE-001  
**Version:** 1.0.0-PROD  
**Classification:** Unrestricted — SOC Operations & Threat Intelligence  
**Framework Version:** MITRE ATT&CK Enterprise v15.1

---

## 1. Overview & Architectural Alignment

CyberShark Defense AI integrates MITRE ATT&CK Enterprise v15.1 across detection engineering, alert triage, incident response, and forensic evidence graphing. Managed through `MITREService` (`backend.dfir.mitre_service`), the platform provides real-time coverage mapping, tactic attribution, and automated defensive gap detection.

---

## 2. ATT&CK Coverage & Visibility Engine

The platform tracks defensive coverage across the 14 standard ATT&CK enterprise tactics:
1. Reconnaissance (`TA0043`)
2. Resource Development (`TA0042`)
3. Initial Access (`TA0001`)
4. Execution (`TA0002`)
5. Persistence (`TA0003`)
6. Privilege Escalation (`TA0004`)
7. Defense Evasion (`TA0005`)
8. Credential Access (`TA0006`)
9. Discovery (`TA0007`)
10. Lateral Movement (`TA0008`)
11. Collection (`TA0009`)
12. Command and Control (`TA0011`)
13. Exfiltration (`TA0010`)
14. Impact (`TA0040`)

### 2.1 Coverage Scoring Methodology
Coverage for any given technique is calculated based on three factors:
- **Detection Rules:** Active CSQL detection rules monitoring relevant data sources.
- **Forensic Visibility:** Endpoint/network sensors capable of collecting required telemetry.
- **Historical Evidence:** Confirmed true-positive sightings in incident investigations.

---

## 3. Automated Gap Analysis & Remediation

The `MITREService.calculate_coverage()` API identifies organizational detection blindspots:
- **Low Coverage Flagging:** Any tactic with less than 20% rule coverage is flagged as a high-priority risk.
- **Sensor Deficiency Alerts:** If a technique requires Windows Event Log 4688 (Process Creation) but relevant forwarders are missing, CyberShark alerts administrators via the System Health console.
- **Pre-Built Rule Recommendations:** The engine recommends tuned CSQL detection templates to instantly close discovered visibility gaps.

---

## 4. Evidence Graph Integration

Every mapped MITRE technique is incorporated into the interactive Evidence Graph as a dedicated node type (`Technique`), with directional edges linking back to malicious processes, C2 IP addresses, and compromised user identities.
