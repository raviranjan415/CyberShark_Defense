import datetime
import json
import threading
from typing import Dict, List, Any, Optional
from collections import defaultdict
from backend.database.session import SessionLocal
from backend.database.models import AlertModel, AssetModel, IncidentModel, EvidenceModel, ThreatIntelligenceModel as ThreatIndicatorModel, DetectionRuleModel
from backend.api.routers.threats import THREAT_INDICATORS

class DetectionEngine:
    """
    Deterministic Security Detection and Sliding-Window Correlation Engine.
    Executes real-time behavioral correlation on ingested security telemetry.
    """
    def __init__(self):
        self.lock = threading.RLock()
        
        # State tracking for sliding windows
        # source_ip -> list of (timestamp_epoch, event_id, user)
        self._auth_failures: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        # source_ip -> list of (timestamp_epoch, destination_port)
        self._port_scans: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        
        # Deduplication cache: rule_id + entity_key -> last_alert_epoch
        self._dedup_cache: Dict[str, float] = {}
        self.dedup_window_seconds = 180  # 3 minutes
        # Governed suppression filters (approved by detection engineers only)
        self._suppression_filters: List[Dict[str, str]] = []

    def add_suppression_filter(self, rule_id: str, field: str, contains_value: str, org_id: str = "ORG-CYBERSHARK"):
        with self.lock:
            self._suppression_filters.append({
                "rule_id": rule_id,
                "field": field,
                "value": contains_value.lower(),
                "org_id": org_id,
            })

    def _is_suppressed(self, rule_id: str, event: Dict[str, Any], org_id: str) -> bool:
        for sf in self._suppression_filters:
            if sf["rule_id"] == rule_id and sf["org_id"] == org_id:
                ev_val = str(event.get(sf["field"]) or event.get("rawLog") or "").lower()
                if sf["value"] in ev_val:
                    return True
        return False

    def process_event(self, event: Dict[str, Any]):
        """Evaluate deterministic rules against a single incoming event."""
        if not event or not isinstance(event, dict):
            return
        with self.lock:
            now_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()
            event_type = (event.get("eventType") or event.get("event_type") or "").lower()
            source_ip = event.get("sourceIp") or event.get("source_ip") or "unknown"
            user = event.get("user") or "unknown"
            host = event.get("host") or "unknown"
            event_id = event.get("id") or "UNKNOWN"
            org_id = event.get("orgId") or event.get("org_id") or "ORG-CYBERSHARK"
            raw_log = (event.get("rawLog") or "").lower()

            # Clean expired state in sliding windows
            self._prune_state(now_epoch)

            # Rule 1: Brute Force Authentication Failure
            if "fail" in event_type or "failed login" in event_type or "4625" in raw_log:
                self._auth_failures[source_ip].append({
                    "time": now_epoch,
                    "event_id": event_id,
                    "user": user,
                    "host": host,
                })
                recent_failures = self._auth_failures[source_ip]
                if len(recent_failures) >= 5:
                    self._trigger_alert(
                        rule_id="DET-AUTH-001",
                        title=f"Brute Force Authentication Anomaly from {source_ip}",
                        severity="high",
                        category="Credential Access",
                        source=event.get("source", "Windows"),
                        host=host,
                        evidence_ids=[f["event_id"] for f in recent_failures[-5:]],
                        description=f"Observed {len(recent_failures)} failed authentications targeting {user} from IP {source_ip} within 300 seconds.",
                        mitre_tactic="Credential Access",
                        mitre_technique="Brute Force",
                        technique_id="T1110.001",
                        entity_key=source_ip,
                        org_id=org_id,
                    )

            # Rule 2: Successful Login After Multiple Failures
            if "success" in event_type or "ssh session authenticated" in event_type or "4624" in raw_log:
                recent_failures = self._auth_failures.get(source_ip, [])
                if len(recent_failures) >= 3:
                    evidence = [f["event_id"] for f in recent_failures] + [event_id]
                    self._trigger_alert(
                        rule_id="DET-AUTH-002",
                        title=f"Successful Logon Following Multiple Failures from {source_ip}",
                        severity="critical",
                        category="Initial Access",
                        source=event.get("source", "Identity/IAM"),
                        host=host,
                        evidence_ids=evidence,
                        description=f"Successful authentication by user {user} from IP {source_ip} immediately following {len(recent_failures)} failed attempts.",
                        mitre_tactic="Initial Access",
                        mitre_technique="Valid Accounts",
                        technique_id="T1078.002",
                        entity_key=source_ip,
                        org_id=org_id,
                    )
                    # Reset failure count after alert to avoid repeated alerts
                    self._auth_failures[source_ip] = []

            # Rule 3: Context-Aware Suspicious Process Execution (PowerShell / Command line)
            # Evaluates command-line flags, parent process ancestry, and known benign admin activity
            high_risk_patterns = [
                "-enc", "encodedcommand", "downloadstring", "invoke-expression",
                "iex ", "certutil -urlcache", "vssadmin delete shadows",
                "whoami /priv", "mimikatz",
            ]
            benign_admin_markers = [
                "get-winevent", "cybershark", "microsoft.powershell",
                "windowsupdate", "sccm", "ansible-playbook",
            ]
            untrusted_parents = ["winword.exe", "excel.exe", "outlook.exe", "mshta.exe", "wscript.exe"]
            parent_proc = (
                event.get("parentProcess")
                or event.get("parent_process")
                or event.get("parentImage")
                or ""
            ).lower()
            cmd_line = str(event.get("commandLine") or event.get("scriptBlockText") or "").lower()
            proc_image = str(event.get("image") or event.get("processName") or "").lower()
            target_image = str(event.get("targetImage") or "").lower()
            win_event_id = int(event.get("eventId")) if str(event.get("eventId", "")).isdigit() else 0
            combined_proc_text = f"{raw_log} {event_type} {cmd_line} {proc_image}"

            matched_patterns = [pat for pat in high_risk_patterns if pat in combined_proc_text]
            is_benign_admin = any(bm in combined_proc_text for bm in benign_admin_markers) and not matched_patterns

            proc_risk = 0
            if "powershell" in combined_proc_text:
                proc_risk += 15
            proc_risk += 45 * len(matched_patterns)
            if any(sev_pat in matched_patterns for sev_pat in ("mimikatz", "vssadmin delete shadows")):
                proc_risk += 35
            elif any(sev_pat in matched_patterns for sev_pat in ("downloadstring", "invoke-expression", "encodedcommand", "-enc")):
                proc_risk += 20
            if "bypass" in combined_proc_text and matched_patterns:
                proc_risk += 20
            if any(up in parent_proc for up in untrusted_parents):
                proc_risk += 30
            if is_benign_admin:
                proc_risk = max(0, proc_risk - 30)

            if proc_risk >= 55 and not self._is_suppressed("DET-PROC-001", event, org_id):
                top_pat = matched_patterns[0] if matched_patterns else "suspicious_ancestry"
                dyn_conf = min(98.0, float(proc_risk))
                dyn_sev = "critical" if proc_risk >= 80 else "high"
                self._trigger_alert(
                    rule_id="DET-PROC-001",
                    title=f"Context-Aware Suspicious Process Execution ({top_pat})",
                    severity=dyn_sev,
                    category="Execution",
                    source=event.get("source", "EDR"),
                    host=host,
                    evidence_ids=[event_id],
                    description=(
                        f"Host {host} executed process matching risk score {proc_risk} "
                        f"(patterns={matched_patterns}, parent='{parent_proc or 'unknown'}') by user {user}."
                    ),
                    mitre_tactic="Execution",
                    mitre_technique="Command and Scripting Interpreter: PowerShell",
                    technique_id="T1059.001",
                    entity_key=f"{host}:{top_pat}",
                    org_id=org_id,
                    confidence_score=dyn_conf,
                )

            # Rule 3b: Windows Security / System Audit Log Tampering (1102 / 104)
            src_low = str(event.get("source") or "").lower()
            if win_event_id in (1102, 104) and ("security" in src_low or "system" in src_low):
                self._trigger_alert(
                    rule_id="DET-TAMPER-001",
                    title=f"Windows Audit / Event Log Cleared (EventID {win_event_id}) on {host}",
                    severity="critical",
                    category="Audit",
                    source=event.get("source", "Windows/Security"),
                    host=host,
                    evidence_ids=[event_id],
                    description=f"Security or System event log was cleared on host {host} by {user}.",
                    mitre_tactic="Defense Evasion",
                    mitre_technique="Indicator Removal: Clear Windows Event Logs",
                    technique_id="T1070.001",
                    entity_key=f"{host}:{win_event_id}",
                    org_id=org_id,
                    confidence_score=96.0,
                )

            # Rule 3c: XDR Sysmon Process Injection / LSASS Credential Dump / Process Tampering
            if "sysmon" in src_low and (win_event_id in (8, 25) or (win_event_id == 10 and "lsass.exe" in target_image)):
                self._trigger_alert(
                    rule_id="DET-XDR-001",
                    title=f"XDR Process Injection / Credential Access (Sysmon {win_event_id}) on {host}",
                    severity="critical",
                    category="Endpoint",
                    source=event.get("source", "Windows/Sysmon"),
                    host=host,
                    evidence_ids=[event_id],
                    description=f"Sysmon Event {win_event_id} observed on {host} targeting '{target_image or proc_image}' (user={user}).",
                    mitre_tactic="Credential Access" if win_event_id == 10 else "Privilege Escalation",
                    mitre_technique="OS Credential Dumping: LSASS Memory" if win_event_id == 10 else "Process Injection",
                    technique_id="T1003.001" if win_event_id == 10 else "T1055",
                    entity_key=f"{host}:SYSMON-{win_event_id}",
                    org_id=org_id,
                    confidence_score=94.0,
                )

            # Rule 3d: Persistence & Privileged Identity Escalation (4698, 7045, 4697, 4720, 4728, 4732, 4756)
            if win_event_id in (4698, 7045, 4697, 4720, 4728, 4732, 4756):
                self._trigger_alert(
                    rule_id="DET-PERSIST-001",
                    title=f"Windows Persistence / Privileged Change (EventID {win_event_id}) on {host}",
                    severity="high",
                    category="Persistence",
                    source=event.get("source", "Windows"),
                    host=host,
                    evidence_ids=[event_id],
                    description=f"Persistence or privilege change event {win_event_id} detected on {host} (user={user}).",
                    mitre_tactic="Persistence",
                    mitre_technique="Create or Modify System Process / Account",
                    technique_id="T1543.003" if win_event_id in (7045, 4697) else "T1053.005",
                    entity_key=f"{host}:PERSIST-{win_event_id}",
                    org_id=org_id,
                    confidence_score=87.0,
                )

            # Rule 3e: Windows Defender Threat Detection (1116, 1117, 1119)
            if "defender" in src_low and win_event_id in (1116, 1117, 1119):
                self._trigger_alert(
                    rule_id="DET-EDR-001",
                    title=f"Windows Defender Threat Detection (EventID {win_event_id}) on {host}",
                    severity="high",
                    category="Endpoint",
                    source=event.get("source", "Windows/Defender"),
                    host=host,
                    evidence_ids=[event_id],
                    description=f"Windows Defender logged threat event {win_event_id} on {host}.",
                    mitre_tactic="Execution",
                    mitre_technique="User Execution: Malicious File",
                    technique_id="T1204.002",
                    entity_key=f"{host}:DEF-{win_event_id}",
                    org_id=org_id,
                    confidence_score=92.0,
                )

            # Rule 4: Network Port Scan Sweep
            dest_port = event.get("destinationPort")
            if dest_port and source_ip != "unknown":
                self._port_scans[source_ip].append({"time": now_epoch, "port": dest_port, "event_id": event_id})
                unique_ports = {item["port"] for item in self._port_scans[source_ip]}
                if len(unique_ports) >= 15:
                    scanned_events = [item["event_id"] for item in self._port_scans[source_ip][-15:]]
                    self._trigger_alert(
                        rule_id="DET-NET-001",
                        title=f"Network Port Scan Sweep from {source_ip}",
                        severity="high",
                        category="Reconnaissance",
                        source=event.get("source", "Firewall/IDS"),
                        host=host,
                        evidence_ids=scanned_events,
                        description=f"Source IP {source_ip} probed {len(unique_ports)} distinct destination ports within 60 seconds.",
                        mitre_tactic="Reconnaissance",
                        mitre_technique="Network Service Discovery",
                        technique_id="T1046",
                        entity_key=source_ip,
                        org_id=org_id,
                    )
                    self._port_scans[source_ip] = []

            # Rule 5: Threat Intelligence Indicator Correlation (DB-backed + baseline)
            dest_ip = (event.get("destinationIp") or event.get("destination_ip") or "").lower()
            ev_hash = (event.get("hashSha256") or "").lower()
            ti_list = list(THREAT_INDICATORS)
            db = SessionLocal()
            try:
                db_tis = db.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.org_id == org_id).all()
                for d_ti in db_tis:
                    ti_list.append({
                        "type": d_ti.indicator_type,
                        "value": d_ti.indicator,
                        "name": d_ti.name,
                        "severity": d_ti.severity,
                        "threatActor": d_ti.threat_actor,
                        "confidence": d_ti.confidence,
                        "mitreTechniques": json.loads(d_ti.mitre_techniques or "[]") or ["T1071.001"],
                    })
                # Rule 6: Evaluate enabled custom rules from DetectionRuleModel
                custom_rules = db.query(DetectionRuleModel).filter(
                    DetectionRuleModel.org_id == org_id,
                    DetectionRuleModel.status == "ENABLED",
                ).all()
                for cr in custom_rules:
                    logic_str = (cr.logic or "").strip()
                    if not logic_str or cr.id.startswith("DET-AUTH") or cr.id.startswith("DET-PROC"):
                        continue
                    # Match simple field=value or keyword clauses in custom rule logic
                    import re
                    kv_matches = re.findall(r'(\w+)\s*=\s*"([^"]+)"', logic_str)
                    if kv_matches:
                        all_match = True
                        for k, v in kv_matches:
                            ev_val = str(event.get(k) or event.get(k.lower()) or "").lower()
                            if v.lower() not in ev_val:
                                all_match = False
                                break
                        if all_match:
                            self._trigger_alert(
                                rule_id=cr.id,
                                title=cr.name,
                                severity=cr.severity or "medium",
                                category="Custom Detection",
                                source=event.get("source", "Custom Rule"),
                                host=host,
                                evidence_ids=[event_id],
                                description=cr.description,
                                mitre_tactic=(json.loads(cr.mitre_tactics or '["Execution"]') or ["Execution"])[0],
                                mitre_technique=(json.loads(cr.mitre_techniques or '["Custom"]') or ["Custom"])[0],
                                technique_id=cr.technique_id or "T1059",
                                entity_key=f"{host}:{cr.id}",
                                org_id=org_id,
                            )
            except Exception:
                pass
            finally:
                db.close()

            for ti in ti_list:
                val = str(ti.get("value", "")).lower()
                matched = False
                if ti.get("type") == "IP":
                    if val and (val == source_ip.lower() or val == dest_ip):
                        matched = True
                elif ti.get("type") in ["HASH_SHA256", "HASH"]:
                    if val and (val == ev_hash or val in raw_log):
                        matched = True

                if matched:
                    self._trigger_alert(
                        rule_id="DET-TI-001",
                        title=f"Threat Intelligence IOC Match: {ti.get('name', 'Known Malicious')} ({ti.get('value')})",
                        severity=ti.get("severity", "high"),
                        category="Threat Intelligence",
                        source="Threat Intel Feeds",
                        host=host,
                        evidence_ids=[event_id],
                        description=f"Event telemetry matched verified threat indicator {ti.get('value')} attributed to {ti.get('threatActor', 'Unknown')} (Confidence: {ti.get('confidence')}%)",
                        mitre_tactic="Command and Control",
                        mitre_technique="Application Layer Protocol",
                        technique_id=ti.get("mitreTechniques", ["T1071.001"])[0],
                        entity_key=f"TI:{val}",
                        org_id=org_id,
                    )

    evaluate_event = process_event

    def _prune_state(self, now_epoch: float):
        cutoff_300 = now_epoch - 300
        for ip in list(self._auth_failures.keys()):
            self._auth_failures[ip] = [f for f in self._auth_failures[ip] if f["time"] > cutoff_300]
            if not self._auth_failures[ip]:
                del self._auth_failures[ip]

        cutoff_60 = now_epoch - 60
        for ip in list(self._port_scans.keys()):
            self._port_scans[ip] = [p for p in self._port_scans[ip] if p["time"] > cutoff_60]
            if not self._port_scans[ip]:
                del self._port_scans[ip]

    def _trigger_alert(
        self,
        rule_id: str,
        title: str,
        severity: str,
        category: str,
        source: str,
        host: str,
        evidence_ids: List[str],
        description: str,
        mitre_tactic: str,
        mitre_technique: str,
        technique_id: str,
        entity_key: str,
        org_id: str = "ORG-CYBERSHARK",
        confidence_score: float = 80.0,
    ):
        now_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()
        dedup_key = f"{rule_id}:{entity_key}"
        last_fired = self._dedup_cache.get(dedup_key, 0)
        if now_epoch - last_fired < self.dedup_window_seconds:
            # Suppress duplicate alert within window
            return

        self._dedup_cache[dedup_key] = now_epoch
        alert_id = f"ALT-{int(now_epoch * 1000) % 1000000}"

        db = SessionLocal()
        try:
            alert = AlertModel(
                id=alert_id,
                org_id=org_id,
                title=title,
                severity=severity,
                category=category,
                source=source,
                asset_hostname=host,
                mitre_tactic=mitre_tactic,
                mitre_technique=mitre_technique,
                technique_id=technique_id,
                status="OPEN",
                confidence_score=confidence_score,
                evidence_ids=json.dumps(evidence_ids),
                description=description,
            )
            db.add(alert)
            if host and host != "unknown":
                matching_asset = db.query(AssetModel).filter(
                    AssetModel.org_id == org_id,
                    AssetModel.hostname == host,
                ).first()
                if matching_asset:
                    delta = 25 if severity == "critical" else (15 if severity == "high" else 8)
                    matching_asset.risk_score = min(100, (matching_asset.risk_score or 0) + delta)
            db.commit()
            print(f"[DetectionEngine] Triggered Alert {alert_id}: {title}")
        except Exception as e:
            db.rollback()
            print(f"[DetectionEngine] Error saving alert: {e}")
        finally:
            db.close()

detection_engine = DetectionEngine()
