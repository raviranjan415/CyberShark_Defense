import datetime
import json
import threading
from typing import Dict, List, Any, Optional
from collections import defaultdict
from backend.database.session import SessionLocal
from backend.database.models import AlertModel, IncidentModel, EvidenceModel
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

            # Rule 3: Suspicious Process Execution (PowerShell / Command line)
            high_risk_patterns = [
                "-enc", "encodedcommand", "downloadstring", "invoke-expression",
                "bypass", "iex ", "certutil -urlcache", "vssadmin delete shadows",
                "whoami /priv", "mimikatz"
            ]
            matched_pattern = next((pat for pat in high_risk_patterns if pat in raw_log or pat in event_type), None)
            if matched_pattern:
                self._trigger_alert(
                    rule_id="DET-PROC-001",
                    title=f"Suspicious Process Execution Detected ({matched_pattern})",
                    severity="critical",
                    category="Execution",
                    source=event.get("source", "EDR"),
                    host=host,
                    evidence_ids=[event_id],
                    description=f"Host {host} executed suspicious command matching pattern '{matched_pattern}' by user {user}.",
                    mitre_tactic="Execution",
                    mitre_technique="Command and Scripting Interpreter: PowerShell",
                    technique_id="T1059.001",
                    entity_key=f"{host}:{matched_pattern}",
                    org_id=org_id,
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

            # Rule 5: Threat Intelligence Indicator Correlation
            dest_ip = (event.get("destinationIp") or event.get("destination_ip") or "").lower()
            ev_hash = (event.get("hashSha256") or "").lower()
            for ti in THREAT_INDICATORS:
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
                confidence_score=95.0,
                evidence_ids=json.dumps(evidence_ids),
                description=description,
            )
            db.add(alert)
            db.commit()
            print(f"[DetectionEngine] Triggered Alert {alert_id}: {title}")
        except Exception as e:
            db.rollback()
            print(f"[DetectionEngine] Error saving alert: {e}")
        finally:
            db.close()

detection_engine = DetectionEngine()
