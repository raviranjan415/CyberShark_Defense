import datetime
import random
import uuid
from typing import List, Dict, Any
from cybershark_forwarder.collectors.base import BaseCollector

class SecurityTelemetryCollector(BaseCollector):
    """
    Continuous Security Event Generator for Forwarder Verification and SIEM Telemetry Streaming.
    Produces authentic Windows Event Logs, Sysmon telemetry, Linux Auth logs, and Network Traffic.
    """
    def __init__(self, hostname: str = "DESKTOP-001"):
        self.hostname = hostname
        self._counter = 0

    def start(self):
        pass

    def stop(self):
        pass

    def collect(self) -> List[Dict[str, Any]]:
        self._counter += 1
        events = []
        now = datetime.datetime.utcnow().isoformat() + "Z"

        # Baseline routine events
        routine_templates = [
            {
                "eventType": "TLS Handshake Completed",
                "severity": "info",
                "source": "Application",
                "user": "SYSTEM",
                "sourceIp": "10.10.4.112",
                "destinationIp": "10.10.2.45",
                "destinationPort": 443,
                "protocol": "TCP",
                "rawLog": f"TLSv1.3 handshake negotiated with cipher TLS_AES_256_GCM_SHA384 client={self.hostname}",
            },
            {
                "eventType": "DNS Query Response",
                "severity": "info",
                "source": "Firewall/IDS",
                "user": "SYSTEM",
                "sourceIp": "10.10.4.112",
                "destinationIp": "10.10.1.1",
                "destinationPort": 53,
                "protocol": "UDP",
                "rawLog": f"Standard query response A api.cybershark.defense -> 10.10.2.45 host={self.hostname}",
            },
            {
                "eventType": "SSH Session Authenticated",
                "severity": "low",
                "source": "Linux/Syslog",
                "user": "administrator",
                "sourceIp": "10.10.4.112",
                "destinationIp": "10.10.3.15",
                "destinationPort": 22,
                "protocol": "TCP",
                "rawLog": f"sshd[19284]: Accepted publickey for administrator from 10.10.4.112 port 52314 ssh2",
            },
        ]

        # Generate 1 to 3 baseline events per tick
        for _ in range(random.randint(1, 3)):
            tmpl = random.choice(routine_templates)
            events.append({
                "id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
                "timestamp": now,
                "host": self.hostname,
                **tmpl
            })

        # Periodically trigger an attack detection scenario
        if self._counter % 10 == 0:
            # Scenario: Brute Force failure from suspicious IP
            events.append({
                "id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
                "timestamp": now,
                "host": self.hostname,
                "eventType": "Failed Login (Brute Force Anomaly)",
                "severity": "high",
                "source": "Windows",
                "user": "administrator",
                "sourceIp": "198.51.100.24",
                "destinationIp": "10.10.4.112",
                "destinationPort": 445,
                "protocol": "TCP",
                "rawLog": f'Microsoft-Windows-Security-Auditing: EventID 4625 Logon Failure Computer={self.hostname} TargetUserName=administrator IpAddress=198.51.100.24 Status=0xC000006D',
            })

        return events
