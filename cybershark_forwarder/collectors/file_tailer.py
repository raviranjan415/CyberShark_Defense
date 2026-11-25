import os
import json
import re
import socket
import datetime
import uuid
from typing import List, Dict, Any, Optional
from cybershark_forwarder.collectors.base import BaseCollector

class FileTailerCollector(BaseCollector):
    """
    Robust log file tailer with checkpoint tracking, log rotation handling,
    and automatic security log parsing for Linux, Windows, and application logs.
    """
    def __init__(self, file_path: str, source_name: str = "Host Log", checkpoint_path: Optional[str] = None):
        self.file_path = file_path
        self.source_name = source_name
        self.checkpoint_path = checkpoint_path or (file_path + ".fwd_offset")
        self.current_offset = self._load_offset()
        self.last_inode = None

    def _load_offset(self) -> int:
        if os.path.exists(self.checkpoint_path):
            try:
                with open(self.checkpoint_path, "r", encoding="utf-8") as f:
                    return int(f.read().strip())
            except Exception:
                return 0
        return 0

    def _save_offset(self, offset: int):
        self.current_offset = offset
        try:
            with open(self.checkpoint_path, "w", encoding="utf-8") as f:
                f.write(str(offset))
        except Exception:
            pass

    def start(self):
        pass

    def stop(self):
        pass

    def _parse_log_line(self, line_clean: str) -> Dict[str, Any]:
        """Parse raw log line into normalized security telemetry event."""
        # 1. Attempt JSON parsing
        if line_clean.startswith("{") and line_clean.endswith("}"):
            try:
                data = json.loads(line_clean)
                return {
                    "id": data.get("id") or f"EVT-{uuid.uuid4().hex[:8].upper()}",
                    "timestamp": data.get("timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
                    "source": data.get("source") or self.source_name,
                    "eventType": data.get("eventType") or data.get("event_type") or "Log Line Ingested",
                    "severity": data.get("severity") or "info",
                    "host": data.get("host") or socket.gethostname(),
                    "user": data.get("user") or None,
                    "sourceIp": data.get("sourceIp") or data.get("source_ip") or None,
                    "destinationIp": data.get("destinationIp") or data.get("destination_ip") or None,
                    "rawLog": line_clean,
                }
            except Exception:
                pass

        # 2. Heuristic regex extraction for security logs
        event_type = "Log Line Ingested"
        severity = "info"
        user = None
        source_ip = None
        destination_ip = None
        host = socket.gethostname()

        # SSH / Auth Failure
        ssh_fail = re.search(r"failed password for (?:invalid user )?([a-zA-Z0-9_\.\-]+) from ([\d\.]+)", line_clean, re.I)
        if ssh_fail:
            user = ssh_fail.group(1)
            source_ip = ssh_fail.group(2)
            event_type = "Authentication Failure"
            severity = "high"

        # SSH / Auth Success
        ssh_ok = re.search(r"accepted (?:password|publickey) for ([a-zA-Z0-9_\.\-]+) from ([\d\.]+)", line_clean, re.I)
        if ssh_ok:
            user = ssh_ok.group(1)
            source_ip = ssh_ok.group(2)
            event_type = "User Logon"
            severity = "info"

        # Suspicious Process / Command Execution
        if re.search(r"(?:powershell|cmd|bash|sh).*?(?:-enc|encodedcommand|downloadstring|invoke-expression|bypass|iex )", line_clean, re.I):
            event_type = "Suspicious Process Execution"
            severity = "critical"

        # Windows Event Log ID indicators
        if "EventID: 4625" in line_clean or "EventID 4625" in line_clean:
            event_type = "Failed Windows Logon"
            severity = "high"
        elif "EventID: 4624" in line_clean or "EventID 4624" in line_clean:
            event_type = "Successful Windows Logon"
            severity = "info"

        # Firewall packet drop / blocked connection
        net_block = re.search(r"SRC=([\d\.]+)\s+DST=([\d\.]+)", line_clean)
        if net_block:
            source_ip = net_block.group(1)
            destination_ip = net_block.group(2)

        return {
            "id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "source": self.source_name,
            "eventType": event_type,
            "severity": severity,
            "host": host,
            "user": user,
            "sourceIp": source_ip,
            "destinationIp": destination_ip,
            "rawLog": line_clean,
        }

    def collect(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.file_path):
            return []

        try:
            st = os.stat(self.file_path)
            current_size = st.st_size
            current_inode = getattr(st, "st_ino", None)
            # Check for log rotation (inode change or file truncated)
            if (current_inode and self.last_inode and current_inode != self.last_inode) or current_size < self.current_offset:
                self.current_offset = 0
            if current_inode:
                self.last_inode = current_inode

            events = []
            with open(self.file_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(self.current_offset)
                while True:
                    line = f.readline()
                    if not line:
                        break
                    line_clean = line.strip()
                    if line_clean:
                        ev = self._parse_log_line(line_clean)
                        events.append(ev)
                self._save_offset(f.tell())
            return events
        except Exception as e:
            print(f"[FileTailer] Error reading {self.file_path}: {e}")
            return []
