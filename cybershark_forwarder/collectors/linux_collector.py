import datetime
import os
import socket
import uuid
from typing import Any, Dict, List, Optional
from cybershark_forwarder.collectors.base import BaseCollector
from cybershark_forwarder.collectors.file_tailer import FileTailerCollector


class LinuxSystemCollector(BaseCollector):
    """
    Safe, read-only Linux OS Collector using pure-Python file tailing for
    standard security log files (/var/log/auth.log, /var/log/secure,
    /var/log/syslog, /var/log/audit/audit.log, /var/log/kern.log) and optional
    native python-systemd journal reader when available. Never spawns shell
    commands or subprocesses.
    """

    def __init__(
        self,
        log_paths: Optional[List[str]] = None,
        cursor_file: str = "./forwarder_buffer/journald.cursor",
    ):
        self.log_paths = log_paths or [
            "/var/log/auth.log",
            "/var/log/secure",
            "/var/log/syslog",
            "/var/log/audit/audit.log",
            "/var/log/kern.log",
        ]
        self.cursor_file = cursor_file
        self.hostname = socket.gethostname()
        self.tailers: List[FileTailerCollector] = []
        self.collection_errors: Dict[str, str] = {}
        for p in self.log_paths:
            if os.path.exists(p):
                self.tailers.append(
                    FileTailerCollector(file_path=p, source_name=f"Linux/{os.path.basename(p)}")
                )

    def start(self):
        pass

    def stop(self):
        pass

    def _collect_journald_native(self) -> List[Dict[str, Any]]:
        """Read from systemd journal via native python-systemd library if installed (no subprocess)."""
        try:
            from systemd import journal  # type: ignore
        except ImportError:
            return []

        events: List[Dict[str, Any]] = []
        try:
            reader = journal.Reader()
            if os.path.exists(self.cursor_file):
                with open(self.cursor_file, "r", encoding="utf-8") as cf:
                    cursor = cf.read().strip()
                    if cursor:
                        reader.seek_cursor(cursor)
                        reader.get_next()
            else:
                reader.seek_tail()
                reader.get_previous(50)

            last_cursor = None
            for _ in range(50):
                entry = reader.get_next()
                if not entry:
                    break
                last_cursor = entry.get("__CURSOR") or last_cursor
                unit = entry.get("_SYSTEMD_UNIT") or entry.get("SYSLOG_IDENTIFIER") or "journald"
                msg = str(entry.get("MESSAGE", ""))
                events.append({
                    "id": f"EVT-JRN-{uuid.uuid4().hex[:8].upper()}",
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
                    "source": f"Linux/{unit}",
                    "eventType": f"journald/{unit}",
                    "severity": "info",
                    "host": self.hostname,
                    "rawLog": f"[{unit}] {msg}",
                })

            if last_cursor:
                os.makedirs(os.path.dirname(os.path.abspath(self.cursor_file)), exist_ok=True)
                with open(self.cursor_file, "w", encoding="utf-8") as cf:
                    cf.write(last_cursor)
        except Exception as exc:
            self.collection_errors["journald"] = str(exc)[:200]
        return events

    def get_collector_status(self) -> Dict[str, Any]:
        return {
            "activePaths": [t.file_path for t in self.tailers],
            "tailerCount": len(self.tailers),
            "journaldAvailable": os.path.exists("/run/log/journal") or os.path.exists("/var/log/journal"),
            "errors": dict(self.collection_errors),
        }

    def collect(self) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        for tailer in self.tailers:
            try:
                events.extend(tailer.collect())
                self.collection_errors.pop(tailer.file_path, None)
            except PermissionError as exc:
                self.collection_errors[tailer.file_path] = f"Permission denied: {exc}"
            except Exception as exc:
                self.collection_errors[tailer.file_path] = str(exc)[:200]
        events.extend(self._collect_journald_native())
        return events
