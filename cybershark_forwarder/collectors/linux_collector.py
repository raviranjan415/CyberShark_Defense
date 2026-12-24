"""Bounded journal and file collection with spool-coupled checkpoints."""
import datetime
import hashlib
import os
import socket
from typing import Any, Dict, List, Optional

from cybershark_forwarder.collectors.base import BaseCollector
from cybershark_forwarder.collectors.journal_native import read_journal
from cybershark_forwarder.collectors.file_tailer import FileTailerCollector


class LinuxSystemCollector(BaseCollector):
    def __init__(self, log_paths: Optional[List[str]] = None,
                 cursor_file="./forwarder_buffer/journald.cursor", queue=None, collect_journal=True):
        self.log_paths = log_paths if log_paths is not None else [
            "/var/log/auth.log", "/var/log/secure", "/var/log/syslog",
            "/var/log/audit/audit.log", "/var/log/kern.log", "/var/log/messages",
        ]
        self.cursor_file = cursor_file
        self.hostname = socket.gethostname()
        self.queue = queue
        self.collect_journal = collect_journal
        self.collection_errors: Dict[str, str] = {}
        self.tailers = []
        self._discover_files()
        self.cursor = queue.checkpoint("linux:journal") if queue else None
        if not self.cursor and os.path.isfile(cursor_file):
            with open(cursor_file, encoding="utf-8") as f:
                self.cursor = f.read().strip() or None

    def _discover_files(self):
        known = {t.file_path for t in self.tailers}
        for path in dict.fromkeys(self.log_paths):
            if path not in known and os.path.isfile(path):
                self.tailers.append(FileTailerCollector(path, f"Linux/{os.path.basename(path)}", queue=self.queue))

    def start(self):
        pass

    def stop(self):
        pass

    def _collect_journald_native(self):
        if not self.collect_journal:
            return []
        limit = min(100, self.queue.available()) if self.queue else 100
        if limit <= 0:
            return []
        try:
            entries = read_journal(self.cursor, limit)
            self.collection_errors.pop("journald", None)
            events = []
            last_cursor = self.cursor
            for obj in entries:
                cursor = obj.get("__CURSOR")
                if not isinstance(cursor, str) or not cursor:
                    raise ValueError("Journal record missing cursor")
                unit = str(obj.get("_SYSTEMD_UNIT") or obj.get("SYSLOG_IDENTIFIER") or "journald")
                stamp = datetime.datetime.fromtimestamp(int(obj["__REALTIME_TIMESTAMP"])/1e6, datetime.timezone.utc)
                priority = int(obj.get("PRIORITY", 6))
                severity = "critical" if priority <= 2 else "error" if priority == 3 else "warning" if priority == 4 else "info"
                # Use the file parser's SSH field extraction, with authoritative journal metadata.
                parser = FileTailerCollector.__new__(FileTailerCollector)
                parser.source_name = "Linux/journald"
                event = parser._parse_log_line(str(obj.get("MESSAGE", "")))
                event.update(id="JRN-" + hashlib.sha256(cursor.encode()).hexdigest(),
                             timestamp=stamp.isoformat(), source=f"Linux/{unit}",
                             host=self.hostname, severity=severity, severity_raw=severity,
                             journalUnit=unit)
                events.append(event)
                last_cursor = cursor
            if len(events) > limit:
                raise RuntimeError("Journal returned more than the requested bound")
            if self.queue:
                if not self.queue.enqueue_checkpoint(events, "linux:journal", last_cursor):
                    return []
            elif last_cursor:
                os.makedirs(os.path.dirname(os.path.abspath(self.cursor_file)), exist_ok=True)
                with open(self.cursor_file, "w", encoding="utf-8") as f:
                    f.write(last_cursor)
            self.cursor = last_cursor
            return events
        except Exception as exc:
            self.collection_errors["journald"] = str(exc)[:240]
            return []

    def get_collector_status(self):
        return {"activePaths": [t.file_path for t in self.tailers if os.path.isfile(t.file_path)],
                "configuredPaths": self.log_paths,
                "journaldEnabled": self.collect_journal, "journaldAvailable": self.collect_journal and "journald" not in self.collection_errors,
                "errors": dict(self.collection_errors)}

    def collect(self):
        self._discover_files()
        events = []
        for tailer in self.tailers:
            try:
                events.extend(tailer.collect())
                self.collection_errors.pop(tailer.file_path, None)
                self.collection_errors.update(tailer.collection_errors)
            except Exception as exc:
                self.collection_errors[tailer.file_path] = str(exc)[:240]
        events.extend(self._collect_journald_native())
        return events
