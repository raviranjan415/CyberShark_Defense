import datetime
import hashlib
import json
import logging
import os
import re
import socket
import uuid
from typing import Any, Dict, List, Optional

from cybershark_forwarder.collectors.base import BaseCollector
from cybershark_forwarder.severity import raw_os_level_to_severity

logger = logging.getLogger("cybershark.forwarder.file_tailer")


class FileTailerCollector(BaseCollector):
    """
    Crash-safe log file tailer tracking both byte offset AND filesystem inode
    inside JSON checkpoints to survive log rotations and copytruncate cleanly.
    Never silently swallows permission/read failures.
    """

    def __init__(self, file_path: str, source_name: str = "Host Log", checkpoint_path: Optional[str] = None, queue=None):
        self.file_path = file_path
        self.source_name = source_name
        self.checkpoint_path = checkpoint_path or (file_path + ".fwd_offset")
        self.queue = queue
        self.source_key = "file:" + os.path.abspath(file_path)
        self.generation = 0
        self.current_offset, self.last_inode = self._load_checkpoint()
        if queue is not None:
            saved = queue.checkpoint(self.source_key)
            if saved is not None:
                self.current_offset, self.last_inode = saved["offset"], saved["inode"]
                self.generation = saved.get("generation",0)
        self.collection_errors: Dict[str, str] = {}

    def _load_checkpoint(self) -> tuple[int, Optional[int]]:
        if os.path.exists(self.checkpoint_path):
            try:
                with open(self.checkpoint_path, "r", encoding="utf-8") as f:
                    raw = f.read().strip()
                if not raw:
                    return 0, None
                if raw.startswith("{"):
                    data = json.loads(raw)
                    return int(data.get("offset", 0)), data.get("inode")
                return int(raw), None
            except Exception as exc:
                logger.warning("[FileTailer] Checkpoint read warning for %s: %s", self.checkpoint_path, exc)
                return 0, None
        return 0, None

    def _save_checkpoint(self, offset: int, inode: Optional[int]):
        self.current_offset = offset
        self.last_inode = inode
        try:
            parent = os.path.dirname(os.path.abspath(self.checkpoint_path))
            os.makedirs(parent, exist_ok=True)
            with open(self.checkpoint_path, "w", encoding="utf-8") as f:
                json.dump({"offset": offset, "inode": inode}, f)
        except Exception as exc:
            self.collection_errors[self.checkpoint_path] = f"Checkpoint write error: {exc}"
            logger.error("[FileTailer] Failed saving checkpoint %s: %s", self.checkpoint_path, exc)

    def start(self):
        pass

    def stop(self):
        if self.queue is None:
            self._save_checkpoint(self.current_offset, self.last_inode)

    def _parse_log_line(self, line_clean: str) -> Dict[str, Any]:
        """Collect raw log line with OS-level severity only (central backend normalizes & scores threats)."""
        if line_clean.startswith("{") and line_clean.endswith("}"):
            try:
                data = json.loads(line_clean)
                raw_lvl = raw_os_level_to_severity(data.get("severity_raw") or data.get("severity") or data.get("level"))
                return {
                    **data,
                    "id": data.get("id") or f"EVT-{uuid.uuid4().hex[:8].upper()}",
                    "timestamp": data.get("timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                    "source": data.get("source") or self.source_name,
                    "eventType": data.get("eventType") or data.get("event_type") or "Log Line Ingested",
                    "severity_raw": raw_lvl,
                    "severity": raw_lvl,
                    "host": data.get("host") or socket.gethostname(),
                    "user": data.get("user") or None,
                    "sourceIp": data.get("sourceIp") or data.get("source_ip") or None,
                    "destinationIp": data.get("destinationIp") or data.get("destination_ip") or None,
                    "rawLog": line_clean,
                }
            except Exception:
                pass

        event_type = "Log Line Ingested"
        raw_lvl = "info"
        low = line_clean.lower()
        if any(k in low for k in ("critical", "crit ", "fatal", "emerg")):
            raw_lvl = "critical"
        elif any(k in low for k in ("error", " err ", "failed", "failure", "denied")):
            raw_lvl = "error"
        elif any(k in low for k in ("warning", "warn")):
            raw_lvl = "warning"

        user = None
        source_ip = None
        destination_ip = None
        host = socket.gethostname()

        ssh_fail = re.search(r"failed password for (?:invalid user )?([a-zA-Z0-9_\.\-]+) from ([\d\.]+)", line_clean, re.I)
        if ssh_fail:
            user = ssh_fail.group(1)
            source_ip = ssh_fail.group(2)
            event_type = "Authentication Failure"
            raw_lvl = "warning"

        ssh_ok = re.search(r"accepted (?:password|publickey) for ([a-zA-Z0-9_\.\-]+) from ([\d\.]+)", line_clean, re.I)
        if ssh_ok:
            user = ssh_ok.group(1)
            source_ip = ssh_ok.group(2)
            event_type = "User Logon"

        if "EventID: 4625" in line_clean or "EventID 4625" in line_clean:
            event_type = "Failed Windows Logon"
            raw_lvl = "warning"
        elif "EventID: 4624" in line_clean or "EventID 4624" in line_clean:
            event_type = "Successful Windows Logon"

        net_block = re.search(r"SRC=([\d\.]+)\s+DST=([\d\.]+)", line_clean)
        if net_block:
            source_ip = net_block.group(1)
            destination_ip = net_block.group(2)

        return {
            "id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "source": self.source_name,
            "eventType": event_type,
            "severity_raw": raw_lvl,
            "severity": raw_lvl,
            "host": host,
            "user": user,
            "sourceIp": source_ip,
            "destinationIp": destination_ip,
            "rawLog": line_clean,
        }

    def _find_rotated_sibling(self, target_inode: int) -> Optional[str]:
        """Locate a rotated sibling file still carrying the previous inode."""
        if not target_inode:
            return None
        abs_path = os.path.abspath(self.file_path)
        parent = os.path.dirname(abs_path)
        base = os.path.basename(abs_path)
        try:
            candidates = sorted(os.listdir(parent))
        except OSError:
            return None
        for fn in candidates:
            if fn == base or not fn.startswith(base):
                continue
            if fn.endswith((".fwd_offset", ".gz", ".bz2", ".xz", ".zip")):
                continue
            cand = os.path.join(parent, fn)
            try:
                if os.path.isfile(cand) and os.stat(cand).st_ino == target_inode:
                    return cand
            except OSError:
                continue
        return None

    def _read_lines_from_handle(self, f, inode: int, generation: int, capacity: int, events: List[Dict[str, Any]]) -> tuple[int, bool]:
        """Read complete lines up to capacity; returns (new_offset, hit_eof_cleanly)."""
        hit_eof = True
        for _ in range(capacity):
            start = f.tell()
            raw = f.readline(1024 * 1024 + 1)
            if not raw or not raw.endswith(b"\n"):
                f.seek(start)
                if len(raw) > 1024 * 1024:
                    self.collection_errors[self.file_path] = "Line exceeds 1 MiB; collection paused at this record"
                    hit_eof = False
                break
            line = raw.decode("utf-8", errors="replace").strip()
            if line:
                event = self._parse_log_line(line)
                event["id"] = "FILE-" + hashlib.sha256(
                    f"{self.source_key}|{inode}|{generation}|{start}|".encode() + raw
                ).hexdigest()
                event["logPath"] = self.file_path
                events.append(event)
        else:
            hit_eof = False
        return f.tell(), hit_eof

    def collect(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.file_path):
            self.collection_errors[self.file_path] = "File missing"
            return []
        capacity = min(250, self.queue.available()) if self.queue else 250
        if capacity <= 0:
            return []
        try:
            events: List[Dict[str, Any]] = []
            self.collection_errors.pop(self.file_path, None)
            with open(self.file_path, "rb") as f:
                st = os.fstat(f.fileno())
                inode = st.st_ino
                offset = self.current_offset
                generation = self.generation
                final_inode = inode

                if self.last_inode and inode != self.last_inode:
                    sibling = self._find_rotated_sibling(self.last_inode)
                    drained_sibling = True
                    if sibling:
                        with open(sibling, "rb") as sf:
                            s_size = os.fstat(sf.fileno()).st_size
                            if offset < s_size:
                                sf.seek(offset)
                                sib_offset, drained_sibling = self._read_lines_from_handle(
                                    sf, self.last_inode, generation, capacity, events
                                )
                                if not drained_sibling:
                                    # Large rotated file still has tail remaining; keep old inode checkpoint
                                    offset = sib_offset
                                    final_inode = self.last_inode
                    if drained_sibling:
                        offset = 0
                        generation += 1
                        logger.warning("[FileTailer] File rotated: %s", self.file_path)
                        rem = capacity - len(events)
                        if rem > 0:
                            f.seek(0)
                            offset, _ = self._read_lines_from_handle(f, inode, generation, rem, events)
                else:
                    if st.st_size < offset:
                        offset = 0
                        generation += 1
                        logger.warning("[FileTailer] File truncated: %s", self.file_path)
                    f.seek(offset)
                    offset, _ = self._read_lines_from_handle(f, inode, generation, capacity, events)

            if self.queue is not None:
                if not self.queue.enqueue_checkpoint(events, self.source_key, {"offset": offset, "inode": final_inode, "generation": generation}):
                    return []
                self.current_offset, self.last_inode = offset, final_inode
                self.generation = generation
            else:
                self._save_checkpoint(offset, final_inode)
                self.generation = generation
            if not self.collection_errors.get(self.file_path, "").startswith("Line exceeds"):
                self.collection_errors.pop(self.file_path, None)
            return events
        except OSError as exc:
            self.collection_errors[self.file_path] = str(exc)
            raise
