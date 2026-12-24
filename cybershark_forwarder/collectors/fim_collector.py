import datetime
import hashlib
import os
import uuid
from typing import Dict, List, Any
from cybershark_forwarder.collectors.base import BaseCollector


class FileIntegrityCollector(BaseCollector):
    """
    Production File Integrity Monitoring (FIM) Collector.
    Computes SHA-256 cryptographic hashes of monitored paths and emits
    real-time FILE_CREATED, FILE_MODIFIED, and FILE_DELETED security events.
    """
    def __init__(self, watch_paths: List[str], hostname: str = "HOST-001"):
        self.watch_paths = watch_paths
        self.hostname = hostname
        self._baseline: Dict[str, str] = {}
        self._initialized = False

    def start(self):
        self._baseline = self._scan_paths()
        self._initialized = True

    def stop(self):
        pass

    def _hash_file(self, path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def _scan_paths(self) -> Dict[str, str]:
        snapshot: Dict[str, str] = {}
        for target in self.watch_paths:
            if not os.path.exists(target):
                continue
            if os.path.isfile(target):
                try:
                    snapshot[os.path.abspath(target)] = self._hash_file(target)
                except OSError:
                    continue
            elif os.path.isdir(target):
                for root, _, files in os.walk(target):
                    for fn in files:
                        fp = os.path.abspath(os.path.join(root, fn))
                        try:
                            snapshot[fp] = self._hash_file(fp)
                        except OSError:
                            continue
        return snapshot

    def collect(self) -> List[Dict[str, Any]]:
        if not self._initialized:
            self.start()
            return []

        current = self._scan_paths()
        now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        events: List[Dict[str, Any]] = []

        # Detect created & modified files
        for path, new_hash in current.items():
            old_hash = self._baseline.get(path)
            if old_hash is None:
                events.append({
                    "id": f"EVT-FIM-{uuid.uuid4().hex[:8].upper()}",
                    "timestamp": now,
                    "host": self.hostname,
                    "eventType": "FILE_CREATED",
                    "severity": "medium",
                    "source": "FIM",
                    "hashSha256": new_hash,
                    "rawLog": f"FIM detected new file created: {path} sha256={new_hash}",
                })
            elif old_hash != new_hash:
                events.append({
                    "id": f"EVT-FIM-{uuid.uuid4().hex[:8].upper()}",
                    "timestamp": now,
                    "host": self.hostname,
                    "eventType": "FILE_MODIFIED",
                    "severity": "high",
                    "source": "FIM",
                    "hashSha256": new_hash,
                    "rawLog": f"FIM integrity change on {path} old_sha256={old_hash} new_sha256={new_hash}",
                })

        # Detect deleted files
        for path, old_hash in self._baseline.items():
            if path not in current:
                events.append({
                    "id": f"EVT-FIM-{uuid.uuid4().hex[:8].upper()}",
                    "timestamp": now,
                    "host": self.hostname,
                    "eventType": "FILE_DELETED",
                    "severity": "high",
                    "source": "FIM",
                    "hashSha256": old_hash,
                    "rawLog": f"FIM detected file deleted: {path} previous_sha256={old_hash}",
                })

        self._baseline = current
        return events
