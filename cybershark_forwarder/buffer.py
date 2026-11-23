import json
import os
import threading
from typing import List, Dict, Any, Optional

class DiskBoundedQueue:
    """
    Persistent Disk-Backed Bounded Buffer with Checkpoint Tracking and Loss Accounting.
    Guarantees no event loss during network interruptions up to buffer capacity.
    """
    def __init__(self, buffer_dir: str = "./forwarder_buffer", max_events: int = 10000):
        self.buffer_dir = buffer_dir
        self.max_events = max_events
        self.lock = threading.RLock()
        
        self.queue_file = os.path.join(self.buffer_dir, "events.queue.jsonl")
        self.checkpoint_file = os.path.join(self.buffer_dir, "checkpoint.json")
        
        self.dropped_count = 0
        self.delivered_count = 0
        self.collected_count = 0
        
        os.makedirs(self.buffer_dir, exist_ok=True)
        self._read_offset = self._load_checkpoint()

    def _load_checkpoint(self) -> int:
        if os.path.exists(self.checkpoint_file):
            try:
                with open(self.checkpoint_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.delivered_count = data.get("delivered_count", 0)
                    self.collected_count = data.get("collected_count", 0)
                    self.dropped_count = data.get("dropped_count", 0)
                    return data.get("offset", 0)
            except Exception:
                return 0
        return 0

    def _save_checkpoint(self, offset: int):
        self._read_offset = offset
        temp_file = self.checkpoint_file + ".tmp"
        try:
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump({
                    "offset": offset,
                    "delivered_count": self.delivered_count,
                    "collected_count": self.collected_count,
                    "dropped_count": self.dropped_count,
                }, f)
            os.replace(temp_file, self.checkpoint_file)
        except Exception as e:
            print(f"[Buffer] Error saving checkpoint: {e}")

    def enqueue(self, event: Dict[str, Any]):
        with self.lock:
            self.collected_count += 1
            pending = self.get_pending_count()

            # Enforce bounded capacity
            if pending >= self.max_events:
                self.dropped_count += 1
                return False

            with open(self.queue_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
            return True

    def get_batch(self, batch_size: int = 100) -> List[Dict[str, Any]]:
        with self.lock:
            if not os.path.exists(self.queue_file):
                return []

            batch = []
            with open(self.queue_file, "r", encoding="utf-8") as f:
                f.seek(self._read_offset)
                for _ in range(batch_size):
                    line = f.readline()
                    if not line:
                        break
                    if line.strip():
                        try:
                            batch.append(json.loads(line.strip()))
                        except Exception:
                            continue
            return batch

    def acknowledge_batch(self, count: int, byte_length: Optional[int] = None):
        """Advance persistent checkpoint offset after receiver acknowledges receipt."""
        with self.lock:
            if not os.path.exists(self.queue_file) or count <= 0:
                return

            with open(self.queue_file, "r", encoding="utf-8") as f:
                f.seek(self._read_offset)
                for _ in range(count):
                    line = f.readline()
                    if not line:
                        break
                new_offset = f.tell()

            self.delivered_count += count
            self._save_checkpoint(new_offset)

            # Compact queue file if read offset surpasses 5MB or file end
            self._maybe_compact()

    def _maybe_compact(self):
        if not os.path.exists(self.queue_file):
            return
        size = os.path.getsize(self.queue_file)
        if self._read_offset >= size:
            # All events delivered; reset queue file to 0
            with open(self.queue_file, "w", encoding="utf-8") as f:
                f.truncate(0)
            self._save_checkpoint(0)
        elif self._read_offset > 5 * 1024 * 1024:
            # Compact file
            temp_queue = self.queue_file + ".compact.tmp"
            with open(self.queue_file, "r", encoding="utf-8") as fin, open(temp_queue, "w", encoding="utf-8") as fout:
                fin.seek(self._read_offset)
                for line in fin:
                    fout.write(line)
            os.replace(temp_queue, self.queue_file)
            self._save_checkpoint(0)

    def get_pending_count(self) -> int:
        with self.lock:
            if not os.path.exists(self.queue_file):
                return 0
            count = 0
            with open(self.queue_file, "r", encoding="utf-8") as f:
                f.seek(self._read_offset)
                for line in f:
                    if line.strip():
                        count += 1
            return count

    def get_buffer_utilization(self) -> float:
        pending = self.get_pending_count()
        return round((pending / self.max_events) * 100.0, 2)
