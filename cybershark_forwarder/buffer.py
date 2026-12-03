import json
import logging
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger("cybershark.forwarder.buffer")


class DiskBoundedQueue:
    """
    Persistent SQLite WAL Bounded FIFO Buffer with Atomic Checkpointing and Loss Accounting.
    Guarantees zero event loss across outages or restarts up to max_events capacity,
    reclaiming delivered entries cleanly on server ACK.
    """

    def __init__(self, buffer_dir: str = "./forwarder_buffer", max_events: int = 10000):
        self.buffer_dir = buffer_dir
        self.max_events = max(1, int(max_events))
        self.lock = threading.RLock()

        os.makedirs(self.buffer_dir, exist_ok=True)
        self.db_path = os.path.join(self.buffer_dir, "forwarder_buffer.db")

        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=15.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()

        self.collected_count = 0
        self.delivered_count = 0
        self.dropped_count = 0
        self._load_counters()

    def _init_schema(self):
        with self.lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS event_queue (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload TEXT NOT NULL,
                    enqueued_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS buffer_counters (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    collected_count INTEGER NOT NULL DEFAULT 0,
                    delivered_count INTEGER NOT NULL DEFAULT 0,
                    dropped_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO buffer_counters (id, collected_count, delivered_count, dropped_count) VALUES (1, 0, 0, 0)"
            )
            self._conn.commit()

    def _load_counters(self):
        with self.lock:
            row = self._conn.execute(
                "SELECT collected_count, delivered_count, dropped_count FROM buffer_counters WHERE id = 1"
            ).fetchone()
            if row:
                self.collected_count, self.delivered_count, self.dropped_count = int(row[0]), int(row[1]), int(row[2])

    def _sync_counters(self):
        self._conn.execute(
            "UPDATE buffer_counters SET collected_count = ?, delivered_count = ?, dropped_count = ? WHERE id = 1",
            (self.collected_count, self.delivered_count, self.dropped_count),
        )

    def enqueue(self, event: Dict[str, Any]) -> bool:
        with self.lock:
            self.collected_count += 1
            pending = self.get_pending_count()
            if pending >= self.max_events:
                self.dropped_count += 1
                self._sync_counters()
                self._conn.commit()
                logger.warning(
                    "[Buffer] SQLite queue full (%d/%d pending). Dropped overflow event (total dropped=%d).",
                    pending,
                    self.max_events,
                    self.dropped_count,
                )
                return False

            payload = json.dumps(event, separators=(",", ":"))
            self._conn.execute(
                "INSERT INTO event_queue (payload, enqueued_at) VALUES (?, ?)",
                (payload, time.time()),
            )
            self._sync_counters()
            self._conn.commit()
            return True

    def get_batch(self, batch_size: int = 100) -> List[Dict[str, Any]]:
        with self.lock:
            rows = self._conn.execute(
                "SELECT payload FROM event_queue ORDER BY seq ASC LIMIT ?",
                (max(1, int(batch_size)),),
            ).fetchall()
            batch: List[Dict[str, Any]] = []
            for (raw,) in rows:
                try:
                    batch.append(json.loads(raw))
                except Exception as exc:
                    logger.error("[Buffer] Corrupted queued event skipped: %s", exc)
            return batch

    def acknowledge_batch(self, count: int, byte_length: Optional[int] = None):
        """Atomically delete acknowledged oldest events and advance delivered counter."""
        if count <= 0:
            return
        with self.lock:
            rows = self._conn.execute(
                "SELECT seq FROM event_queue ORDER BY seq ASC LIMIT ?",
                (int(count),),
            ).fetchall()
            if not rows:
                return
            max_seq = int(rows[-1][0])
            cur = self._conn.execute("DELETE FROM event_queue WHERE seq <= ?", (max_seq,))
            deleted = max(0, int(cur.rowcount or 0))
            self.delivered_count += deleted
            self._sync_counters()
            self._conn.commit()

    def get_pending_count(self) -> int:
        with self.lock:
            row = self._conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()
            return int(row[0]) if row else 0

    def get_buffer_utilization(self) -> float:
        with self.lock:
            pending = self.get_pending_count()
            if self.max_events <= 0:
                return 0.0
            return round(min(100.0, (pending / self.max_events) * 100.0), 2)

    def close(self):
        with self.lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def __del__(self):
        try:
            if hasattr(self, "_conn") and self._conn is not None:
                self._conn.close()
        except Exception:
            pass
