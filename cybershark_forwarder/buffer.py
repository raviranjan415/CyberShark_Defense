import json
import logging
import os
import sqlite3
import threading
import time
import uuid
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
        self._conn.execute("PRAGMA synchronous=FULL;")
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
            self._conn.execute("CREATE TABLE IF NOT EXISTS source_checkpoint (source TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self._conn.commit()

    def checkpoint(self, source, default=None):
        with self.lock:
            row = self._conn.execute("SELECT value FROM source_checkpoint WHERE source=?", (source,)).fetchone()
            return json.loads(row[0]) if row else default

    def available(self):
        return max(0, self.max_events - self.get_pending_count())

    def enqueue_checkpoint(self, events, source, checkpoint):
        """Commit source progress and its events together, or leave both unchanged."""
        with self.lock:
            if len(events) > self.available():
                return False
            payloads = [json.dumps({**e, "id": e.get("id") or uuid.uuid4().hex}, separators=(",", ":")) for e in events]
            try:
                self._conn.executemany("INSERT INTO event_queue(payload,enqueued_at) VALUES(?,?)",
                    [(raw,time.time()) for raw in payloads])
                self._conn.execute("INSERT INTO source_checkpoint(source,value) VALUES(?,?) ON CONFLICT(source) DO UPDATE SET value=excluded.value",
                    (source,json.dumps(checkpoint)))
                self._conn.execute("UPDATE buffer_counters SET collected_count=collected_count+? WHERE id=1",(len(events),))
                self._conn.commit()
                self._load_counters()
                return True
            except Exception:
                self._conn.rollback()
                raise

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

            payload = json.dumps({**event, "id": event.get("id") or uuid.uuid4().hex}, separators=(",", ":"))
            self._conn.execute(
                "INSERT INTO event_queue (payload, enqueued_at) VALUES (?, ?)",
                (payload, time.time()),
            )
            self._sync_counters()
            self._conn.commit()
            return True

    def get_batch(self, batch_size: int = 100, max_bytes: int = 4 * 1024 * 1024) -> List[Dict[str, Any]]:
        """Stream oldest queued records row-by-row up to count or byte budget without buffering excess rows."""
        with self.lock:
            cur = self._conn.execute(
                "SELECT payload FROM event_queue ORDER BY seq ASC LIMIT ?",
                (max(1, int(batch_size)),),
            )
            batch: List[Dict[str, Any]] = []
            size = 0
            try:
                for (raw,) in cur:
                    size += len(raw.encode("utf-8")) + 256
                    if batch and size > max_bytes:
                        break
                    try:
                        batch.append(json.loads(raw))
                    except Exception as exc:
                        raise RuntimeError("Corrupt spool record. Preserve database for recovery.") from exc
            finally:
                cur.close()
            return batch

    def get_batch_metrics(self) -> Dict[str, Any]:
        """Return queue utilization and local counter snapshot for reconciliation diagnostics."""
        with self.lock:
            pending = self.get_pending_count()
            return {
                "pending": pending,
                "maxEvents": self.max_events,
                "utilizationPct": self.get_buffer_utilization(),
                "collected": self.collected_count,
                "delivered": self.delivered_count,
                "dropped": self.dropped_count,
            }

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
            if self._conn is None:
                return 0
            row = self._conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()
            return int(row[0]) if row else 0

    def get_buffer_utilization(self) -> float:
        with self.lock:
            pending = self.get_pending_count()
            if self.max_events <= 0:
                return 0.0
            return round(min(100.0, (pending / self.max_events) * 100.0), 2)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def close(self):
        with self.lock:
            if hasattr(self, "_conn") and self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def __del__(self):
        try:
            if hasattr(self, "_conn") and self._conn is not None:
                self._conn.close()
                self._conn = None
        except Exception:
            pass
