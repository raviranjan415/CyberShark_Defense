import datetime
import hashlib
import json
import logging
import os
import re
import time
import threading
from typing import Dict, List, Optional, Any, Tuple
from collections import defaultdict, deque
import bisect
from backend.config import settings

logger = logging.getLogger("cybershark.event_store")
_TOKEN_RE = re.compile(r"[a-zA-Z0-9_\.\-]+")
DEFAULT_RETENTION_DAYS = max(1, int(os.getenv("CYBERSHARK_RETENTION_DAYS", "7")))
ARCHIVE_DIR = os.getenv("CYBERSHARK_ARCHIVE_DIR", "./archives")

VALID_SOURCE_TYPES = (
    "ENDPOINT_FORWARDER",
    "WEB_APPLICATION",
    "SECURITY_CONNECTOR",
    "CLOUD_INTEGRATION",
    "AUTHORIZED_API",
    "INTERNAL_PLATFORM_AUDIT",
)


class EventStore:
    """
    High-Performance, Thread-Safe In-Process Indexed Security Event Store.
    Provides sub-millisecond multi-field filtering, full-text token search,
    and time-window correlation across tens of thousands of security events.
    """
    def __init__(self, max_events: int = 100000, persist_path: Optional[str] = None):
        self.max_events = max_events
        self.persist_path = persist_path or os.getenv("CYBERSHARK_EVENTS_PATH", "./data/events.jsonl")
        self.lock = threading.RLock()
        
        # Primary storage: id -> event dict
        self._events: Dict[str, Dict[str, Any]] = {}
        # Chronological index: list of (timestamp_epoch, event_id)
        self._timeline: List[Tuple[float, str]] = []
        # Deterministic O(1) sort-key lookup eliminating O(N) per-query timeline dict rebuilds
        self._event_sort_key: Dict[str, Tuple[float, str]] = {}
        
        # Inverted index tables: field_name -> value -> set of event_ids
        self._indexes: Dict[str, Dict[str, set]] = {
            "agent_id": defaultdict(set),
            "host": defaultdict(set),
            "user": defaultdict(set),
            "source_ip": defaultdict(set),
            "destination_ip": defaultdict(set),
            "severity": defaultdict(set),
            "source": defaultdict(set),
            "source_type": defaultdict(set),
            "event_type": defaultdict(set),
            "status": defaultdict(set),
            "org_id": defaultdict(set),
        }

        # Dead-letter quarantine for malformed or schema-rejected events
        self._quarantined_events: List[Dict[str, Any]] = []
        
        # Inverted token index for full-text search: token -> set of event_ids
        self._token_index: Dict[str, set] = defaultdict(set)
        
        # Listeners for real-time live ingestion
        self._listeners: List[Any] = []

        # Real-time Ingestion Tracking for Real Measured EPS
        self._recent_ingestion_timestamps: deque = deque()
        
        # Ensure data directory exists
        self.retention_days = DEFAULT_RETENTION_DAYS
        self.archive_dir = ARCHIVE_DIR
        self.last_retention_summary: Dict[str, Any] = {}
        self.mutation_seq: int = 0
        os.makedirs(os.path.dirname(self.persist_path), exist_ok=True)
        self._load_persisted()

    def add_listener(self, callback):
        with self.lock:
            self._listeners.append(callback)

    def remove_listener(self, callback):
        with self.lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    def _tokenize(self, text: str) -> List[str]:
        if not text:
            return []
        tokens = _TOKEN_RE.findall(text.lower())
        return [t for t in tokens if len(t) >= 2]

    def _event_field_value(self, event: Dict[str, Any], field: str) -> Any:
        if field == "agent_id":
            return event.get("forwarderId") or event.get("agent_id")
        if field == "source_ip":
            return event.get("sourceIp") or event.get("source_ip")
        if field == "destination_ip":
            return event.get("destinationIp") or event.get("destination_ip")
        if field == "source_type":
            return event.get("sourceType") or event.get("source_type")
        if field == "event_type":
            return event.get("eventType") or event.get("event_type")
        if field == "org_id":
            return event.get("orgId") or event.get("org_id") or "ORG-CYBERSHARK"
        return event.get(field)

    def _event_text_corpus(self, event: Dict[str, Any]) -> str:
        return (
            f"{event.get('id', '')} {event.get('event_id', '')} {event.get('sourceEventId', '')} "
            f"{event.get('forwarderId', '')} {event.get('agent_id', '')} "
            f"{event.get('eventType', '')} {event.get('rawLog', '')} "
            f"{event.get('message', '')} {event.get('host', '')} "
            f"{event.get('user', '')} {event.get('sourceIp', '')}"
        )

    def _evict_event_internal(self, oldest_id: str) -> None:
        """Purge evicted event from primary map, sort keys, field indexes, and token index to prevent unbounded leaks."""
        old_ev = self._events.pop(oldest_id, None)
        self._event_sort_key.pop(oldest_id, None)
        if not old_ev:
            return
        for field, index_map in self._indexes.items():
            val = self._event_field_value(old_ev, field)
            if val is not None:
                val_str = str(val).lower().strip()
                bucket = index_map.get(val_str)
                if bucket:
                    bucket.discard(oldest_id)
                    if not bucket:
                        del index_map[val_str]
        for token in self._tokenize(self._event_text_corpus(old_ev)):
            tbucket = self._token_index.get(token)
            if tbucket:
                tbucket.discard(oldest_id)
                if not tbucket:
                    del self._token_index[token]

    def _load_persisted(self):
        if not os.path.exists(self.persist_path):
            return
        try:
            with open(self.persist_path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        try:
                            ev = json.loads(line.strip())
                            self._index_event_internal(ev, persist=False)
                        except Exception:
                            continue
        except Exception as e:
            print(f"[EventStore] Warning loading persisted events: {e}")

    def validate_event_schema(self, event: Any) -> Tuple[bool, Optional[str]]:
        """Validate minimum required telemetry schema before indexing."""
        if not isinstance(event, dict):
            return False, "Event payload must be a JSON object"
        if event.get("_parse_error") or event.get("parsed_ok") is False:
            return False, str(event.get("_parse_error") or event.get("parse_error") or "Parse failure")
        has_content = any(
            isinstance(event.get(k), str) and event.get(k).strip()
            for k in ("rawLog", "raw_event", "raw_message", "message", "eventType", "event_type", "title")
        ) or event.get("eventId") is not None
        if not has_content:
            return False, "Missing required telemetry payload (rawLog, message, or eventType)"
        return True, None

    def quarantine_event(self, event: Any, reason: str, org_id: str = "ORG-CYBERSHARK", dlq_id: Optional[str] = None) -> Dict[str, Any]:
        """Isolate malformed or rejected events into dead-letter quarantine."""
        import uuid
        ev_id = dlq_id or (event.get("event_id") if isinstance(event, dict) else None) or f"DLQ-{uuid.uuid4().hex[:10].upper()}"
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        record = {
            "event_id": ev_id,
            "id": ev_id,
            "quarantinedAt": now_iso,
            "ingested_at": now_iso,
            "@timestamp": now_iso,
            "orgId": org_id,
            "org_id": org_id,
            "parsed_ok": False,
            "parse_error": reason,
            "reason": reason,
            "raw_event": event if isinstance(event, str) else json.dumps(event),
            "rawPayload": event,
        }
        with self.lock:
            self._quarantined_events.append(record)
            if len(self._quarantined_events) > 1000:
                self._quarantined_events.pop(0)
        return record

    def remove_quarantined_event(self, event_id: str, org_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self.lock:
            for idx, q in enumerate(self._quarantined_events):
                if (q.get("event_id") == event_id or q.get("id") == event_id) and (not org_id or q.get("orgId") == org_id):
                    return self._quarantined_events.pop(idx)
            return None

    def get_quarantined_events(self, org_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self.lock:
            items = self._quarantined_events
            if org_id:
                items = [q for q in items if q.get("orgId") == org_id]
            return list(reversed(items[-limit:]))

    def _index_event_internal(self, event: Dict[str, Any], persist: bool = True):
        event_id = event["id"]
        
        # Parse timestamp to epoch seconds
        ts_str = event.get("timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            ts_clean = ts_str.replace("Z", "+00:00")
            dt = datetime.datetime.fromisoformat(ts_clean)
            epoch = dt.timestamp()
        except Exception:
            epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()

        # Deduplication check
        if event_id in self._events:
            return self._events[event_id]

        # Provenance & ingestion metadata defaults
        if "ingestionTimestamp" not in event:
            event["ingestionTimestamp"] = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        if "validationStatus" not in event:
            event["validationStatus"] = "VALID"
        if "sourceType" not in event or not event["sourceType"]:
            if event.get("forwarderId") or event.get("deviceId"):
                event["sourceType"] = "ENDPOINT_FORWARDER"
            else:
                event["sourceType"] = "AUTHORIZED_API"

        # Calculate SHA-256 evidence hash if missing
        if "hashSha256" not in event or not event["hashSha256"]:
            raw_content = f"{event_id}|{ts_str}|{event.get('source')}|{event.get('eventType')}|{event.get('host')}|{event.get('user')}|{event.get('rawLog', '')}"
            event["hashSha256"] = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()

        # Persist before advertising success or exposing the event through the hot cache.
        if persist and not settings.OPENSEARCH_ENABLED and not settings.WAZUH_INDEXER_URL.strip():
            if not self.persist_path:
                raise RuntimeError("Local event persistence is not configured")
            with open(self.persist_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
                f.flush()
                os.fsync(f.fileno())

        # Store in primary table
        self._events[event_id] = event
        sort_key = (epoch, event_id)
        self._event_sort_key[event_id] = sort_key

        # Insert into chronological timeline in O(1) when ordered; bisect only for out-of-order arrivals
        if not self._timeline or sort_key >= self._timeline[-1]:
            self._timeline.append(sort_key)
        else:
            bisect.insort(self._timeline, sort_key)

        # Index standard fields
        for field, index_map in self._indexes.items():
            val = self._event_field_value(event, field)
            if val is not None:
                val_str = str(val).lower().strip()
                index_map[val_str].add(event_id)

        # Full-text token indexing (include id, agent/forwarder id, and core text fields)
        for token in self._tokenize(self._event_text_corpus(event)):
            self._token_index[token].add(event_id)

        self.mutation_seq += 1

        # Evict oldest in O(1) via insertion-ordered dict pop + amortized lazy _timeline compaction
        while len(self._events) > self.max_events:
            oldest_id = next(iter(self._events))
            self._evict_event_internal(oldest_id)
        if len(self._timeline) > self.max_events * 2:
            _evs = self._events
            self._timeline = [item for item in self._timeline if item[1] in _evs]

        return event

    def add_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Thread-safe ingestion of a single normalized security event."""
        with self.lock:
            from cybershark_forwarder.severity import normalize_severity_level

            # Ensure unique ID
            if "id" not in event or not event["id"]:
                import uuid
                event["id"] = f"EVT-{uuid.uuid4().hex[:8].upper()}"
            if "timestamp" not in event:
                event["timestamp"] = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
            if "status" not in event:
                event["status"] = "processed"
            event["severity"] = normalize_severity_level(event.get("severity"), default="info")

            normalized = self._index_event_internal(event, persist=True)

            # Record timestamp for real EPS calculation
            now_t = time.time()
            self._recent_ingestion_timestamps.append(now_t)

            # Notify listeners (e.g. WebSockets, detection engine)
            for listener in list(self._listeners):
                try:
                    listener(normalized)
                except Exception as e:
                    print(f"[EventStore] Listener notification error: {e}")

            return normalized

    ingest_event = add_event

    def add_events_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Batch ingestion for high-throughput forwarder delivery."""
        result = []
        to_persist = []
        with self.lock:
            from cybershark_forwarder.severity import normalize_severity_level

            for ev in events:
                if "id" not in ev or not ev["id"]:
                    import uuid
                    ev["id"] = f"EVT-{uuid.uuid4().hex[:8].upper()}"
                if "timestamp" not in ev:
                    ev["timestamp"] = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
                if "status" not in ev:
                    ev["status"] = "processed"
                ev["severity"] = normalize_severity_level(ev.get("severity"), default="info")

                normalized = self._index_event_internal(ev, persist=False)
                to_persist.append(normalized)
                result.append(normalized)

            if to_persist and self.persist_path and not settings.OPENSEARCH_ENABLED and not settings.WAZUH_INDEXER_URL.strip():
                try:
                    with open(self.persist_path, "a", encoding="utf-8") as f:
                        f.write("\n".join(json.dumps(e) for e in to_persist) + "\n")
                        f.flush()
                        os.fsync(f.fileno())
                except Exception as e:
                    logger.error("[EventStore] Error persisting batch: %s", e)

            # Record batch timestamps for real EPS calculation
            now_t = time.time()
            for _ in events:
                self._recent_ingestion_timestamps.append(now_t)

            for normalized in result:
                for listener in list(self._listeners):
                    try:
                        listener(normalized)
                    except Exception as e:
                        print(f"[EventStore] Listener notification error: {e}")

        return result

    def get_event_by_id(self, event_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            return self._events.get(event_id)

    def query_events(
        self,
        query: Optional[str] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
        source_type: Optional[str] = None,
        host: Optional[str] = None,
        user: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        event_type: Optional[str] = None,
        org_id: Optional[str] = None,
        start_epoch: Optional[float] = None,
        end_epoch: Optional[float] = None,
        page: int = 1,
        limit: int = 50,
        agent_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """
        Execute sub-millisecond filtered query using inverted set intersections.
        """
        with self.lock:
            candidate_ids: Optional[set] = None

            # 1. Time range filter using bisect
            if start_epoch is not None or end_epoch is not None:
                start_val = start_epoch if start_epoch is not None else 0.0
                end_val = end_epoch if end_epoch is not None else 9999999999.0

                start_idx = bisect.bisect_left(self._timeline, (start_val, ""))
                end_idx = bisect.bisect_right(self._timeline, (end_val, "\uffff"))
                _evs = self._events
                time_matched_ids = {self._timeline[i][1] for i in range(start_idx, end_idx) if self._timeline[i][1] in _evs}
                candidate_ids = time_matched_ids

            # Helper to intersect sets
            def intersect(field_map: Dict[str, set], search_val: Optional[str]):
                nonlocal candidate_ids
                if not search_val or search_val == "all":
                    return
                val_key = search_val.lower().strip()
                matched = field_map.get(val_key, set())
                if candidate_ids is None:
                    candidate_ids = set(matched)
                else:
                    candidate_ids &= matched

            # 2. Intersect indexed field values
            intersect(self._indexes["severity"], severity)
            intersect(self._indexes["source"], source)
            intersect(self._indexes["source_type"], source_type)
            intersect(self._indexes["host"], host)
            intersect(self._indexes["agent_id"], agent_id)
            intersect(self._indexes["user"], user)
            intersect(self._indexes["source_ip"], source_ip)
            intersect(self._indexes["destination_ip"], destination_ip)
            intersect(self._indexes["event_type"], event_type)
            if org_id:
                intersect(self._indexes["org_id"], org_id)

            # 3. Full-text search
            if query:
                tokens = self._tokenize(query)
                for t in tokens:
                    token_matches = set()
                    # Check exact token match or prefix match
                    for idx_tok, ids in self._token_index.items():
                        if t in idx_tok:
                            token_matches.update(ids)
                    if candidate_ids is None:
                        candidate_ids = token_matches
                    else:
                        candidate_ids &= token_matches

            # If no filters were applied, return all in reverse chronological order
            if candidate_ids is None:
                _evs = self._events
                all_ids = [item[1] for item in reversed(self._timeline) if item[1] in _evs]
            else:
                # Order candidates by reverse chronological sort key in O(K log K) without scanning all _timeline
                _sk = self._event_sort_key
                all_ids = sorted(candidate_ids, key=lambda eid: _sk.get(eid, (0.0, "")), reverse=True)

            total = len(all_ids)
            start_offset = (page - 1) * limit
            paginated_ids = all_ids[start_offset : start_offset + limit]

            results = [self._events[eid] for eid in paginated_ids if eid in self._events]
            return results, total

    def get_events_in_range(self, start_epoch: Optional[float] = None, end_epoch: Optional[float] = None, limit: int = 10000) -> List[Dict[str, Any]]:
        results, _ = self.query_events(start_epoch=start_epoch, end_epoch=end_epoch, limit=limit)
        return results


    def get_aggregations(self, time_window_hours: int = 24, org_id: Optional[str] = None, top_n: int = 25) -> Dict[str, Any]:
        """
        Compute statistical aggregations: count by severity, event_type, source, host,
        and timeline histogram buckets.
        """
        with self.lock:
            now_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()
            start_epoch = now_epoch - (time_window_hours * 3600)
            
            # Fetch events in time window using bisect
            start_idx = bisect.bisect_left(self._timeline, (start_epoch, ""))
            _evs = self._events
            window_event_ids = [self._timeline[i][1] for i in range(start_idx, len(self._timeline)) if self._timeline[i][1] in _evs]
            if org_id:
                org_key = org_id.lower().strip()
                org_ids = self._indexes["org_id"].get(org_key, set())
                window_event_ids = [eid for eid in window_event_ids if eid in org_ids]
            
            by_severity = defaultdict(int)
            by_event_type = defaultdict(int)
            by_source = defaultdict(int)
            by_host = defaultdict(int)
            
            # 12 histogram buckets
            num_buckets = 12
            bucket_duration = (time_window_hours * 3600) / num_buckets
            timeline_buckets = [
                {
                    "start": datetime.datetime.fromtimestamp(start_epoch + i * bucket_duration, tz=datetime.timezone.utc).strftime("%H:%M"),
                    "count": 0,
                    "critical": 0,
                    "high": 0
                }
                for i in range(num_buckets)
            ]
            
            for eid in window_event_ids:
                ev = self._events.get(eid)
                if not ev:
                    continue
                sev = (ev.get("severity") or "info").lower()
                by_severity[sev] += 1
                
                etype = ev.get("eventType") or ev.get("event_type") or "unknown"
                by_event_type[etype] += 1
                
                src = ev.get("source") or "unknown"
                by_source[src] += 1
                
                h = ev.get("host") or "unknown"
                by_host[h] += 1
                
                # Assign to timeline bucket
                ts_str = ev.get("timestamp")
                try:
                    dt = datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    ev_epoch = dt.timestamp()
                    bucket_idx = int((ev_epoch - start_epoch) // bucket_duration)
                    if 0 <= bucket_idx < num_buckets:
                        timeline_buckets[bucket_idx]["count"] += 1
                        if sev == "critical":
                            timeline_buckets[bucket_idx]["critical"] += 1
                        elif sev == "high":
                            timeline_buckets[bucket_idx]["high"] += 1
                except Exception:
                    pass
            
            if not self._events or not window_event_ids:
                eps = 0.0
            else:
                active_seconds = max(1, min(time_window_hours * 3600, int(now_epoch - (self._timeline[0][0] if self._timeline else now_epoch))))
                eps = round(len(window_event_ids) / active_seconds, 2)
            
            return {
                "total_events": len(self._events),
                "window_events": len(window_event_ids),
                "time_window_hours": time_window_hours,
                "eps": eps,
                "by_severity": dict(by_severity),
                "by_event_type": dict(sorted(by_event_type.items(), key=lambda x: x[1], reverse=True)[:25]),
                "by_source": dict(sorted(by_source.items(), key=lambda x: x[1], reverse=True)[:25]),
                "by_host": dict(sorted(by_host.items(), key=lambda x: x[1], reverse=True)[:max(1, top_n)]),
                "timeline": timeline_buckets,
            }

    def get_real_eps(self, window_seconds: float = 2.0) -> float:
        """
        Calculate true real-time events per second based on the moving window of actual ingested events.
        Never manufactures synthetic numbers.
        """
        with self.lock:
            now = time.time()
            cutoff = now - window_seconds
            while self._recent_ingestion_timestamps and self._recent_ingestion_timestamps[0] < cutoff:
                self._recent_ingestion_timestamps.popleft()
            if not self._recent_ingestion_timestamps:
                return 0.0
            return round(len(self._recent_ingestion_timestamps) / window_seconds, 2)

    def count(self) -> int:
        with self.lock:
            return len(self._events)

    def _compact_persist_file_locked(self) -> None:
        if not self.persist_path or settings.OPENSEARCH_ENABLED or settings.WAZUH_INDEXER_URL.strip():
            return
        os.makedirs(os.path.dirname(self.persist_path), exist_ok=True)
        tmp_path = f"{self.persist_path}.compact.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            for _ep, eid in self._timeline:
                ev = self._events.get(eid)
                if ev:
                    fh.write(json.dumps(ev) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self.persist_path)

    def prune_expired_events(
        self,
        retention_days: Optional[int] = None,
        *,
        now: Optional[datetime.datetime] = None,
        archive: bool = True,
        archive_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Enforce lightweight searchable retention (default 7 days).
        Preserves every event with timestamp >= (now - retention_days); archives older events
        out of hot search/CSQL storage into SHA-256 archived JSONL without touching DB evidence/audit.
        """
        days = int(retention_days if retention_days is not None else self.retention_days)
        now_dt = now or datetime.datetime.now(datetime.timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=datetime.timezone.utc)
        cutoff_epoch = now_dt.timestamp() - (max(1, days) * 86400)

        archived_events: List[Dict[str, Any]] = []
        with self.lock:
            kept_timeline: List[Tuple[float, str]] = []
            for ep, eid in self._timeline:
                if ep < cutoff_epoch and eid in self._events:
                    ev_copy = self._events.get(eid)
                    if ev_copy:
                        archived_events.append(ev_copy)
                    self._evict_event_internal(eid)
                elif eid in self._events:
                    kept_timeline.append((ep, eid))
            self._timeline = kept_timeline
            if archived_events:
                self.mutation_seq += 1
                self._compact_persist_file_locked()

        archive_path = None
        archive_sha256 = None
        if archive and archived_events:
            out_dir = archive_dir or self.archive_dir
            os.makedirs(out_dir, exist_ok=True)
            archive_id = f"ARCH-{now_dt.strftime('%Y%m%d%H%M%S')}"
            archive_path = os.path.join(out_dir, f"{archive_id}.jsonl")
            h = hashlib.sha256()
            with open(archive_path, "wb") as af:
                for ev in archived_events:
                    line = (json.dumps(ev) + "\n").encode("utf-8")
                    h.update(line)
                    af.write(line)
            archive_sha256 = h.hexdigest()
            with open(f"{archive_path}.sha256", "w", encoding="utf-8") as sf:
                sf.write(f"{archive_sha256}  {os.path.basename(archive_path)}\n")

        storage_health = self.get_storage_health()
        summary = {
            "retentionDays": days,
            "cutoffIso": datetime.datetime.fromtimestamp(cutoff_epoch, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "archivedCount": len(archived_events),
            "remainingActiveCount": self.count(),
            "archivePath": archive_path,
            "archiveSha256": archive_sha256,
            "storageHealth": storage_health,
        }
        self.last_retention_summary = summary
        return summary

    def list_archives(self, archive_dir: Optional[str] = None, org_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Enumerate archived JSONL retention snapshots with SHA-256 verification."""
        out_dir = archive_dir or self.archive_dir
        if not os.path.isdir(out_dir):
            return []
        items: List[Dict[str, Any]] = []
        for fn in sorted(os.listdir(out_dir), reverse=True):
            if not fn.endswith(".jsonl"):
                continue
            fp = os.path.join(out_dir, fn)
            if not os.path.isfile(fp):
                continue
            h = hashlib.sha256()
            ev_count = 0
            oldest: Optional[str] = None
            newest: Optional[str] = None
            with open(fp, "rb") as rf:
                for raw_line in rf:
                    h.update(raw_line)
                    txt = raw_line.decode("utf-8", errors="ignore").strip()
                    if not txt:
                        continue
                    try:
                        obj = json.loads(txt)
                    except ValueError:
                        continue
                    if org_id and (obj.get("orgId") or obj.get("org_id") or "ORG-CYBERSHARK") != org_id:
                        continue
                    ev_count += 1
                    ts = str(obj.get("timestamp") or obj.get("@timestamp") or "")
                    if ts:
                        if oldest is None or ts < oldest:
                            oldest = ts
                        if newest is None or ts > newest:
                            newest = ts
            actual_sha = h.hexdigest()
            sidecar_path = f"{fp}.sha256"
            expected_sha: Optional[str] = None
            if os.path.isfile(sidecar_path):
                with open(sidecar_path, "r", encoding="utf-8", errors="ignore") as sf:
                    expected_sha = sf.read().strip().split()[0].lower()
            elif isinstance(self.last_retention_summary, dict) and self.last_retention_summary.get("archivePath") == fp:
                expected_sha = (self.last_retention_summary.get("archiveSha256") or "").lower() or None
            integrity_valid = (actual_sha == expected_sha) if expected_sha else True
            st = os.stat(fp)
            items.append({
                "archiveId": fn[:-6],
                "filename": fn,
                "path": fp,
                "bytes": st.st_size,
                "eventCount": ev_count,
                "sha256": actual_sha,
                "expectedSha256": expected_sha,
                "integrityValid": integrity_valid,
                "oldestEventAt": oldest,
                "newestEventAt": newest,
                "createdAt": datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            })
        return items

    def retrieve_archived_events(
        self,
        archive_id: Optional[str] = None,
        *,
        org_id: Optional[str] = None,
        query: Optional[str] = None,
        start_epoch: Optional[float] = None,
        end_epoch: Optional[float] = None,
        limit: int = 100,
        verify_integrity: bool = True,
        archive_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Search and retrieve tenant-isolated events from SHA-256 archived retention files."""
        out_dir = archive_dir or self.archive_dir
        if not os.path.isdir(out_dir):
            return {"archivesChecked": 0, "integrityValid": True, "totalMatched": 0, "events": []}

        if archive_id:
            clean_id = os.path.basename(archive_id).replace(".jsonl", "")
            targets = [os.path.join(out_dir, f"{clean_id}.jsonl")]
            if not os.path.isfile(targets[0]):
                raise FileNotFoundError(f"Archive '{clean_id}' not found")
        else:
            targets = [
                os.path.join(out_dir, fn)
                for fn in sorted(os.listdir(out_dir), reverse=True)
                if fn.endswith(".jsonl")
            ]

        needle = (query or "").strip().lower()
        matched: List[Dict[str, Any]] = []
        all_valid = True
        archives_checked = 0

        for fp in targets:
            if not os.path.isfile(fp):
                continue
            archives_checked += 1
            h = hashlib.sha256()
            file_rows: List[Dict[str, Any]] = []
            with open(fp, "rb") as rf:
                for raw_line in rf:
                    h.update(raw_line)
                    txt = raw_line.decode("utf-8", errors="ignore").strip()
                    if not txt:
                        continue
                    try:
                        obj = json.loads(txt)
                    except ValueError:
                        continue
                    if org_id and (obj.get("orgId") or obj.get("org_id") or "ORG-CYBERSHARK") != org_id:
                        continue
                    if start_epoch is not None or end_epoch is not None:
                        try:
                            ts_s = str(obj.get("timestamp") or obj.get("@timestamp") or "")
                            ep = datetime.datetime.fromisoformat(ts_s.replace("Z", "+00:00")).timestamp()
                        except Exception:
                            ep = 0.0
                        if start_epoch is not None and ep < start_epoch:
                            continue
                        if end_epoch is not None and ep > end_epoch:
                            continue
                    if needle and needle not in json.dumps(obj).lower():
                        continue
                    file_rows.append(obj)

            actual_sha = h.hexdigest()
            sidecar_path = f"{fp}.sha256"
            if verify_integrity and os.path.isfile(sidecar_path):
                with open(sidecar_path, "r", encoding="utf-8", errors="ignore") as sf:
                    expected_sha = sf.read().strip().split()[0].lower()
                if actual_sha != expected_sha:
                    all_valid = False
                    raise RuntimeError(f"Archive integrity check failed for {os.path.basename(fp)}")

            matched.extend(file_rows)

        matched.sort(key=lambda r: str(r.get("timestamp") or r.get("@timestamp") or ""), reverse=True)
        lim = max(1, min(1000, int(limit)))
        return {
            "archivesChecked": archives_checked,
            "integrityValid": all_valid,
            "totalMatched": len(matched),
            "events": matched[:lim],
        }

    def get_storage_health(self, disk_warning_pct: float = 85.0) -> Dict[str, Any]:
        import shutil
        with self.lock:
            total = len(self._events)
            oldest_iso = None
            newest_iso = None
            if self._timeline:
                valid_epochs = [ep for ep, eid in self._timeline if eid in self._events]
                if valid_epochs:
                    oldest_iso = datetime.datetime.fromtimestamp(valid_epochs[0], tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")
                    newest_iso = datetime.datetime.fromtimestamp(valid_epochs[-1], tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        jsonl_bytes = os.path.getsize(self.persist_path) if self.persist_path and os.path.exists(self.persist_path) else 0
        arch_bytes = 0
        arch_files = 0
        if os.path.isdir(self.archive_dir):
            for fn in os.listdir(self.archive_dir):
                fp = os.path.join(self.archive_dir, fn)
                if os.path.isfile(fp):
                    arch_files += 1
                    arch_bytes += os.path.getsize(fp)
        check_path = os.path.dirname(os.path.abspath(self.persist_path)) if self.persist_path else "."
        disk = shutil.disk_usage(check_path)
        used_pct = round((disk.used / max(disk.total, 1)) * 100.0, 2)
        avg_event_bytes = round(jsonl_bytes / total, 1) if total > 0 else 0.0
        return {
            "retentionDays": self.retention_days,
            "activeEvents": total,
            "oldestEventAt": oldest_iso,
            "newestEventAt": newest_iso,
            "eventsJsonlBytes": jsonl_bytes,
            "eventsJsonlMb": round(jsonl_bytes / (1024 * 1024), 2),
            "avgBytesPerEvent": avg_event_bytes,
            "archiveFiles": arch_files,
            "archiveBytes": arch_bytes,
            "diskFreeGb": round(disk.free / (1024 ** 3), 2),
            "diskTotalGb": round(disk.total / (1024 ** 3), 2),
            "diskUsedPercent": used_pct,
            "diskWarning": used_pct >= disk_warning_pct,
            "warningThresholdPercent": disk_warning_pct,
        }

# Global singleton event store instance
event_store = EventStore()
