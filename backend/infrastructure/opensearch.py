"""
OpenSearch Client Wrapper with Retries, Health Checks, Bulk Indexing, and Tenant-Scoped Log Search.
"""

import datetime
import logging
from typing import Any, Dict, List, Optional, Tuple
from opensearchpy import OpenSearch, helpers

from backend.config import settings
from backend.infrastructure.index_manager import daily_logs_index_name, ensure_opensearch_indices

logger = logging.getLogger("cybershark.opensearch")


class OpenSearchService:
    def __init__(self):
        self._client: Optional[OpenSearch] = None

    def get_client(self) -> Optional[OpenSearch]:
        if not settings.OPENSEARCH_ENABLED:
            return None
        if self._client is None:
            auth = None
            if settings.OPENSEARCH_USER and settings.OPENSEARCH_PASSWORD:
                auth = (settings.OPENSEARCH_USER, settings.OPENSEARCH_PASSWORD)
            self._client = OpenSearch(
                hosts=[settings.OPENSEARCH_URL],
                http_auth=auth,
                use_ssl=settings.OPENSEARCH_URL.startswith("https"),
                verify_certs=settings.OPENSEARCH_VERIFY_CERTS,
                timeout=10,
                max_retries=2,
                retry_on_timeout=True,
            )
        return self._client

    def health_check(self) -> Dict[str, Any]:
        if not settings.OPENSEARCH_ENABLED:
            return {"enabled": False, "connected": False, "status": "disabled"}
        try:
            client = self.get_client()
            if client and client.ping():
                cluster = client.cluster.health()
                return {
                    "enabled": True,
                    "connected": True,
                    "status": cluster.get("status", "unknown"),
                    "cluster_name": cluster.get("cluster_name"),
                }
            return {"enabled": True, "connected": False, "status": "unreachable"}
        except Exception as exc:
            logger.warning("OpenSearch health check failed: %s", exc)
            return {"enabled": True, "connected": False, "status": "error", "error": str(exc)}

    def ensure_templates(self) -> Optional[Dict[str, Any]]:
        client = self.get_client()
        if not client:
            return None
        return ensure_opensearch_indices(client)

    def bulk_index_events(self, events: List[Dict[str, Any]]) -> Tuple[int, List[Dict[str, Any]]]:
        """Bulk index events into daily siem-logs-YYYY.MM.DD indices. Returns (indexed_count, errors)."""
        if not events:
            return 0, []
        client = self.get_client()
        if not client:
            raise RuntimeError("OpenSearch is disabled or unavailable")

        actions = []
        for ev in events:
            ts_str = ev.get("@timestamp") or ev.get("timestamp")
            try:
                dt = datetime.datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
            except Exception:
                dt = datetime.datetime.now(datetime.timezone.utc)
            idx_name = daily_logs_index_name(dt)
            actions.append({
                "_op_type": "index",
                "_index": idx_name,
                "_id": ev["event_id"],
                "_source": ev,
            })

        success_count, errors = helpers.bulk(
            client,
            actions,
            raise_on_error=False,
            refresh="wait_for",
        )
        return int(success_count), list(errors) if errors else []

    def search_logs(
        self,
        org_id: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        severity: Optional[str] = None,
        agent_id: Optional[str] = None,
        hostname: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        user: Optional[str] = None,
        event_id: Optional[str] = None,
        query: Optional[str] = None,
        page: int = 1,
        size: int = 50,
        sort_order: str = "desc",
    ) -> Dict[str, Any]:
        """Execute tenant-isolated OpenSearch query with time-bucketed histogram."""
        client = self.get_client()
        if not client:
            raise RuntimeError("OpenSearch is disabled or unavailable")

        must_clauses: List[Dict[str, Any]] = [{"term": {"org_id": org_id}}]
        if severity:
            must_clauses.append({"term": {"severity": severity.lower()}})
        if agent_id:
            must_clauses.append({"term": {"agent_id": agent_id}})
        if hostname:
            must_clauses.append({"term": {"hostname": hostname}})
        if source_ip:
            must_clauses.append({"term": {"source_ip": source_ip}})
        if destination_ip:
            must_clauses.append({"term": {"destination_ip": destination_ip}})
        if user:
            must_clauses.append({"term": {"user": user}})
        if event_id:
            must_clauses.append({"term": {"event_id": event_id}})
        if start_time or end_time:
            rng: Dict[str, Any] = {}
            if start_time:
                rng["gte"] = start_time
            if end_time:
                rng["lte"] = end_time
            must_clauses.append({"range": {"@timestamp": rng}})

        if query:
            # Support key:value pairs and bounded free-text query
            q_clean = query.strip()[:512]
            kv_tokens = [t for t in q_clean.split() if ":" in t and not t.startswith(":")]
            text_tokens = [t for t in q_clean.split() if ":" not in t]
            for kv in kv_tokens[:10]:
                k, v = kv.split(":", 1)
                if k in {"source_ip", "destination_ip", "hostname", "agent_id", "user", "severity", "event_id", "os_type"}:
                    must_clauses.append({"term": {k: v}})
            if text_tokens:
                must_clauses.append({
                    "simple_query_string": {
                        "query": " ".join(text_tokens),
                        "fields": ["raw_message", "hostname", "user", "event_type"],
                        "default_operator": "AND",
                    }
                })

        body = {
            "from": (page - 1) * size,
            "size": size,
            "sort": [{"@timestamp": {"order": "asc" if sort_order.lower() == "asc" else "desc"}}],
            "query": {"bool": {"filter": must_clauses}},
            "aggs": {
                "timeline": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "fixed_interval": "1h",
                        "min_doc_count": 0,
                    }
                }
            },
        }
        res = client.search(index="siem-logs-*", body=body, ignore_unavailable=True)
        hits = res.get("hits", {})
        total = hits.get("total", {}).get("value", 0)
        items = [h.get("_source", {}) for h in hits.get("hits", [])]
        buckets = [
            {"timestamp": b.get("key_as_string"), "count": b.get("doc_count", 0)}
            for b in res.get("aggregations", {}).get("timeline", {}).get("buckets", [])
        ]
        return {"events": items, "total": total, "histogram": buckets, "backend": "opensearch"}


opensearch_service = OpenSearchService()
