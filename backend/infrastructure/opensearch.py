"""
Canonical OpenSearch Client Wrapper with Retries, Health Checks, Bulk Indexing,
and Tenant-Scoped Log Search over `cybershark-logs-*`.
"""

import datetime
import logging
from typing import Any, Dict, List, Optional, Tuple
from opensearchpy import OpenSearch, helpers

from backend.config import settings
from backend.infrastructure.index_manager import (
    DLQ_INDEX_PATTERN,
    LOGS_INDEX_PATTERN,
    UNIFIED_SEARCH_INDEX_PATTERN,
    UPLOADS_INDEX_PATTERN,
    WAZUH_ALERTS_PATTERN,
    WAZUH_ARCHIVES_PATTERN,
    WAZUH_VULNERABILITIES_PATTERN,
    daily_dlq_index_name,
    daily_logs_index_name,
    daily_uploads_index_name,
    ensure_opensearch_indices,
    apply_retention_policy,
)

logger = logging.getLogger("cybershark.opensearch")


class OpenSearchService:
    def __init__(self):
        self._client: Optional[OpenSearch] = None
        self._client_url: Optional[str] = None

    def get_client(self) -> Optional[OpenSearch]:
        if not settings.OPENSEARCH_ENABLED and not settings.WAZUH_INDEXER_URL.strip():
            return None
        target_url = settings.resolved_indexer_url
        if self._client is not None and self._client_url is not None and self._client_url != target_url:
            self._client = None
        if self._client is None:
            auth = None
            user = settings.resolved_indexer_user
            password = settings.resolved_indexer_password
            if user and password:
                auth = (user, password)
            verify = settings.resolved_indexer_verify_ssl
            self._client = OpenSearch(
                hosts=[target_url],
                http_auth=auth,
                use_ssl=target_url.startswith("https"),
                verify_certs=verify,
                ssl_show_warn=verify,
                timeout=10,
                max_retries=2,
                retry_on_timeout=True,
            )
            self._client_url = target_url
        return self._client

    def health_check(self) -> Dict[str, Any]:
        if not settings.OPENSEARCH_ENABLED and not settings.WAZUH_INDEXER_URL.strip():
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
                    "index_pattern": UNIFIED_SEARCH_INDEX_PATTERN if settings.WAZUH_INDEXER_URL.strip() else LOGS_INDEX_PATTERN,
                    "url": settings.resolved_indexer_url,
                }
            logger.error("OpenSearch ping failed against %s", settings.resolved_indexer_url)
            return {"enabled": True, "connected": False, "status": "unreachable", "url": settings.resolved_indexer_url}
        except Exception as exc:
            logger.error("OpenSearch health check error (%s): %s", settings.resolved_indexer_url, exc)
            return {"enabled": True, "connected": False, "status": "error", "error": str(exc), "url": settings.resolved_indexer_url}

    def ensure_templates(self) -> Optional[Dict[str, Any]]:
        client = self.get_client()
        if not client:
            return None
        return ensure_opensearch_indices(client)

    def bulk_index_events(self, events: List[Dict[str, Any]]) -> Tuple[int, List[Dict[str, Any]]]:
        """Bulk index canonical events into daily cybershark-logs-YYYY.MM.DD indices."""
        if not events:
            return 0, []
        client = self.get_client()
        if not client:
            logger.error("OpenSearch bulk indexing aborted: OPENSEARCH_ENABLED=%s or client unreachable", settings.OPENSEARCH_ENABLED)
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
                "_id": ev.get("event_id") or ev.get("id"),
                "_source": ev,
            })

        try:
            success_count, errors = helpers.bulk(
                client,
                actions,
                raise_on_error=False,
                refresh="wait_for",
            )
            if errors:
                logger.error("OpenSearch bulk index reported %d item error(s): %s", len(errors), errors[:3])
            return int(success_count), list(errors) if errors else []
        except Exception as exc:
            logger.error("OpenSearch helpers.bulk failed: %s", exc, exc_info=True)
            raise

    def bulk_index_dlq(self, dlq_docs: List[Dict[str, Any]]) -> Tuple[int, List[Dict[str, Any]]]:
        """Bulk index failed/malformed events into daily cybershark-dlq-YYYY.MM.DD indices."""
        if not dlq_docs:
            return 0, []
        client = self.get_client()
        if not client:
            raise RuntimeError("OpenSearch is disabled or unavailable")
        actions = []
        for doc in dlq_docs:
            ts_str = doc.get("@timestamp") or doc.get("timestamp")
            try:
                dt = datetime.datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
            except Exception:
                dt = datetime.datetime.now(datetime.timezone.utc)
            actions.append({
                "_op_type": "index",
                "_index": daily_dlq_index_name(dt),
                "_id": doc.get("event_id") or doc.get("id"),
                "_source": doc,
            })
        success_count, errors = helpers.bulk(client, actions, raise_on_error=False, refresh="wait_for")
        return int(success_count), list(errors) if errors else []

    def bulk_index_uploads(self, events: List[Dict[str, Any]]) -> Tuple[int, List[Dict[str, Any]]]:
        """Bulk index uploaded telemetry events into daily cybershark-uploads-YYYY.MM.DD indices."""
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
            actions.append({
                "_op_type": "index",
                "_index": daily_uploads_index_name(dt),
                "_id": ev.get("event_id") or ev.get("id"),
                "_source": ev,
            })
        success_count, errors = helpers.bulk(client, actions, raise_on_error=False, refresh="wait_for")
        return int(success_count), list(errors) if errors else []

    def search_dlq(self, org_id: str, limit: int = 100) -> Dict[str, Any]:
        client = self.get_client()
        if not client:
            raise RuntimeError("OpenSearch is disabled or unavailable")
        res = client.search(
            index=DLQ_INDEX_PATTERN,
            body={
                "size": limit,
                "sort": [{"@timestamp": {"order": "desc"}}],
                "query": {"bool": {"filter": [{"term": {"org_id": org_id}}]}},
            },
            ignore_unavailable=True,
        )
        hits = res.get("hits", {})
        return {
            "total": hits.get("total", {}).get("value", 0),
            "items": [h.get("_source", {}) for h in hits.get("hits", [])],
        }

    def delete_dlq_doc(self, event_id: str) -> bool:
        client = self.get_client()
        if not client:
            return False
        res = client.delete_by_query(
            index=DLQ_INDEX_PATTERN,
            body={"query": {"term": {"event_id": event_id}}},
            refresh=True,
            ignore_unavailable=True,
        )
        return bool(res.get("deleted", 0))

    def get_cluster_and_index_stats(self, org_id: Optional[str] = None) -> Dict[str, Any]:
        """Collect real OpenSearch/Wazuh Indexer cluster health, daily log, upload, Wazuh, and DLQ counts."""
        if not settings.OPENSEARCH_ENABLED and not settings.WAZUH_INDEXER_URL.strip():
            return {"enabled": False, "connected": False, "status": "disabled", "indices": [], "logDocs": 0, "dlqDocs": 0, "uploadDocs": 0, "wazuhAlertDocs": 0, "wazuhVulnDocs": 0}
        client = self.get_client()
        if not client:
            return {"enabled": True, "connected": False, "status": "unreachable", "indices": [], "logDocs": 0, "dlqDocs": 0, "uploadDocs": 0, "wazuhAlertDocs": 0, "wazuhVulnDocs": 0}
        try:
            health = client.cluster.health()
            pattern = f"{LOGS_INDEX_PATTERN},{DLQ_INDEX_PATTERN},{UPLOADS_INDEX_PATTERN},{WAZUH_ALERTS_PATTERN},{WAZUH_ARCHIVES_PATTERN},{WAZUH_VULNERABILITIES_PATTERN}"
            indices = client.cat.indices(index=pattern, format="json") or []
            log_docs = 0
            dlq_docs = 0
            upload_docs = 0
            wazuh_alert_docs = 0
            wazuh_vuln_docs = 0
            for idx in indices:
                cnt = int(idx.get("docs.count") or 0)
                idx_name = str(idx.get("index", ""))
                if idx_name.startswith("cybershark-dlq-"):
                    dlq_docs += cnt
                elif idx_name.startswith("cybershark-uploads-"):
                    upload_docs += cnt
                elif idx_name.startswith("wazuh-states-vulnerabilities-"):
                    wazuh_vuln_docs += cnt
                elif idx_name.startswith("wazuh-"):
                    wazuh_alert_docs += cnt
                else:
                    log_docs += cnt
            return {
                "enabled": True,
                "connected": True,
                "status": health.get("status", "unknown"),
                "clusterName": health.get("cluster_name"),
                "numberOfNodes": health.get("number_of_nodes", 0),
                "logDocs": log_docs,
                "dlqDocs": dlq_docs,
                "uploadDocs": upload_docs,
                "wazuhAlertDocs": wazuh_alert_docs,
                "wazuhVulnDocs": wazuh_vuln_docs,
                "indices": indices,
            }
        except Exception as exc:
            logger.error("OpenSearch cluster stats error: %s", exc)
            return {"enabled": True, "connected": False, "status": "error", "error": str(exc), "indices": [], "logDocs": 0, "dlqDocs": 0, "uploadDocs": 0, "wazuhAlertDocs": 0, "wazuhVulnDocs": 0}

    def execute_dsl_search(self, body: Dict[str, Any], index: str = LOGS_INDEX_PATTERN) -> Dict[str, Any]:
        """Execute a compiled CSQL OpenSearch DSL query directly."""
        client = self.get_client()
        if not client:
            raise RuntimeError("OpenSearch is disabled or unavailable")
        res = client.search(index=index, body=body, ignore_unavailable=True)
        hits = res.get("hits", {})
        return {
            "took_ms": res.get("took", 0),
            "total": hits.get("total", {}).get("value", 0),
            "events": [self._normalize_hit(h.get("_source", {})) for h in hits.get("hits", [])],
            "aggregations": res.get("aggregations", {}),
        }

    @staticmethod
    def _normalize_hit(src: Dict[str, Any]) -> Dict[str, Any]:
        doc = dict(src or {})
        agent = doc.get("agent") if isinstance(doc.get("agent"), dict) else {}
        rule = doc.get("rule") if isinstance(doc.get("rule"), dict) else {}
        data = doc.get("data") if isinstance(doc.get("data"), dict) else {}
        win_evdata = ((data.get("win") or {}).get("eventdata") or {}) if isinstance(data.get("win"), dict) else {}
        syscheck = doc.get("syscheck") if isinstance(doc.get("syscheck"), dict) else {}

        if agent:
            doc.setdefault("agent_id", agent.get("id"))
            doc.setdefault("hostname", agent.get("name"))
            doc.setdefault("host_ip", agent.get("ip"))

        if rule:
            doc.setdefault("rule_id", rule.get("id"))
            doc.setdefault("ruleName", rule.get("description"))
            doc.setdefault("event_type", rule.get("description"))
            mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
            if mitre:
                doc.setdefault("mitre", mitre.get("id"))
                doc.setdefault("tactic", mitre.get("tactic"))
            if not doc.get("severity") and rule.get("level") is not None:
                lvl = int(rule.get("level") or 0)
                doc["severity"] = "critical" if lvl >= 12 else ("high" if lvl >= 8 else ("medium" if lvl >= 4 else "low"))

        if data:
            doc.setdefault("src_ip", data.get("srcip"))
            doc.setdefault("dst_ip", data.get("dstip"))
            doc.setdefault("user", data.get("dstuser") or data.get("srcuser") or win_evdata.get("targetUserName"))
            if win_evdata.get("image"):
                doc.setdefault("process_name", win_evdata.get("image"))

        if syscheck:
            doc.setdefault("file_path", syscheck.get("path"))
            doc.setdefault("hash_sha256", syscheck.get("sha256_after"))
            doc.setdefault("source", "CyberShark FIM")

        if doc.get("full_log") and not doc.get("raw_event"):
            doc["raw_event"] = doc["full_log"]

        doc.setdefault("id", doc.get("event_id"))
        doc.setdefault("event_id", doc.get("id"))
        doc.setdefault("timestamp", doc.get("@timestamp"))
        doc.setdefault("@timestamp", doc.get("timestamp"))
        doc.setdefault("host", doc.get("hostname"))
        doc.setdefault("hostname", doc.get("host"))
        doc.setdefault("src_ip", doc.get("source_ip") or doc.get("sourceIp"))
        doc.setdefault("sourceIp", doc.get("src_ip") or doc.get("source_ip"))
        doc.setdefault("source_ip", doc.get("src_ip") or doc.get("sourceIp"))
        doc.setdefault("dst_ip", doc.get("destination_ip") or doc.get("destinationIp"))
        doc.setdefault("destinationIp", doc.get("dst_ip") or doc.get("destination_ip"))
        doc.setdefault("destination_ip", doc.get("dst_ip") or doc.get("destinationIp"))
        doc.setdefault("eventType", doc.get("event_type"))
        doc.setdefault("sourceType", doc.get("source_type"))
        doc.setdefault("rawLog", doc.get("raw_event") or doc.get("raw_message"))
        doc.setdefault("raw_message", doc.get("rawLog"))
        doc.setdefault("raw_event", doc.get("rawLog"))
        doc.setdefault("orgId", doc.get("org_id"))
        doc.setdefault("watchlist_hits", [])
        doc.setdefault("parsed_ok", True)
        return doc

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
        source: Optional[str] = None,
        source_type: Optional[str] = None,
        query: Optional[str] = None,
        page: int = 1,
        size: int = 50,
        sort_order: str = "desc",
        index: Optional[str] = None,
        include_wazuh: bool = False,
    ) -> Dict[str, Any]:
        """Execute tenant-isolated OpenSearch query across CyberShark and/or Wazuh indices."""
        client = self.get_client()
        if not client:
            logger.error("OpenSearch search aborted: client unavailable")
            raise RuntimeError("OpenSearch is disabled or unavailable")

        target_index = index or (UNIFIED_SEARCH_INDEX_PATTERN if include_wazuh else LOGS_INDEX_PATTERN)
        if (include_wazuh or "wazuh-" in target_index) and org_id == "ORG-CYBERSHARK":
            tenant_clause: Dict[str, Any] = {
                "bool": {
                    "should": [
                        {"term": {"org_id": org_id}},
                        {"bool": {"must_not": [{"exists": {"field": "org_id"}}]}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        else:
            tenant_clause = {"term": {"org_id": org_id}}
        must_clauses: List[Dict[str, Any]] = [tenant_clause]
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
        if source:
            must_clauses.append({"term": {"source": source}})
        if source_type:
            must_clauses.append({"term": {"source_type": source_type}})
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
            q_clean = query.strip()[:512]
            kv_tokens = [t for t in q_clean.split() if ":" in t and not t.startswith(":")]
            text_tokens = [t for t in q_clean.split() if ":" not in t]
            for kv in kv_tokens[:10]:
                k, v = kv.split(":", 1)
                if k in {"source_ip", "destination_ip", "hostname", "host", "agent_id", "user", "severity", "event_id", "os_type", "source"}:
                    field_name = "hostname" if k == "host" else k
                    must_clauses.append({"term": {field_name: v}})
            if text_tokens:
                must_clauses.append({
                    "simple_query_string": {
                        "query": " ".join(text_tokens),
                        "fields": ["id", "event_id", "agent_id", "forwarderId", "raw_message", "rawLog", "message", "hostname", "user", "event_type", "source_ip"],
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
        try:
            res = client.search(index=target_index, body=body, ignore_unavailable=True)
        except Exception as exc:
            logger.error("OpenSearch search failed on %s: %s", target_index, exc, exc_info=True)
            raise

        hits = res.get("hits", {})
        total = hits.get("total", {}).get("value", 0)
        items = [self._normalize_hit(h.get("_source", {})) for h in hits.get("hits", [])]
        buckets = [
            {"timestamp": b.get("key_as_string"), "count": b.get("doc_count", 0)}
            for b in res.get("aggregations", {}).get("timeline", {}).get("buckets", [])
        ]
        return {
            "events": items,
            "total": total,
            "histogram": buckets,
            "indexPattern": target_index,
            "backend": "opensearch",
        }

    def search_wazuh_alerts(self, org_id: str = "ORG-CYBERSHARK", **kwargs) -> Dict[str, Any]:
        return self.search_logs(org_id=org_id, index=WAZUH_ALERTS_PATTERN, include_wazuh=True, **kwargs)

    def search_wazuh_archives(self, org_id: str = "ORG-CYBERSHARK", **kwargs) -> Dict[str, Any]:
        return self.search_logs(org_id=org_id, index=WAZUH_ARCHIVES_PATTERN, include_wazuh=True, **kwargs)

    def search_wazuh_vulnerabilities(
        self,
        agent_id: Optional[str] = None,
        severity: Optional[str] = None,
        cve_id: Optional[str] = None,
        page: int = 1,
        size: int = 100,
    ) -> Dict[str, Any]:
        """Query `wazuh-states-vulnerabilities-*` index directly."""
        client = self.get_client()
        if not client:
            raise RuntimeError("OpenSearch is disabled or unavailable")
        filters: List[Dict[str, Any]] = []
        if agent_id:
            filters.append({"term": {"agent.id": agent_id}})
        if severity:
            filters.append({"term": {"vulnerability.severity.keyword": severity.capitalize()}})
        if cve_id:
            filters.append({"term": {"vulnerability.id": cve_id}})
        body = {
            "from": (page - 1) * size,
            "size": size,
            "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        }
        res = client.search(index=WAZUH_VULNERABILITIES_PATTERN, body=body, ignore_unavailable=True)
        hits = res.get("hits", {})
        return {
            "vulnerabilities": [h.get("_source", {}) for h in hits.get("hits", [])],
            "total": hits.get("total", {}).get("value", 0),
            "indexPattern": WAZUH_VULNERABILITIES_PATTERN,
            "backend": "opensearch",
        }

    def aggregate_logs(
        self,
        org_id: str,
        time_window_hours: int = 24,
        index: Optional[str] = None,
        include_wazuh: bool = False,
    ) -> Dict[str, Any]:
        """Compute severity counts, sources, and hourly timeline across logs / Wazuh alerts."""
        client = self.get_client()
        if not client:
            logger.error("OpenSearch aggregation aborted: client unavailable")
            raise RuntimeError("OpenSearch is disabled or unavailable")

        target_index = index or (UNIFIED_SEARCH_INDEX_PATTERN if include_wazuh else LOGS_INDEX_PATTERN)
        cutoff = (
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=time_window_hours)
        ).isoformat().replace("+00:00", "Z")
        tenant_clause: Dict[str, Any] = (
            {
                "bool": {
                    "should": [
                        {"term": {"org_id": org_id}},
                        {"bool": {"must_not": [{"exists": {"field": "org_id"}}]}},
                    ],
                    "minimum_should_match": 1,
                }
            }
            if (include_wazuh or "wazuh-" in target_index) and org_id == "ORG-CYBERSHARK"
            else {"term": {"org_id": org_id}}
        )
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        tenant_clause,
                        {"range": {"@timestamp": {"gte": cutoff}}},
                    ]
                }
            },
            "aggs": {
                "by_severity": {"terms": {"field": "severity", "size": 10}},
                "by_source": {"terms": {"field": "source", "size": 25}},
                "top_hosts": {"terms": {"field": "host", "size": 10}},
                "top_users": {"terms": {"field": "user", "size": 10}},
                "timeline": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "fixed_interval": "1h",
                        "min_doc_count": 0,
                    },
                    "aggs": {
                        "sev": {"terms": {"field": "severity", "size": 10}}
                    },
                },
            },
        }
        res = client.search(index=target_index, body=body, ignore_unavailable=True)
        total = res.get("hits", {}).get("total", {}).get("value", 0)
        aggs = res.get("aggregations", {})
        sev_counts = {b["key"]: b["doc_count"] for b in aggs.get("by_severity", {}).get("buckets", [])}
        src_counts = {b["key"]: b["doc_count"] for b in aggs.get("by_source", {}).get("buckets", [])}
        top_hosts = [{"host": b["key"], "count": b["doc_count"]} for b in aggs.get("top_hosts", {}).get("buckets", [])]
        top_users = [{"user": b["key"], "count": b["doc_count"]} for b in aggs.get("top_users", {}).get("buckets", [])]
        timeline = []
        for b in aggs.get("timeline", {}).get("buckets", []):
            sev_b = {s["key"]: s["doc_count"] for s in b.get("sev", {}).get("buckets", [])}
            timeline.append({
                "start": b.get("key_as_string"),
                "timestamp": b.get("key_as_string"),
                "count": b.get("doc_count", 0),
                "critical": sev_b.get("critical", 0),
                "high": sev_b.get("high", 0),
                "medium": sev_b.get("medium", 0),
                "low": sev_b.get("low", 0),
                "info": sev_b.get("info", 0),
            })
        return {
            "total_events": total,
            "by_severity": sev_counts,
            "severity_counts": sev_counts,
            "source_counts": src_counts,
            "top_hosts": top_hosts,
            "top_users": top_users,
            "timeline": timeline,
            "indexPattern": target_index,
            "backend": "opensearch",
        }

    def execute_raw_dsl(
        self,
        body: Dict[str, Any],
        index: Optional[str] = None,
        org_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute compiled DSL directly against UNIFIED_SEARCH_INDEX_PATTERN (or explicit index)."""
        client = self.get_client()
        if not client:
            raise RuntimeError("CyberShark Indexer is disabled or unreachable")
        target_index = index or UNIFIED_SEARCH_INDEX_PATTERN
        res = client.search(index=target_index, body=body, ignore_unavailable=True)
        hits = res.get("hits", {})
        raw_hits = [h.get("_source", {}) for h in hits.get("hits", [])]
        items = [self._normalize_hit(h) for h in raw_hits]
        if org_id:
            if org_id == "ORG-CYBERSHARK":
                items = [
                    d for d in items
                    if (d.get("org_id") or d.get("orgId") or "ORG-CYBERSHARK") == org_id
                ]
            else:
                items = [
                    d for d in items
                    if (d.get("org_id") or d.get("orgId")) == org_id
                ]
        return {
            "took_ms": res.get("took", 0),
            "total": hits.get("total", {}).get("value", 0),
            "events": items,
            "aggregations": res.get("aggregations", {}),
            "indexPattern": target_index,
            "indexer_connected": True,
        }


opensearch_service = OpenSearchService()
