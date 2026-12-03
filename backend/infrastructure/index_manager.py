"""
OpenSearch ECS / OCSF-Compatible Index Templates, DLQ Index Templates & Lifecycle Management.
Canonical index prefix: cybershark-logs-YYYY.MM.DD (pattern: cybershark-logs-*).
Dead-Letter Queue index prefix: cybershark-dlq-YYYY.MM.DD (pattern: cybershark-dlq-*).
"""

import datetime
import logging
from typing import Any, Dict, List

logger = logging.getLogger("cybershark.index_manager")

LOGS_INDEX_PREFIX = "cybershark-logs"
LOGS_INDEX_PATTERN = f"{LOGS_INDEX_PREFIX}-*"
SIEM_LOGS_TEMPLATE_NAME = "cybershark-logs-template"

DLQ_INDEX_PREFIX = "cybershark-dlq"
DLQ_INDEX_PATTERN = f"{DLQ_INDEX_PREFIX}-*"
SIEM_DLQ_TEMPLATE_NAME = "cybershark-dlq-template"

UPLOADS_INDEX_PREFIX = "cybershark-uploads"
UPLOADS_INDEX_PATTERN = f"{UPLOADS_INDEX_PREFIX}-*"
SIEM_UPLOADS_TEMPLATE_NAME = "cybershark-uploads-template"

WAZUH_ALERTS_PATTERN = "wazuh-alerts-*"
WAZUH_ARCHIVES_PATTERN = "wazuh-archives-*"
WAZUH_VULNERABILITIES_PATTERN = "wazuh-states-vulnerabilities-*"
UNIFIED_SEARCH_INDEX_PATTERN = f"{LOGS_INDEX_PATTERN},{UPLOADS_INDEX_PATTERN},{WAZUH_ALERTS_PATTERN}"

SIEM_LOGS_INDEX_TEMPLATE: Dict[str, Any] = {
    "index_patterns": [LOGS_INDEX_PATTERN],
    "priority": 100,
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.refresh_interval": "1s",
        },
        "mappings": {
            "properties": {
                "event_id": {"type": "keyword"},
                "id": {"type": "keyword"},
                "@timestamp": {"type": "date"},
                "timestamp": {"type": "date"},
                "ingested_at": {"type": "date"},
                "ingestion_timestamp": {"type": "date"},
                "org_id": {"type": "keyword"},
                "orgId": {"type": "keyword"},
                "agent_id": {"type": "keyword"},
                "forwarderId": {"type": "keyword"},
                "forwarder_id": {"type": "keyword"},
                "upload_batch_id": {"type": "keyword"},
                "connector_id": {"type": "keyword"},
                "hostname": {"type": "keyword"},
                "host": {"type": "keyword"},
                "host_ip": {"type": "ip"},
                "os_type": {"type": "keyword"},
                "source_type": {"type": "keyword"},
                "sourceType": {"type": "keyword"},
                "source": {"type": "keyword"},
                "category": {"type": "keyword"},
                "action": {"type": "keyword"},
                "outcome": {"type": "keyword"},
                "event_type": {"type": "keyword"},
                "eventType": {"type": "keyword"},
                "src_ip": {"type": "ip"},
                "source_ip": {"type": "ip"},
                "sourceIp": {"type": "ip"},
                "src_port": {"type": "integer"},
                "dst_ip": {"type": "ip"},
                "destination_ip": {"type": "ip"},
                "destinationIp": {"type": "ip"},
                "dst_port": {"type": "integer"},
                "destinationPort": {"type": "integer"},
                "user": {"type": "keyword"},
                "process_name": {"type": "keyword"},
                "processName": {"type": "keyword"},
                "process_cmd": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
                "commandLine": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
                "file_path": {"type": "keyword"},
                "hash_sha256": {"type": "keyword"},
                "hashSha256": {"type": "keyword"},
                "severity_raw": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "severityLabel": {"type": "keyword"},
                "risk_score": {"type": "float"},
                "riskScore": {"type": "float"},
                "asset_criticality": {"type": "keyword"},
                "watchlist_hits": {"type": "keyword"},
                "parsed_ok": {"type": "boolean"},
                "parse_error": {"type": "text"},
                "dedup_hash": {"type": "keyword"},
                "channel": {"type": "keyword"},
                "eventId": {"type": "integer"},
                "message": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
                "raw_event": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
                "raw_message": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
                "rawLog": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
            }
        },
    },
}

SIEM_DLQ_INDEX_TEMPLATE: Dict[str, Any] = {
    "index_patterns": [DLQ_INDEX_PATTERN],
    "priority": 100,
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.refresh_interval": "1s",
        },
        "mappings": {
            "properties": {
                "event_id": {"type": "keyword"},
                "org_id": {"type": "keyword"},
                "@timestamp": {"type": "date"},
                "ingested_at": {"type": "date"},
                "source_type": {"type": "keyword"},
                "upload_batch_id": {"type": "keyword"},
                "parsed_ok": {"type": "boolean"},
                "parse_error": {"type": "text"},
                "raw_event": {"type": "text"},
            }
        },
    },
}

SIEM_STATIC_INDICES: Dict[str, Dict[str, Any]] = {
    "siem-alerts": {
        "mappings": {
            "properties": {
                "alert_id": {"type": "keyword"},
                "org_id": {"type": "keyword"},
                "rule_id": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "status": {"type": "keyword"},
                "risk_score": {"type": "float"},
                "source_ip": {"type": "ip"},
                "target_asset": {"type": "keyword"},
                "mitre_tactic": {"type": "keyword"},
                "mitre_technique": {"type": "keyword"},
                "created_at": {"type": "date"},
                "updated_at": {"type": "date"},
            }
        }
    },
    "siem-assets": {
        "mappings": {
            "properties": {
                "asset_id": {"type": "keyword"},
                "org_id": {"type": "keyword"},
                "agent_id": {"type": "keyword"},
                "hostname": {"type": "keyword"},
                "os_type": {"type": "keyword"},
                "ip_addresses": {"type": "ip"},
                "last_seen": {"type": "date"},
            }
        }
    },
    "siem-audit-logs": {
        "mappings": {
            "properties": {
                "action_id": {"type": "keyword"},
                "org_id": {"type": "keyword"},
                "analyst_id": {"type": "keyword"},
                "playbook": {"type": "keyword"},
                "execution_status": {"type": "keyword"},
                "timestamp": {"type": "date"},
            }
        }
    },
}


def daily_logs_index_name(ts: datetime.datetime | None = None, prefix: str = LOGS_INDEX_PREFIX) -> str:
    dt = ts or datetime.datetime.now(datetime.timezone.utc)
    clean_prefix = (prefix or LOGS_INDEX_PREFIX).strip().rstrip("-*")
    return f"{clean_prefix}-{dt.strftime('%Y.%m.%d')}"


def daily_dlq_index_name(ts: datetime.datetime | None = None) -> str:
    dt = ts or datetime.datetime.now(datetime.timezone.utc)
    return f"{DLQ_INDEX_PREFIX}-{dt.strftime('%Y.%m.%d')}"


def daily_uploads_index_name(ts: datetime.datetime | None = None) -> str:
    dt = ts or datetime.datetime.now(datetime.timezone.utc)
    return f"{UPLOADS_INDEX_PREFIX}-{dt.strftime('%Y.%m.%d')}"


SIEM_UPLOADS_INDEX_TEMPLATE: Dict[str, Any] = {
    "index_patterns": [UPLOADS_INDEX_PATTERN],
    "priority": 100,
    "template": SIEM_LOGS_INDEX_TEMPLATE["template"],
}


def ensure_opensearch_indices(client: Any) -> Dict[str, Any]:
    created_or_updated: Dict[str, str] = {}
    client.indices.put_index_template(name=SIEM_LOGS_TEMPLATE_NAME, body=SIEM_LOGS_INDEX_TEMPLATE)
    created_or_updated[SIEM_LOGS_TEMPLATE_NAME] = "applied"
    client.indices.put_index_template(name=SIEM_DLQ_TEMPLATE_NAME, body=SIEM_DLQ_INDEX_TEMPLATE)
    created_or_updated[SIEM_DLQ_TEMPLATE_NAME] = "applied"
    client.indices.put_index_template(name=SIEM_UPLOADS_TEMPLATE_NAME, body=SIEM_UPLOADS_INDEX_TEMPLATE)
    created_or_updated[SIEM_UPLOADS_TEMPLATE_NAME] = "applied"

    today_idx = daily_logs_index_name()
    if not client.indices.exists(index=today_idx):
        client.indices.create(index=today_idx)
        created_or_updated[today_idx] = "created"

    today_dlq = daily_dlq_index_name()
    if not client.indices.exists(index=today_dlq):
        client.indices.create(index=today_dlq)
        created_or_updated[today_dlq] = "created"

    today_uploads = daily_uploads_index_name()
    if not client.indices.exists(index=today_uploads):
        client.indices.create(index=today_uploads)
        created_or_updated[today_uploads] = "created"

    for idx_name, mapping_body in SIEM_STATIC_INDICES.items():
        if not client.indices.exists(index=idx_name):
            client.indices.create(index=idx_name, body=mapping_body)
            created_or_updated[idx_name] = "created"
        else:
            created_or_updated[idx_name] = "exists"
    return created_or_updated


def apply_retention_policy(client: Any, retention_days: int = 90) -> Dict[str, Any]:
    """Configure OpenSearch ISM retention policy if security/ISM plugin is available and prune aged daily indices."""
    retention_days = max(1, int(retention_days))
    ism_applied = False
    deleted_indices: List[str] = []

    ism_policy = {
        "policy": {
            "description": f"CyberShark SIEM {retention_days}-day lifecycle retention policy",
            "default_state": "hot",
            "states": [
                {
                    "name": "hot",
                    "actions": [],
                    "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{retention_days}d"}}],
                },
                {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
            ],
            "ism_template": [{"index_patterns": [LOGS_INDEX_PATTERN, DLQ_INDEX_PATTERN, UPLOADS_INDEX_PATTERN], "priority": 100}],
        }
    }
    try:
        client.transport.perform_request("PUT", "/_plugins/_ism/policies/cybershark-retention-policy", body=ism_policy)
        ism_applied = True
    except Exception:
        ism_applied = False

    cutoff_date = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=retention_days)).date()
    try:
        cat_indices = client.cat.indices(index=f"{LOGS_INDEX_PATTERN},{DLQ_INDEX_PATTERN}", format="json")
        for info in cat_indices or []:
            idx_name = info.get("index", "")
            parts = idx_name.rsplit("-", 1)
            if len(parts) == 2:
                try:
                    idx_dt = datetime.datetime.strptime(parts[1], "%Y.%m.%d").date()
                    if idx_dt < cutoff_date:
                        client.indices.delete(index=idx_name)
                        deleted_indices.append(idx_name)
                except ValueError:
                    continue
    except Exception as exc:
        logger.warning("Index lifecycle scan skipped/failed: %s", exc)

    return {"retentionDays": retention_days, "ismPolicyApplied": ism_applied, "deletedIndices": deleted_indices}
