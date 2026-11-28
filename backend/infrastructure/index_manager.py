"""
OpenSearch ECS-Compatible Index Templates & Lifecycle Management.
"""

import datetime
from typing import Any, Dict

SIEM_LOGS_TEMPLATE_NAME = "cybershark-siem-logs-template"

SIEM_LOGS_INDEX_TEMPLATE: Dict[str, Any] = {
    "index_patterns": ["siem-logs-*"],
    "priority": 100,
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.refresh_interval": "2s",
        },
        "mappings": {
            "properties": {
                "event_id": {"type": "keyword"},
                "@timestamp": {"type": "date"},
                "ingestion_timestamp": {"type": "date"},
                "org_id": {"type": "keyword"},
                "agent_id": {"type": "keyword"},
                "forwarder_id": {"type": "keyword"},
                "hostname": {"type": "keyword"},
                "os_type": {"type": "keyword"},
                "source_type": {"type": "keyword"},
                "source": {"type": "keyword"},
                "event_type": {"type": "keyword"},
                "source_ip": {"type": "ip"},
                "destination_ip": {"type": "ip"},
                "user": {"type": "keyword"},
                "process_name": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "risk_score": {"type": "float"},
                "hash_sha256": {"type": "keyword"},
                "raw_message": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}},
                },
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


def daily_logs_index_name(ts: datetime.datetime | None = None) -> str:
    dt = ts or datetime.datetime.now(datetime.timezone.utc)
    return f"siem-logs-{dt.strftime('%Y.%m.%d')}"


def ensure_opensearch_indices(client: Any) -> Dict[str, Any]:
    """Create ECS index template and core static indices idempotently."""
    client.indices.put_index_template(name=SIEM_LOGS_TEMPLATE_NAME, body=SIEM_LOGS_TEMPLATE_NAME and SIEM_LOGS_INDEX_TEMPLATE)
    created = []
    for idx_name, body in SIEM_STATIC_INDICES.items():
        if not client.indices.exists(index=idx_name):
            client.indices.create(index=idx_name, body=body)
            created.append(idx_name)
    return {"template": SIEM_LOGS_TEMPLATE_NAME, "created_indices": created}
