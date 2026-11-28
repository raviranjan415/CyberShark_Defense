"""
CyberShark Core OpenSearch Interface.
Re-exports the authoritative OpenSearchService and ECS index management helpers.
"""

from backend.infrastructure.opensearch import OpenSearchService, opensearch_service
from backend.infrastructure.index_manager import (
    daily_logs_index_name,
    ensure_opensearch_indices,
    SIEM_LOGS_INDEX_TEMPLATE,
)

__all__ = [
    "OpenSearchService",
    "opensearch_service",
    "daily_logs_index_name",
    "ensure_opensearch_indices",
    "SIEM_LOGS_INDEX_TEMPLATE",
]
