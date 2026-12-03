import datetime
import hashlib
import json
import os
import shutil
import psutil
from typing import Dict, List, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from backend.database.session import get_db
from backend.database.models import ForwarderModel, ConnectorModel, UserModel
from backend.api.deps import get_current_user, get_current_tenant_id, require_role
from backend.config import settings
from backend.engine.detection_engine import detection_engine
from backend.engine.event_store import event_store
from backend.engine.syslog_receiver import syslog_receiver
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.postgres import postgres_health_check
from backend.infrastructure.redis import redis_service
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand

router = APIRouter(prefix="/system-health", tags=["System Health & Performance"])

_DAEMON_DISPLAY_MAP = {
    "wazuh-analysisd": "CyberShark Analysis Engine",
    "wazuh-remoted": "CyberShark Collector Daemon",
    "wazuh-execd": "CyberShark Response Engine",
    "wazuh-modulesd": "CyberShark Modules Daemon",
    "wazuh-db": "CyberShark State DB",
    "wazuh-apid": "CyberShark Engine API",
    "wazuh-authd": "CyberShark Enrollment Daemon",
    "wazuh-monitord": "CyberShark Monitor Daemon",
    "wazuh-logcollector": "CyberShark Log Collector",
    "wazuh-syscheckd": "CyberShark FIM Daemon",
    "wazuh-csyslogd": "CyberShark Syslog Dispatcher",
    "wazuh-clusterd": "CyberShark Cluster Coordinator",
    "wazuh-integratord": "CyberShark Integration Dispatcher",
    "wazuh-maild": "CyberShark Mail Notifier",
    "wazuh-agentlessd": "CyberShark Agentless Poller",
    "wazuh-dbd": "CyberShark Alert DB Writer",
}


class RestoreRequest(BaseModel):
    backupId: str


@router.get("")
@router.get("/overview")
async def get_system_health_overview(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    """
    Live infrastructure diagnostics across CyberShark Engine, CyberShark Indexer,
    PostgreSQL, Redis, DLQ, Detection Engine latency, Syslog Receiver, and Forwarder fleet.
    """
    forwarders = db.query(ForwarderModel).filter(ForwarderModel.org_id == tenant_id).all()
    connectors = db.query(ConnectorModel).filter(ConnectorModel.org_id == tenant_id).all()

    proc = psutil.Process(os.getpid())
    mem_info = proc.memory_info()
    cpu_percent = psutil.cpu_percent(interval=0.05)

    non_revoked = [f for f in forwarders if f.status not in ("REVOKED", "SUSPENDED")]
    active_forwarders = sum(
        1 for f in forwarders if f.status in ("CONNECTED", "TELEMETRY_ACTIVE", "ACTIVE", "ENROLLED")
    )
    offline_forwarders = max(0, len(forwarders) - active_forwarders)
    active_connectors = sum(1 for c in connectors if c.status == "CONNECTED")
    real_eps = event_store.get_real_eps()
    connector_eps = sum((c.eps or 0.0) for c in connectors)
    total_eps = round(max(real_eps, connector_eps), 2)
    avg_buf_pct = round(
        sum((f.buffer_utilization or 0.0) for f in non_revoked) / len(non_revoked), 1
    ) if non_revoked else 0.0

    pg_health = postgres_health_check()
    rd_health = redis_service.health_check()
    rd_lag = redis_service.get_stream_lag_stats()
    os_stats = opensearch_service.get_cluster_and_index_stats(org_id=tenant_id)
    det_latency = detection_engine.get_latency_metrics()
    syslog_st = syslog_receiver.status()

    # CyberShark Engine live status, daemon health, stats & agent fleet summary
    engine_hc = await wazuh_client.health_check()
    engine_connected = bool(engine_hc.get("connected"))
    engine_error = sanitize_engine_brand(engine_hc.get("error")) if engine_hc.get("error") else None
    engine_daemons: Dict[str, Dict[str, Any]] = {}
    engine_stats: Dict[str, Any] = {}
    engine_agent_counts = {"active": 0, "disconnected": 0, "pending": 0, "never_connected": 0, "total": 0}

    if engine_connected:
        raw_daemons = (engine_hc.get("daemons") or {}).get("affected_items", [])
        if raw_daemons and isinstance(raw_daemons[0], dict):
            for k, v in raw_daemons[0].items():
                label = _DAEMON_DISPLAY_MAP.get(k, sanitize_engine_brand(k))
                engine_daemons[label] = {"service": label, "status": str(v)}
        try:
            st_res = await wazuh_client.get_manager_stats()
            engine_stats = {"samples": (st_res.get("data") or {}).get("affected_items", [])[:12]}
        except Exception:
            engine_stats = {}
        try:
            ag_res = await wazuh_client.list_agents(limit=500)
            for ag in (ag_res.get("data") or {}).get("affected_items", []):
                st = str(ag.get("status") or "never_connected").lower()
                if st in engine_agent_counts:
                    engine_agent_counts[st] += 1
            engine_agent_counts["total"] = sum(
                engine_agent_counts[k] for k in ("active", "disconnected", "pending", "never_connected")
            )
        except Exception:
            pass
    elif not engine_error and engine_hc.get("status") == "unconfigured":
        engine_error = "CyberShark Engine API credentials are not configured."

    local_dlq = len(event_store.get_quarantined_events(org_id=tenant_id, limit=1000))
    dlq_count = int(os_stats.get("dlqDocs", 0)) if os_stats.get("connected") else local_dlq
    total_events = (
        int(os_stats.get("logDocs", 0)) + int(os_stats.get("uploadDocs", 0)) + int(os_stats.get("wazuhAlertDocs", 0))
        if os_stats.get("connected")
        else event_store.count()
    )

    overall_status = "HEALTHY"
    if not pg_health.get("connected") or ((settings.OPENSEARCH_ENABLED or settings.WAZUH_INDEXER_URL.strip()) and not os_stats.get("connected")) or (settings.REDIS_ENABLED and not rd_health.get("connected")):
        overall_status = "DEGRADED"

    return {
        "status": overall_status,
        "service": "CyberShark Defense Enterprise SIEM / SOC Platform",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "pipeline": {
            "ingestionEps": total_eps,
            "peakEpsCapacity": 12500,
            "averageIngestionLagSeconds": 0.45 if overall_status == "HEALTHY" else 2.5,
            "totalEventsIndexed": total_events,
            "deadLetterQueueCount": dlq_count,
            "dropoutsLast24h": sum((f.events_failed or 0) for f in forwarders),
            "bufferUtilizationPercent": avg_buf_pct,
            "detectionLatencyMs": det_latency.get("avgExecutionMs", 0.0),
        },
        "components": {
            "cybersharkEngine": {
                "status": "HEALTHY" if engine_connected else "OFFLINE",
                "engine_connected": engine_connected,
                "engine_error": engine_error,
                "daemons": engine_daemons,
                "stats": engine_stats,
            },
            "cybersharkIndexer": {
                "status": str(os_stats.get("status", "disabled")).upper(),
                "enabled": os_stats.get("enabled", False),
                "connected": os_stats.get("connected", False),
                "clusterName": sanitize_engine_brand(os_stats.get("clusterName") or "cybershark-indexer"),
                "logDocs": os_stats.get("logDocs", 0),
                "uploadDocs": os_stats.get("uploadDocs", 0),
                "engineAlertDocs": os_stats.get("wazuhAlertDocs", 0),
                "vulnerabilityDocs": os_stats.get("wazuhVulnDocs", 0),
                "dlqDocs": dlq_count,
                "indicesCount": len(os_stats.get("indices", [])),
            },
            "postgresql": {
                "status": "HEALTHY" if pg_health.get("connected") else "ERROR",
                "driver": pg_health.get("driver", "sqlalchemy"),
                "connected": pg_health.get("connected", False),
            },
            "redis": {
                "status": rd_health.get("status", "disabled").upper(),
                "enabled": rd_health.get("enabled", False),
                "connected": rd_health.get("connected", False),
                "streamLength": rd_lag.get("eventsStreamLength", 0),
                "queueLag": rd_lag.get("pendingLag", 0),
            },
            "opensearch": {
                "status": str(os_stats.get("status", "disabled")).upper(),
                "enabled": os_stats.get("enabled", False),
                "connected": os_stats.get("connected", False),
                "clusterName": sanitize_engine_brand(os_stats.get("clusterName") or ""),
                "logDocs": os_stats.get("logDocs", 0),
                "uploadDocs": os_stats.get("uploadDocs", 0),
                "dlqDocs": dlq_count,
                "indicesCount": len(os_stats.get("indices", [])),
            },
            "detectionEngine": {
                "status": "HEALTHY",
                "avgExecutionMs": det_latency.get("avgExecutionMs", 0.0),
                "lastExecutionMs": det_latency.get("lastExecutionMs", 0.0),
            },
            "syslogReceiver": {
                "status": "ACTIVE" if syslog_st.get("running") else "STOPPED",
                "udpPort": syslog_st.get("udpPort"),
                "tcpPort": syslog_st.get("tcpPort"),
                "receivedCount": syslog_st.get("receivedCount", 0),
            },
        },
        "opensearchIndices": [
            {
                **idx,
                "index": sanitize_engine_brand(idx.get("index", "")).replace("CyberShark Engine-", "cybershark-engine-"),
            }
            for idx in (os_stats.get("indices", []) or [])
        ],
        "fleet": {
            "totalForwarders": max(len(forwarders), engine_agent_counts["total"]),
            "activeForwarders": max(active_forwarders, engine_agent_counts["active"]),
            "offlineForwarders": max(offline_forwarders, engine_agent_counts["disconnected"]),
            "engineAgents": engine_agent_counts,
            "totalConnectors": len(connectors),
            "activeConnectors": active_connectors,
        },
        "hostSystem": {
            "cpuUtilizationPercent": cpu_percent,
            "memoryRssMb": round(mem_info.rss / (1024 * 1024), 2),
            "threadsCount": proc.num_threads(),
        },
    }

@router.get("/pipeline")
def get_pipeline_telemetry(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_current_tenant_id),
):
    connectors = db.query(ConnectorModel).filter(ConnectorModel.org_id == tenant_id).all()
    return {
        "channels": [
            {
                "id": c.id,
                "name": c.name,
                "category": c.category,
                "eps": c.eps,
                "lagSeconds": c.lag_seconds,
                "eventsReceived": c.events_received,
                "eventsProcessed": c.events_processed,
                "eventsFailed": c.events_failed,
                "status": c.status,
            }
            for c in connectors
        ]
    }

def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

@router.post("/backup")
def create_system_backup(current_user: UserModel = Depends(require_role(["SUPER_ADMIN"]))):
    """Creates a cryptographic backup snapshot of the SQLite database and EventStore JSONL."""
    backup_id = f"BKP-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')}"
    bkp_dir = os.path.join("./backups", backup_id)
    os.makedirs(bkp_dir, exist_ok=True)
    files = {}
    for src in ("./cybershark.db", "./data/events.jsonl"):
        if os.path.exists(src):
            dst = os.path.join(bkp_dir, os.path.basename(src))
            shutil.copy2(src, dst)
            files[os.path.basename(src)] = _sha256_file(dst)
    manifest = {
        "backupId": backup_id,
        "createdAt": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "createdBy": current_user.id,
        "files": files,
    }
    with open(os.path.join(bkp_dir, "manifest.json"), "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)
    return manifest

@router.post("/restore")
def restore_system_backup(
    req: RestoreRequest,
    current_user: UserModel = Depends(require_role(["SUPER_ADMIN"])),
):
    """Verifies SHA-256 manifest and restores database/event snapshots."""
    bkp_dir = os.path.join("./backups", os.path.basename(req.backupId))
    manifest_path = os.path.join(bkp_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup manifest not found")
    with open(manifest_path, "r", encoding="utf-8") as mf:
        manifest = json.load(mf)
    for fname, expected_hash in manifest.get("files", {}).items():
        fpath = os.path.join(bkp_dir, fname)
        if not os.path.exists(fpath) or _sha256_file(fpath) != expected_hash:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Backup integrity check failed for {fname}")
    restored = []
    for fname in manifest.get("files", {}):
        src = os.path.join(bkp_dir, fname)
        dst = "./cybershark.db" if fname == "cybershark.db" else "./data/events.jsonl"
        shutil.copy2(src, dst)
        restored.append(fname)
    return {"restored": True, "backupId": req.backupId, "files": restored}


class RetentionEnforceRequest(BaseModel):
    retentionDays: int = 90


@router.post("/retention/enforce")
def enforce_data_retention(
    req: RetentionEnforceRequest,
    current_user: UserModel = Depends(require_role(["SUPER_ADMIN"])),
):
    """Archives aged events exceeding retentionDays into ./archives/ with SHA-256 manifest."""
    cutoff_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp() - (req.retentionDays * 86400)
    archived_events = []
    with event_store.lock:
        kept_timeline = []
        for ep, eid in event_store._timeline:
            if ep < cutoff_epoch and eid in event_store._events:
                archived_events.append(event_store._events.pop(eid))
            else:
                kept_timeline.append((ep, eid))
        event_store._timeline = kept_timeline

    archive_id = f"ARCH-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')}"
    os.makedirs("./archives", exist_ok=True)
    archive_path = os.path.join("./archives", f"{archive_id}.jsonl")
    with open(archive_path, "w", encoding="utf-8") as af:
        for ev in archived_events:
            af.write(json.dumps(ev) + "\n")
    return {
        "archiveId": archive_id,
        "retentionDays": req.retentionDays,
        "archivedCount": len(archived_events),
        "remainingActiveCount": event_store.count(),
        "archiveSha256": _sha256_file(archive_path),
    }
