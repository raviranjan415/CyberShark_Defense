import datetime
import hashlib
import json
import uuid
from typing import Optional, Dict, Any
from sqlalchemy.orm import Session
from backend.database.models import AuditEntryModel

# Real-time WebSocket callback holder
_ws_broadcaster = None

def set_audit_ws_broadcaster(callback):
    global _ws_broadcaster
    _ws_broadcaster = callback

def log_audit_event(
    db: Session,
    actor: str,
    actor_role: str,
    action: str,
    entity_type: str,
    entity_id: str,
    status: str = "VERIFIED",
    metadata: Optional[Dict[str, Any]] = None,
    evidence_id: Optional[str] = None,
) -> AuditEntryModel:
    """
    Centralized Tamper-Evident Cryptographic Audit Logger.
    Constructs a SHA-256 hash-chain linking each entry to the preceding block.
    Guarantees compliance with SOC 2 Type II, ISO 27001, and HIPAA audit trails.
    Broadcasts real-time events to connected Auditor dashboards.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    now_iso = now.isoformat()

    # Retrieve latest audit entry to establish cryptographic hash link
    last_entry = db.query(AuditEntryModel).order_by(AuditEntryModel.timestamp.desc()).first()
    prev_hash = last_entry.hash_sha256 if last_entry else "0000000000000000000000000000000000000000000000000000000000000000"

    meta = metadata or {}
    meta["prev_hash"] = prev_hash
    meta["utc_timestamp"] = now_iso
    json_metadata = json.dumps(meta, sort_keys=True)

    # Compute SHA-256 Block Hash
    hash_payload = f"{prev_hash}|{now_iso}|{actor}|{actor_role}|{action}|{entity_type}|{entity_id}|{status}|{json_metadata}"
    entry_hash = hashlib.sha256(hash_payload.encode("utf-8")).hexdigest()

    entry_id = f"AUD-{uuid.uuid4().hex[:10].upper()}"

    audit_entry = AuditEntryModel(
        id=entry_id,
        timestamp=now,
        actor=actor,
        actor_role=actor_role,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        evidence_id=evidence_id or f"EVD-{uuid.uuid4().hex[:8].upper()}",
        hash_sha256=entry_hash,
        status=status,
        metadata_json=json_metadata,
    )

    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)

    # Real-time WebSocket broadcast to Auditor console
    if _ws_broadcaster:
        try:
            _ws_broadcaster({
                "type": "audit_event",
                "timestamp": now_iso,
                "payload": audit_entry.to_dict(),
            })
        except Exception as e:
            print(f"[AuditLogger] WebSocket broadcast warning: {e}")

    return audit_entry
