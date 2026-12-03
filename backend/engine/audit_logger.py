"""
Centralized Tamper-Evident SHA-256 Hash-Chained Audit Logger.
For every security-relevant event, computes:
    entry_hash = sha256(prev_hash + canonical_json(entry))
linked strictly per tenant (org_id) via monotonic chain_seq.
"""

import datetime
import hashlib
import json
import threading
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.database.models import AuditEntryModel

_ws_broadcaster = None
_audit_chain_lock = threading.RLock()
GENESIS_HASH = "0" * 64


def set_audit_ws_broadcaster(callback):
    global _ws_broadcaster
    _ws_broadcaster = callback


def _canonical_entry_json(
    *,
    entry_id: str,
    org_id: str,
    chain_seq: int,
    actor: str,
    actor_role: str,
    action: str,
    entity_type: str,
    entity_id: str,
    status: str,
    utc_timestamp: str,
    metadata: Dict[str, Any],
) -> str:
    payload = {
        "id": entry_id,
        "org_id": org_id,
        "chain_seq": chain_seq,
        "actor": actor,
        "actor_role": actor_role,
        "action": action,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "status": status,
        "utc_timestamp": utc_timestamp,
        "metadata": metadata,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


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
    org_id: str = "ORG-CYBERSHARK",
) -> AuditEntryModel:
    now = datetime.datetime.now(datetime.timezone.utc)
    now_iso = now.isoformat()
    target_org = org_id or "ORG-CYBERSHARK"
    entry_id = f"AUD-{uuid.uuid4().hex[:10].upper()}"
    user_meta = dict(metadata or {})

    with _audit_chain_lock:
        last_entry = (
            db.query(AuditEntryModel)
            .filter(AuditEntryModel.org_id == target_org)
            .order_by(
                AuditEntryModel.chain_seq.desc(),
                AuditEntryModel.timestamp.desc(),
                AuditEntryModel.id.desc(),
            )
            .first()
        )
        prev_hash = last_entry.hash_sha256 if last_entry else GENESIS_HASH
        next_seq = ((last_entry.chain_seq or 0) + 1) if last_entry else 1

        canonical = _canonical_entry_json(
            entry_id=entry_id,
            org_id=target_org,
            chain_seq=next_seq,
            actor=actor,
            actor_role=actor_role,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            status=status,
            utc_timestamp=now_iso,
            metadata=user_meta,
        )
        entry_hash = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()

        stored_meta = dict(user_meta)
        stored_meta["prev_hash"] = prev_hash
        stored_meta["utc_timestamp"] = now_iso
        stored_meta["chain_seq"] = next_seq
        stored_meta["_chain_v1"] = True

        audit_entry = AuditEntryModel(
            id=entry_id,
            org_id=target_org,
            chain_seq=next_seq,
            timestamp=now,
            actor=actor,
            actor_role=actor_role,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            evidence_id=evidence_id or f"EVD-{uuid.uuid4().hex[:8].upper()}",
            hash_sha256=entry_hash,
            status=status,
            metadata_json=json.dumps(stored_meta, sort_keys=True),
        )
        db.add(audit_entry)
        db.commit()
        db.refresh(audit_entry)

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


def verify_audit_chain(db: Session, org_id: str) -> Dict[str, Any]:
    """
    Walk the tenant's audit ledger chronologically, recomputing every block's SHA-256 chain hash
    from `prev_hash + canonical_json(entry)` and reporting any tampered or broken row IDs.
    """
    entries: List[AuditEntryModel] = (
        db.query(AuditEntryModel)
        .filter(AuditEntryModel.org_id == org_id)
        .order_by(
            AuditEntryModel.chain_seq.asc(),
            AuditEntryModel.timestamp.asc(),
            AuditEntryModel.id.asc(),
        )
        .all()
    )

    tampered: List[Dict[str, str]] = []
    invalid_ids: List[str] = []
    expected_prev = GENESIS_HASH

    for entry in entries:
        if not entry.hash_sha256 or len(entry.hash_sha256) != 64:
            invalid_ids.append(entry.id)
            tampered.append({"id": entry.id, "reason": "Malformed or missing SHA-256 hash"})
            expected_prev = entry.hash_sha256 or expected_prev
            continue

        try:
            stored_meta = json.loads(entry.metadata_json or "{}")
        except Exception:
            invalid_ids.append(entry.id)
            tampered.append({"id": entry.id, "reason": "Corrupted metadata JSON"})
            expected_prev = entry.hash_sha256
            continue

        if stored_meta.get("_chain_v1"):
            recorded_prev = stored_meta.get("prev_hash")
            utc_ts = stored_meta.get("utc_timestamp") or (entry.timestamp.isoformat() if entry.timestamp else "")
            chain_seq = int(entry.chain_seq or stored_meta.get("chain_seq") or 0)
            user_meta = {
                k: v for k, v in stored_meta.items()
                if k not in ("prev_hash", "utc_timestamp", "chain_seq", "_chain_v1")
            }
            if recorded_prev != expected_prev:
                invalid_ids.append(entry.id)
                tampered.append({"id": entry.id, "reason": f"Broken prev_hash link (expected {expected_prev[:12]}, found {str(recorded_prev)[:12]})"})
            else:
                canonical = _canonical_entry_json(
                    entry_id=entry.id,
                    org_id=entry.org_id,
                    chain_seq=chain_seq,
                    actor=entry.actor,
                    actor_role=entry.actor_role,
                    action=entry.action,
                    entity_type=entry.entity_type,
                    entity_id=entry.entity_id,
                    status=entry.status,
                    utc_timestamp=utc_ts,
                    metadata=user_meta,
                )
                recomputed = hashlib.sha256((expected_prev + canonical).encode("utf-8")).hexdigest()
                if recomputed != entry.hash_sha256:
                    invalid_ids.append(entry.id)
                    tampered.append({"id": entry.id, "reason": "SHA-256 payload digest mismatch (row altered)"})

        expected_prev = entry.hash_sha256

    valid = len(invalid_ids) == 0
    return {
        "valid": valid,
        "status": "VALID" if valid else "TAMPERED",
        "tamperCheckPassed": valid,
        "orgId": org_id,
        "checked_count": len(entries),
        "totalEntries": len(entries),
        "tampered_entry_ids": list(invalid_ids),
        "invalidEntries": invalid_ids,
        "tamperedEntries": tampered,
        "headHash": expected_prev,
        "algorithm": "SHA-256",
    }
