"""
CyberShark Defense AI — Central Evidence Management & Chain of Custody Service
Enforces cryptographic SHA-256 integrity checks, live FIM/Inventory evidence capture snapshots,
legal hold protection, controlled working copies, and tamper-evident Chain of Custody logs.
"""

import datetime
import hashlib
import json
import os
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from backend.database.models import (
    AssetModel,
    ChainOfCustodyEntryModel,
    EvidenceAccessLinkModel,
    EvidenceModel,
    ForwarderModel,
    IncidentModel,
)
from backend.engine.audit_logger import log_audit_event
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand
from backend.inventory.registry import inventory_registry


def _resolve_asset_and_agent(db: Session, org_id: str, asset_id: str) -> Tuple[Optional[AssetModel], str]:
    clean = (asset_id or "").strip()
    asset = (
        db.query(AssetModel)
        .filter(AssetModel.org_id == org_id, (AssetModel.id == clean) | (AssetModel.hostname == clean) | (AssetModel.ip == clean))
        .first()
    )
    if asset:
        fwd = (
            db.query(ForwarderModel)
            .filter(
                ForwarderModel.org_id == org_id,
                (ForwarderModel.assigned_asset_id == asset.id) | (ForwarderModel.hostname == asset.hostname),
            )
            .first()
        )
        if fwd and fwd.id:
            return asset, fwd.id
        return asset, (asset.id if asset.id.isdigit() else asset.hostname)
    fwd_direct = (
        db.query(ForwarderModel)
        .filter(ForwarderModel.org_id == org_id, (ForwarderModel.id == clean) | (ForwarderModel.hostname == clean))
        .first()
    )
    if fwd_direct:
        return None, fwd_direct.id
    return None, clean


def _get_custody_list(db: Session, evidence_id: str) -> List[Dict[str, Any]]:
    cocs = (
        db.query(ChainOfCustodyEntryModel)
        .filter(ChainOfCustodyEntryModel.evidence_id == evidence_id)
        .order_by(ChainOfCustodyEntryModel.timestamp.asc())
        .all()
    )
    return [c.to_dict() for c in cocs]


def _link_evidence_to_incident(db: Session, org_id: str, evidence_id: str, case_id: Optional[str], summary_note: str) -> None:
    if not case_id:
        return
    inc = db.query(IncidentModel).filter(IncidentModel.id == case_id, IncidentModel.org_id == org_id).first()
    if not inc:
        return
    now = datetime.datetime.now(datetime.timezone.utc)
    ev_ids = json.loads(inc.evidence_ids or "[]")
    if evidence_id not in ev_ids:
        ev_ids.append(evidence_id)
        inc.evidence_ids = json.dumps(ev_ids)
    tl = json.loads(inc.timeline or "[]")
    tl.append({"timestamp": now.isoformat(), "event": sanitize_engine_brand(summary_note), "evidenceId": evidence_id})
    inc.timeline = json.dumps(tl)
    inc.updated_at = now
    db.commit()


class EvidenceService:
    @staticmethod
    def serialize_evidence(db: Session, item: EvidenceModel) -> Dict[str, Any]:
        out = item.to_dict()
        cocs = _get_custody_list(db, item.id)
        if cocs:
            out["chainOfCustody"] = cocs
        out["integrity_valid"] = bool(item.integrity_verified)
        return out

    @staticmethod
    def register_evidence(
        db: Session,
        org_id: str,
        source_identity: str,
        source_type: str,
        summary: str,
        payload_data: Any,
        analyst_name: str,
        analyst_role: str,
        case_id: Optional[str] = None,
        associated_assets: Optional[List[str]] = None,
        media_type: str = "application/json",
        classification: str = "RESTRICTED",
    ) -> EvidenceModel:
        now = datetime.datetime.now(datetime.timezone.utc)
        payload_str = json.dumps(payload_data, sort_keys=True) if isinstance(payload_data, (dict, list)) else str(payload_data)
        payload_bytes = payload_str.encode("utf-8")
        sha256_hash = hashlib.sha256(payload_bytes).hexdigest()

        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=org_id,
            evidence_id=evidence_id,
            action="ACQUISITION",
            actor=analyst_name,
            actor_role=analyst_role,
            previous_custodian=sanitize_engine_brand(source_identity),
            new_custodian=f"CyberShark Vault ({analyst_name})",
            hash_sha256=sha256_hash,
            verification_passed=True,
            notes=f"Initial forensic evidence acquisition for {case_id or 'incident'}",
            timestamp=now,
        )

        item = EvidenceModel(
            id=evidence_id,
            org_id=org_id,
            source_identity=sanitize_engine_brand(source_identity),
            source_type=source_type,
            timestamp=now,
            spatial_scope="Customer Authorized Scope",
            temporal_scope="Acquisition Snapshot",
            content_hash_sha256=sha256_hash,
            trust_score=95.0,
            integrity_verified=True,
            associated_incidents=json.dumps([case_id] if case_id else []),
            associated_assets=json.dumps(associated_assets or []),
            summary=sanitize_engine_brand(summary),
            raw_payload_sample=payload_str,
            file_size_bytes=len(payload_bytes),
            media_type=media_type,
            classification=classification,
            is_original=True,
            storage_location=f"secure://vault/evidence/{evidence_id}",
            integrity_status="VERIFIED",
            chain_of_custody_json=json.dumps([coc.to_dict()]),
        )
        db.add(item)
        db.add(coc)
        db.commit()
        db.refresh(item)

        _link_evidence_to_incident(db, org_id, evidence_id, case_id, f"Captured evidence {evidence_id}: {summary}")

        log_audit_event(
            db,
            actor=analyst_name,
            actor_role=analyst_role,
            action="EVIDENCE_ACQUIRED",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            evidence_id=evidence_id,
            status="SUCCESS",
            org_id=org_id,
            metadata={"size": len(payload_bytes), "source": sanitize_engine_brand(source_identity), "contentSha256": sha256_hash},
        )
        return item

    @staticmethod
    def verify_integrity(
        db: Session,
        evidence_id: str,
        current_payload: Any,
        verifier_name: str = "System Automated Verifier",
        verifier_role: str = "SYSTEM",
    ) -> Dict[str, Any]:
        """
        Cryptographic SHA-256 integrity verification check.
        Returns canonical `integrity_valid` plus full Chain of Custody provenance trail.
        """
        item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
        if not item:
            return {"error": "Evidence not found", "verified": False, "integrity_valid": False, "chainOfCustody": []}

        now = datetime.datetime.now(datetime.timezone.utc)
        payload_str = json.dumps(current_payload, sort_keys=True) if isinstance(current_payload, (dict, list)) else str(current_payload)
        computed_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

        is_match = computed_hash == item.content_hash_sha256
        new_status = "VERIFIED" if is_match else "COMPROMISED"

        item.integrity_status = new_status
        item.integrity_verified = is_match
        if not is_match:
            item.trust_score = 0.0

        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=item.org_id,
            evidence_id=evidence_id,
            action="INTEGRITY_VERIFICATION",
            actor=verifier_name,
            actor_role=verifier_role,
            previous_custodian="CyberShark Vault",
            new_custodian="CyberShark Vault",
            hash_sha256=computed_hash,
            verification_passed=is_match,
            notes="Integrity verified against stored acquisition checksum." if is_match else "SECURITY ALERT: Checksum mismatch! Evidence integrity compromised.",
            timestamp=now,
        )
        db.add(coc)
        db.commit()

        cocs = _get_custody_list(db, evidence_id)
        item.chain_of_custody_json = json.dumps(cocs)
        db.commit()

        log_audit_event(
            db,
            actor=verifier_name,
            actor_role=verifier_role,
            action="EVIDENCE_INTEGRITY_CHECK",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            evidence_id=evidence_id,
            status="SUCCESS" if is_match else "COMPROMISED",
            org_id=item.org_id,
            metadata={"isMatch": is_match, "expected": item.content_hash_sha256, "computed": computed_hash},
        )

        return {
            "evidenceId": evidence_id,
            "verificationStatus": new_status,
            "integrity_valid": is_match,
            "isIntegrityIntact": is_match,
            "expectedSha256": item.content_hash_sha256,
            "computedSha256": computed_hash,
            "chainOfCustody": cocs,
            "provenanceChain": cocs,
            "timestamp": now.isoformat(),
        }

    @staticmethod
    def create_working_copy(
        db: Session,
        evidence_id: str,
        analyst_name: str,
        analyst_role: str,
        objective: str = "Forensic artifact analysis",
    ) -> Optional[EvidenceModel]:
        """Creates a controlled working copy while leaving original evidence strictly read-only."""
        original = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
        if not original:
            return None

        now = datetime.datetime.now(datetime.timezone.utc)
        wc_id = f"WC-{original.id}-{uuid.uuid4().hex[:4].upper()}"

        copy = EvidenceModel(
            id=wc_id,
            org_id=original.org_id,
            source_identity=f"Working Copy of {original.id}",
            source_type=f"{original.source_type}_WORKING_COPY",
            timestamp=now,
            spatial_scope=original.spatial_scope,
            temporal_scope=original.temporal_scope,
            content_hash_sha256=original.content_hash_sha256,
            trust_score=original.trust_score,
            integrity_verified=True,
            associated_incidents=original.associated_incidents,
            associated_assets=original.associated_assets,
            summary=f"Controlled Working Copy for {analyst_name}: {objective}",
            raw_payload_sample=original.raw_payload_sample,
            file_size_bytes=original.file_size_bytes,
            media_type=original.media_type,
            classification=original.classification,
            is_original=False,
            parent_evidence_id=original.id,
            storage_location=f"secure://vault/working_copies/{wc_id}",
            integrity_status="VERIFIED",
        )
        db.add(copy)

        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=original.org_id,
            evidence_id=original.id,
            action="CLONED_WORKING_COPY",
            actor=analyst_name,
            actor_role=analyst_role,
            previous_custodian="Original Evidence Vault",
            new_custodian=f"Working Copy Analyst ({analyst_name})",
            hash_sha256=original.content_hash_sha256,
            verification_passed=True,
            notes=f"Generated working copy {wc_id} for analysis without altering original",
            timestamp=now,
        )
        db.add(coc)
        db.commit()
        db.refresh(copy)

        log_audit_event(
            db,
            actor=analyst_name,
            actor_role=analyst_role,
            action="EVIDENCE_WORKING_COPY_CREATED",
            entity_type="EVIDENCE",
            entity_id=original.id,
            evidence_id=wc_id,
            status="SUCCESS",
            org_id=original.org_id,
            metadata={"workingCopyId": wc_id, "objective": objective},
        )
        return copy

    @staticmethod
    def set_legal_hold(
        db: Session,
        evidence_id: str,
        enabled: bool,
        analyst_name: str,
        analyst_role: str,
        reason: str = "Litigation preservation / regulatory compliance",
    ) -> Optional[EvidenceModel]:
        item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
        if not item:
            return None

        now = datetime.datetime.now(datetime.timezone.utc)
        item.legal_hold = enabled

        action = "LEGAL_HOLD_APPLIED" if enabled else "LEGAL_HOLD_RELEASED"
        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=item.org_id,
            evidence_id=evidence_id,
            action=action,
            actor=analyst_name,
            actor_role=analyst_role,
            hash_sha256=item.content_hash_sha256,
            verification_passed=True,
            notes=f"Legal hold state updated: {enabled}. Reason: {reason}",
            timestamp=now,
        )
        db.add(coc)
        db.commit()
        db.refresh(item)

        log_audit_event(
            db,
            actor=analyst_name,
            actor_role=analyst_role,
            action=action,
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            evidence_id=evidence_id,
            status="SUCCESS",
            org_id=item.org_id,
            metadata={"enabled": enabled, "reason": reason},
        )
        return item

    @staticmethod
    def transfer_custody(
        db: Session,
        evidence_id: str,
        actor: str,
        actor_role: str,
        previous_custodian: str,
        new_custodian: str,
        notes: str,
    ) -> Optional[ChainOfCustodyEntryModel]:
        item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
        if not item:
            return None

        now = datetime.datetime.now(datetime.timezone.utc)
        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=item.org_id,
            evidence_id=evidence_id,
            action="CUSTODY_TRANSFER",
            actor=actor,
            actor_role=actor_role,
            previous_custodian=previous_custodian,
            new_custodian=new_custodian,
            hash_sha256=item.content_hash_sha256,
            verification_passed=True,
            notes=notes,
            timestamp=now,
        )
        db.add(coc)
        db.commit()
        db.refresh(coc)

        item.chain_of_custody_json = json.dumps(_get_custody_list(db, evidence_id))
        db.commit()

        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="EVIDENCE_CUSTODY_TRANSFERRED",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            evidence_id=evidence_id,
            status="SUCCESS",
            org_id=item.org_id,
            metadata={"from": previous_custodian, "to": new_custodian, "notes": notes},
        )
        return coc

    @staticmethod
    def generate_export_manifest(
        db: Session,
        evidence_ids: List[str],
        analyst_name: str,
        analyst_role: str,
        org_id: str = "ORG-CYBERSHARK",
    ) -> Dict[str, Any]:
        """Generates an export manifest of files, hashes, acquisition metadata, and verification results."""
        now = datetime.datetime.now(datetime.timezone.utc)
        items = (
            db.query(EvidenceModel)
            .filter(EvidenceModel.id.in_(evidence_ids), EvidenceModel.org_id == org_id)
            .all()
        )

        manifest_entries = []
        for it in items:
            cocs = _get_custody_list(db, it.id)
            manifest_entries.append({
                "evidenceId": it.id,
                "summary": it.summary,
                "sourceIdentity": it.source_identity,
                "sourceType": it.source_type,
                "acquiredAt": it.timestamp.isoformat() if it.timestamp else None,
                "sha256Hash": it.content_hash_sha256,
                "fileSizeBytes": it.file_size_bytes,
                "mediaType": it.media_type,
                "classification": it.classification,
                "isOriginal": it.is_original,
                "parentEvidenceId": it.parent_evidence_id,
                "integrityStatus": it.integrity_status,
                "legalHold": it.legal_hold,
                "chainOfCustodyCount": len(cocs),
                "custodyHistory": cocs,
            })

        manifest_data = {
            "exportId": f"EXP-{uuid.uuid4().hex[:8].upper()}",
            "generatedAt": now.isoformat(),
            "exportingAnalyst": analyst_name,
            "analystRole": analyst_role,
            "evidenceCount": len(manifest_entries),
            "manifestSignatureAlgorithm": "SHA-256",
            "items": manifest_entries,
        }
        manifest_hash = hashlib.sha256(json.dumps(manifest_data, sort_keys=True).encode("utf-8")).hexdigest()
        manifest_data["manifestSha256"] = manifest_hash
        manifest_data["manifestSignatureSha256"] = manifest_hash

        log_audit_event(
            db,
            actor=analyst_name,
            actor_role=analyst_role,
            action="EVIDENCE_EXPORT_MANIFEST_GENERATED",
            entity_type="EVIDENCE_EXPORT",
            entity_id=manifest_data["exportId"],
            status="SUCCESS",
            org_id=org_id,
            metadata={"evidenceCount": len(manifest_entries), "manifestHash": manifest_hash},
        )
        return manifest_data

    @staticmethod
    async def capture_fim_snapshot(
        db: Session,
        org_id: str,
        asset_id: str,
        analyst_name: str,
        analyst_role: str,
        case_id: Optional[str] = None,
        limit: int = 200,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Capture live File Integrity Monitoring (FIM) file hashes from CyberShark Engine as immutable evidence."""
        asset, resolved_agent_id = _resolve_asset_and_agent(db, org_id, asset_id)
        host_label = asset.hostname if asset else asset_id
        fim_fn = getattr(wazuh_client, "get_agent_fim_files", None) or wazuh_client.get_syscheck_files

        try:
            res = await fim_fn(resolved_agent_id, limit=limit, offset=0, search=search)
        except Exception as exc:
            return {
                "captured": False,
                "engine_connected": False,
                "engine_error": sanitize_engine_brand(exc),
                "assetId": asset.id if asset else asset_id,
                "agentId": resolved_agent_id,
                "fileCount": 0,
                "evidence": None,
                "chainOfCustody": [],
            }

        data = (res or {}).get("data") or {}
        items = data.get("affected_items", []) if isinstance(data, dict) else []
        records = [
            {
                "path": item.get("file") or item.get("path"),
                "type": item.get("type") or "file",
                "size": item.get("size"),
                "md5": item.get("md5"),
                "sha1": item.get("sha1"),
                "sha256": item.get("sha256"),
                "owner": item.get("uname") or item.get("uid"),
                "group": item.get("gname") or item.get("gid"),
                "permissions": item.get("perm"),
                "modifiedAt": item.get("mtime") or item.get("date"),
                "changes": item.get("changes") or item.get("attributes"),
            }
            for item in items
        ]

        payload = {
            "snapshotType": "FIM_FILE_INTEGRITY",
            "capturedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "hostname": host_label,
            "recordCount": len(records),
            "files": records,
        }
        ev = EvidenceService.register_evidence(
            db=db,
            org_id=org_id,
            source_identity=f"{host_label}/CyberShark-FIM",
            source_type="ENDPOINT_FIM_SNAPSHOT",
            summary=f"Live FIM snapshot ({len(records)} file records) captured from endpoint {host_label}",
            payload_data=payload,
            analyst_name=analyst_name,
            analyst_role=analyst_role,
            case_id=case_id,
            associated_assets=[asset.id] if asset else [resolved_agent_id],
        )
        return {
            "captured": True,
            "engine_connected": True,
            "engine_error": None,
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "fileCount": len(records),
            "evidence": EvidenceService.serialize_evidence(db, ev),
            "chainOfCustody": _get_custody_list(db, ev.id),
        }

    @staticmethod
    async def capture_inventory_snapshot(
        db: Session,
        org_id: str,
        asset_id: str,
        analyst_name: str,
        analyst_role: str,
        case_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Capture live Syscollector endpoint inventory (OS, hardware, packages, ports, processes) as immutable evidence."""
        asset, resolved_agent_id = _resolve_asset_and_agent(db, org_id, asset_id)
        host_label = asset.hostname if asset else asset_id

        try:
            modules_data = await inventory_registry.collect_all(resolved_agent_id)
        except Exception as exc:
            return {
                "captured": False,
                "engine_connected": False,
                "engine_error": sanitize_engine_brand(exc),
                "assetId": asset.id if asset else asset_id,
                "agentId": resolved_agent_id,
                "evidence": None,
                "chainOfCustody": [],
            }

        core = modules_data.get("core-endpoint-hygiene", {})
        if not core.get("engine_connected"):
            return {
                "captured": False,
                "engine_connected": False,
                "engine_error": sanitize_engine_brand(core.get("engine_error") or "CyberShark Engine inventory collector unreachable"),
                "assetId": asset.id if asset else asset_id,
                "agentId": resolved_agent_id,
                "evidence": None,
                "chainOfCustody": [],
            }

        payload = {
            "snapshotType": "ENDPOINT_INVENTORY",
            "capturedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "hostname": host_label,
            "os": core.get("os"),
            "hardware": core.get("hardware"),
            "summary": core.get("summary"),
            "packages": (core.get("packages") or [])[:100],
            "ports": (core.get("ports") or [])[:100],
            "processes": (core.get("processes") or [])[:100],
            "netiface": core.get("netiface") or [],
            "netaddr": core.get("netaddr") or [],
            "hotfixes": (core.get("hotfixes") or [])[:100],
        }
        ev = EvidenceService.register_evidence(
            db=db,
            org_id=org_id,
            source_identity=f"{host_label}/CyberShark-Inventory",
            source_type="ENDPOINT_INVENTORY_SNAPSHOT",
            summary=f"Live endpoint inventory snapshot captured from {host_label}",
            payload_data=payload,
            analyst_name=analyst_name,
            analyst_role=analyst_role,
            case_id=case_id,
            associated_assets=[asset.id] if asset else [resolved_agent_id],
        )
        return {
            "captured": True,
            "engine_connected": True,
            "engine_error": None,
            "assetId": asset.id if asset else asset_id,
            "agentId": resolved_agent_id,
            "evidence": EvidenceService.serialize_evidence(db, ev),
            "chainOfCustody": _get_custody_list(db, ev.id),
        }

    @staticmethod
    def register_uploaded_file_streaming(
        db: Session,
        org_id: str,
        file_obj: Any,
        filename: str,
        media_type: str,
        source_type: str,
        source_identity: Optional[str],
        case_id: Optional[str],
        custodian: Optional[str],
        retention_policy: str,
        classification: str,
        summary: Optional[str],
        analyst_name: str,
        analyst_role: str,
    ) -> EvidenceModel:
        """
        Stream uploaded evidence file in 64 KB chunks, computing SHA-256 without loading
        arbitrarily large artifacts into RAM, and write an immutable original copy.
        """
        import pathlib
        now = datetime.datetime.now(datetime.timezone.utc)
        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename or "evidence.bin"))[:120] or "evidence.bin"
        vault_dir = pathlib.Path("./data/evidence_vault") / re.sub(r"[^A-Za-z0-9_-]", "_", org_id) / evidence_id
        vault_dir.mkdir(parents=True, exist_ok=True)
        dest_path = vault_dir / f"original_{safe_name}"

        hasher = hashlib.sha256()
        total_bytes = 0
        sample_chunks: List[bytes] = []
        sample_cap = 4096
        while True:
            chunk = file_obj.read(65536)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            hasher.update(chunk)
            total_bytes += len(chunk)
            if sum(len(c) for c in sample_chunks) < sample_cap:
                sample_chunks.append(chunk[: sample_cap - sum(len(c) for c in sample_chunks)])
            with open(dest_path, "ab") as fh:
                fh.write(chunk)

        sha256_hash = hasher.hexdigest()
        sample_text = b"".join(sample_chunks).decode("utf-8", errors="replace")

        days_map = {"LEGAL_HOLD_UNLIMITED": 3650, "LONG_TERM_7Y": 2555, "STANDARD_365D": 365, "SHORT_90D": 90}
        ret_days = days_map.get((retention_policy or "STANDARD_365D").upper(), 365)
        ret_until = now + datetime.timedelta(days=ret_days)

        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=org_id,
            evidence_id=evidence_id,
            action="STREAMING_ACQUISITION",
            actor=analyst_name,
            actor_role=analyst_role,
            previous_custodian=custodian or sanitize_engine_brand(source_identity or safe_name),
            new_custodian=f"CyberShark Immutable Vault ({analyst_name})",
            hash_sha256=sha256_hash,
            verification_passed=True,
            notes=f"Streaming SHA-256 ingestion ({total_bytes} bytes) from {safe_name}",
            timestamp=now,
        )
        item = EvidenceModel(
            id=evidence_id,
            org_id=org_id,
            source_identity=sanitize_engine_brand(source_identity or safe_name),
            source_type=source_type,
            timestamp=now,
            spatial_scope="Customer Authorized Scope",
            temporal_scope="Point-in-Time Acquisition",
            content_hash_sha256=sha256_hash,
            trust_score=98.0,
            integrity_verified=True,
            associated_incidents=json.dumps([case_id] if case_id else []),
            associated_assets="[]",
            summary=sanitize_engine_brand(summary or f"Forensic upload {safe_name} ({total_bytes} bytes)"),
            raw_payload_sample=sample_text,
            file_size_bytes=total_bytes,
            media_type=media_type or "application/octet-stream",
            classification=classification or "RESTRICTED",
            is_original=True,
            storage_location=str(dest_path.as_posix()),
            integrity_status="VERIFIED",
            original_filename=safe_name,
            custodian=custodian or analyst_name,
            retention_policy=retention_policy or "STANDARD_365D",
            retention_until=ret_until,
            retention_days=ret_days,
            chain_of_custody_json=json.dumps([coc.to_dict()]),
        )
        db.add(item)
        db.add(coc)
        db.commit()
        db.refresh(item)
        _link_evidence_to_incident(db, org_id, evidence_id, case_id, f"Captured streaming evidence {evidence_id} ({safe_name})")
        log_audit_event(
            db,
            actor=analyst_name,
            actor_role=analyst_role,
            action="EVIDENCE_UPLOADED_STREAMING",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            evidence_id=evidence_id,
            status="SUCCESS",
            org_id=org_id,
            metadata={"filename": safe_name, "sizeBytes": total_bytes, "sha256": sha256_hash},
        )
        return item

    @staticmethod
    def create_expiring_access_link(
        db: Session,
        org_id: str,
        evidence_id: str,
        actor_name: str,
        expires_in_minutes: int = 15,
        max_downloads: int = 3,
    ) -> Dict[str, Any]:
        import secrets
        ev = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id, EvidenceModel.org_id == org_id).first()
        if not ev:
            raise ValueError("Evidence not found")
        if not ev.integrity_verified or ev.integrity_status == "COMPROMISED":
            raise ValueError("Integrity compromised: cannot issue verified download link for unverified evidence")
        raw_token = f"EVL-{secrets.token_urlsafe(24)}"
        th = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = datetime.datetime.now(datetime.timezone.utc)
        exp = now + datetime.timedelta(minutes=max(1, min(1440, int(expires_in_minutes))))
        row = EvidenceAccessLinkModel(
            token_hash=th,
            org_id=org_id,
            evidence_id=evidence_id,
            created_by=actor_name,
            expires_at=exp,
            max_downloads=max(1, min(20, int(max_downloads))),
        )
        db.add(row)
        db.commit()
        return {
            "evidenceId": evidence_id,
            "token": raw_token,
            "accessToken": raw_token,
            "expiresAt": exp.isoformat(),
            "maxDownloads": row.max_downloads,
            "downloadUrl": f"/api/v1/evidence/download/{evidence_id}?token={raw_token}",
        }

    @staticmethod
    def verify_file_on_disk_or_payload(item: EvidenceModel) -> Tuple[bool, str, bytes]:
        loc = getattr(item, "storage_location", "") or ""
        if loc and os.path.isfile(loc):
            h = hashlib.sha256()
            buf = bytearray()
            with open(loc, "rb") as fh:
                while True:
                    c = fh.read(65536)
                    if not c:
                        break
                    h.update(c)
                    buf.extend(c)
            computed = h.hexdigest()
            return (computed == item.content_hash_sha256), computed, bytes(buf)
        raw_txt = item.raw_payload_sample or ""
        data_bytes = raw_txt.encode("utf-8")
        computed = hashlib.sha256(data_bytes).hexdigest()
        return (computed == item.content_hash_sha256), computed, data_bytes

    @staticmethod
    def consume_expiring_access_link(
        db: Session,
        org_id: str,
        evidence_id: str,
        raw_token: str,
        actor_name: str,
        actor_role: str,
    ) -> Tuple[EvidenceModel, bytes]:
        ev = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id, EvidenceModel.org_id == org_id).first()
        if not ev:
            raise ValueError("Evidence not found")
        th = hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()
        link = db.query(EvidenceAccessLinkModel).filter(
            EvidenceAccessLinkModel.token_hash == th,
            EvidenceAccessLinkModel.evidence_id == evidence_id,
            EvidenceAccessLinkModel.org_id == org_id,
        ).first()
        if not link or link.revoked_at is not None:
            raise PermissionError("Invalid or revoked evidence access link")
        now = datetime.datetime.now(datetime.timezone.utc)
        exp = link.expires_at if link.expires_at.tzinfo else link.expires_at.replace(tzinfo=datetime.timezone.utc)
        if exp <= now or link.downloads_count >= link.max_downloads:
            raise PermissionError("Evidence access link has expired or exceeded download quota")

        ok, computed, data_bytes = EvidenceService.verify_file_on_disk_or_payload(ev)
        if not ok or not ev.integrity_verified:
            ev.integrity_verified = False
            ev.integrity_status = "COMPROMISED"
            db.commit()
            log_audit_event(
                db, actor=actor_name, actor_role=actor_role, action="EVIDENCE_INTEGRITY_WARNING",
                entity_type="EVIDENCE", entity_id=evidence_id, evidence_id=evidence_id, status="COMPROMISED", org_id=org_id,
                metadata={"expected": ev.content_hash_sha256, "computed": computed},
            )
            raise ValueError(f"SECURITY INTEGRITY WARNING: SHA-256 mismatch detected on {evidence_id} (expected {ev.content_hash_sha256}, computed {computed}). Verified download blocked.")

        link.downloads_count += 1
        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=org_id,
            evidence_id=evidence_id,
            action="AUTHORIZED_DOWNLOAD",
            actor=actor_name,
            actor_role=actor_role,
            previous_custodian="CyberShark Immutable Vault",
            new_custodian=f"Authorized Download ({actor_name})",
            hash_sha256=ev.content_hash_sha256,
            verification_passed=True,
            notes="Verified download via expiring access link",
            timestamp=now,
        )
        db.add(coc)
        db.commit()
        log_audit_event(
            db, actor=actor_name, actor_role=actor_role, action="EVIDENCE_DOWNLOADED",
            entity_type="EVIDENCE", entity_id=evidence_id, evidence_id=evidence_id, status="SUCCESS", org_id=org_id,
            metadata={"downloadsCount": link.downloads_count},
        )
        return ev, data_bytes


evidence_service = EvidenceService()
