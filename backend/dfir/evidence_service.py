"""
CyberShark Defense AI — Central Evidence Management & Chain of Custody Service
Enforces cryptographic integrity checks, legal hold protection, controlled working copies, and export manifests.
"""

import hashlib
import json
import uuid
import datetime
from typing import Dict, List, Any, Optional
from sqlalchemy.orm import Session
from backend.database.models import (
    EvidenceModel,
    ChainOfCustodyEntryModel,
    AuditEntryModel,
)

class EvidenceService:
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
        item = EvidenceModel(
            id=evidence_id,
            org_id=org_id,
            source_identity=source_identity,
            source_type=source_type,
            timestamp=now,
            spatial_scope="Customer Authorized Scope",
            temporal_scope="Acquisition Snapshot",
            content_hash_sha256=sha256_hash,
            trust_score=95.0,
            integrity_verified=True,
            associated_incidents=json.dumps([case_id] if case_id else []),
            associated_assets=json.dumps(associated_assets or []),
            summary=summary,
            raw_payload_sample=payload_str,
            file_size_bytes=len(payload_bytes),
            media_type=media_type,
            classification=classification,
            is_original=True,
            storage_location=f"secure://vault/evidence/{evidence_id}",
            integrity_status="VERIFIED",
        )
        db.add(item)

        # Log Acquisition in Chain of Custody
        coc = ChainOfCustodyEntryModel(
            id=f"COC-{uuid.uuid4().hex[:8].upper()}",
            org_id=org_id,
            evidence_id=evidence_id,
            action="ACQUISITION",
            actor=analyst_name,
            actor_role=analyst_role,
            previous_custodian=source_identity,
            new_custodian=f"CyberShark Vault ({analyst_name})",
            hash_sha256=sha256_hash,
            verification_passed=True,
            notes=f"Initial forensic evidence acquisition for {case_id or 'incident'}",
            timestamp=now,
        )
        db.add(coc)

        # Audit Entry
        audit = AuditEntryModel(
            id=f"AUD-{uuid.uuid4().hex[:10].upper()}",
            org_id=org_id,
            timestamp=now,
            actor=analyst_name,
            actor_role=analyst_role,
            action="EVIDENCE_ACQUIRED",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            hash_sha256=sha256_hash,
            status="SUCCESS",
            metadata_json=json.dumps({"size": len(payload_bytes), "source": source_identity}),
        )
        db.add(audit)
        db.commit()
        db.refresh(item)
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
        Cryptographic integrity verification check.
        If hash mismatch is detected, prominently marks evidence as COMPROMISED.
        """
        item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
        if not item:
            return {"error": "Evidence not found", "verified": False}

        now = datetime.datetime.now(datetime.timezone.utc)
        payload_str = json.dumps(current_payload, sort_keys=True) if isinstance(current_payload, (dict, list)) else str(current_payload)
        computed_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

        is_match = (computed_hash == item.content_hash_sha256)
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

        audit = AuditEntryModel(
            id=f"AUD-{uuid.uuid4().hex[:10].upper()}",
            org_id=item.org_id,
            timestamp=now,
            actor=verifier_name,
            actor_role=verifier_role,
            action="EVIDENCE_INTEGRITY_CHECK",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            hash_sha256=computed_hash,
            status="SUCCESS" if is_match else "COMPROMISED",
            metadata_json=json.dumps({"isMatch": is_match, "expected": item.content_hash_sha256, "computed": computed_hash}),
        )
        db.add(audit)
        db.commit()

        return {
            "evidenceId": evidence_id,
            "verificationStatus": new_status,
            "isIntegrityIntact": is_match,
            "expectedSha256": item.content_hash_sha256,
            "computedSha256": computed_hash,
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
        return coc

    @staticmethod
    def generate_export_manifest(
        db: Session,
        evidence_ids: List[str],
        analyst_name: str,
        analyst_role: str,
    ) -> Dict[str, Any]:
        """Generates an export manifest of files, hashes, acquisition metadata, and verification results."""
        now = datetime.datetime.now(datetime.timezone.utc)
        items = db.query(EvidenceModel).filter(EvidenceModel.id.in_(evidence_ids)).all()

        manifest_entries = []
        for it in items:
            # Retrieve chain of custody entries
            cocs = db.query(ChainOfCustodyEntryModel).filter(ChainOfCustodyEntryModel.evidence_id == it.id).order_by(ChainOfCustodyEntryModel.timestamp.asc()).all()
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
                "custodyHistory": [c.to_dict() for c in cocs],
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

        # Log export in audit trail
        audit = AuditEntryModel(
            id=f"AUD-{uuid.uuid4().hex[:10].upper()}",
            org_id="ORG-CYBERSHARK",
            timestamp=now,
            actor=analyst_name,
            actor_role=analyst_role,
            action="EVIDENCE_EXPORT_MANIFEST_GENERATED",
            entity_type="EVIDENCE_EXPORT",
            entity_id=manifest_data["exportId"],
            hash_sha256=manifest_hash,
            status="SUCCESS",
            metadata_json=json.dumps({"evidenceCount": len(manifest_entries), "manifestHash": manifest_hash}),
        )
        db.add(audit)
        db.commit()

        return manifest_data

evidence_service = EvidenceService()
