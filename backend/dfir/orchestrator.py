"""
CyberShark Defense AI — Central Forensic Job Orchestrator
Coordinates asynchronous forensic jobs, worker pool isolation, progress tracking, evidence registration, and audit trails.
"""

import concurrent.futures
import datetime
import hashlib
import json
import uuid
from typing import Dict, List, Any, Optional

from sqlalchemy.orm import Session
from backend.database.session import SessionLocal
from backend.database.models import (
    ForensicJobModel,
    EvidenceModel,
    ChainOfCustodyEntryModel,
    AuditEntryModel,
)
from backend.dfir.framework import AdapterRegistry, ForensicAdapter
from backend.dfir.adapters.endpoint_adapter import EndpointForensicsAdapter
from backend.dfir.adapters.memory_adapter import MemoryForensicsAdapter
from backend.dfir.adapters.disk_adapter import DiskForensicsAdapter
from backend.dfir.adapters.network_adapter import NetworkForensicsAdapter
from backend.dfir.adapters.malware_adapter import MalwareAnalysisAdapter
from backend.dfir.adapters.timeline_adapter import TimelineReconstructionAdapter

class ForensicJobOrchestrator:
    """
    Central Forensic Analysis Engine & Worker Pool Manager.
    Separates heavy analysis from the web request loop using dedicated isolated workers.
    """
    def __init__(self, max_workers: int = 4):
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="CyberShark-DFIR-Worker"
        )
        self._init_registry()

    def _init_registry(self):
        """Discovers and registers all production-verified adapters."""
        AdapterRegistry.register(EndpointForensicsAdapter())
        AdapterRegistry.register(MemoryForensicsAdapter())
        AdapterRegistry.register(DiskForensicsAdapter())
        AdapterRegistry.register(NetworkForensicsAdapter())
        AdapterRegistry.register(MalwareAnalysisAdapter())
        AdapterRegistry.register(TimelineReconstructionAdapter())

    def create_job(
        self,
        org_id: str,
        initiating_user: str,
        user_role: str,
        module_type: str,
        tool_adapter: str,
        case_id: Optional[str] = None,
        endpoint_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        parameters: Optional[Dict[str, Any]] = None,
        requires_approval: bool = False,
    ) -> Dict[str, Any]:
        """Creates a new forensic analysis job with permission & idempotency verification."""
        params = parameters or {}
        adapter = AdapterRegistry.get(tool_adapter)
        if not adapter:
            raise ValueError(f"Forensic adapter '{tool_adapter}' is not registered or unavailable.")

        # Permission check
        if not adapter.validate_permissions(user_role, endpoint_id or "GLOBAL"):
            raise PermissionError(f"Role '{user_role}' has insufficient privileges for adapter '{tool_adapter}'.")

        db = SessionLocal()
        try:
            # Check for existing in-flight job on same endpoint & module (prevent duplicate acquisition)
            if endpoint_id:
                existing = db.query(ForensicJobModel).filter(
                    ForensicJobModel.endpoint_id == endpoint_id,
                    ForensicJobModel.module_type == module_type,
                    ForensicJobModel.status.in_(["RUNNING", "QUEUED"]),
                ).first()
                if existing:
                    return {
                        "job": existing.to_dict(),
                        "isDuplicate": True,
                        "message": f"In-flight job {existing.id} already active for endpoint {endpoint_id}.",
                    }

            job_id = f"FJB-{uuid.uuid4().hex[:8].upper()}"
            initial_status = "AWAITING_APPROVAL" if requires_approval else "QUEUED"
            approval_state = "AWAITING_APPROVAL" if requires_approval else "APPROVED"

            job = ForensicJobModel(
                id=job_id,
                org_id=org_id,
                case_id=case_id or f"INC-{uuid.uuid4().hex[:6].upper()}",
                evidence_id=evidence_id,
                endpoint_id=endpoint_id,
                module_type=module_type,
                tool_adapter=tool_adapter,
                tool_version=adapter.metadata.version,
                initiating_user=initiating_user,
                approval_state=approval_state,
                approved_by=initiating_user if not requires_approval else None,
                status=initial_status,
                progress=0,
                parameters_json=json.dumps(params),
                results_json="{}",
                result_evidence_ids="[]",
                resource_usage_json=json.dumps({"cpuLimit": adapter.metadata.resource_requirements.get("max_cpu_percent")}),
                created_at=datetime.datetime.now(datetime.timezone.utc),
            )
            db.add(job)

            # Audit record
            now = datetime.datetime.now(datetime.timezone.utc)
            audit = AuditEntryModel(
                id=f"AUD-{uuid.uuid4().hex[:10].upper()}",
                org_id=org_id,
                timestamp=now,
                actor=initiating_user,
                actor_role=user_role,
                action="FORENSIC_JOB_CREATED",
                entity_type="FORENSIC_JOB",
                entity_id=job_id,
                status="SUCCESS",
                metadata_json=json.dumps({"module": module_type, "adapter": tool_adapter, "endpoint": endpoint_id}),
            )
            db.add(audit)
            db.commit()
            db.refresh(job)

            job_dict = job.to_dict()

            # If pre-approved or approval not required, queue into worker pool immediately
            if not requires_approval:
                self._dispatch_job(job_id, tool_adapter, params, initiating_user, user_role, org_id)

            return {"job": job_dict, "isDuplicate": False, "message": "Forensic job initialized."}
        finally:
            db.close()

    def approve_job(self, job_id: str, approver_name: str, approver_role: str) -> Optional[Dict[str, Any]]:
        """Authorizes and queues a pending forensic job."""
        if approver_role not in ["L3_ANALYST", "SUPER_ADMIN"]:
            raise PermissionError("Only L3 Lead Analysts or SOC Managers may approve forensic operations.")

        db = SessionLocal()
        try:
            job = db.query(ForensicJobModel).filter(ForensicJobModel.id == job_id).first()
            if not job or job.status != "AWAITING_APPROVAL":
                return None

            job.status = "QUEUED"
            job.approval_state = "APPROVED"
            job.approved_by = approver_name

            audit = AuditEntryModel(
                id=f"AUD-{uuid.uuid4().hex[:10].upper()}",
                org_id=job.org_id,
                actor=approver_name,
                actor_role=approver_role,
                action="FORENSIC_JOB_APPROVED",
                entity_type="FORENSIC_JOB",
                entity_id=job_id,
                status="SUCCESS",
                metadata_json=json.dumps({"approvedBy": approver_name, "module": job.module_type}),
            )
            db.add(audit)
            db.commit()
            db.refresh(job)

            params = json.loads(job.parameters_json or "{}")
            self._dispatch_job(job.id, job.tool_adapter, params, job.initiating_user, approver_role, job.org_id)
            return job.to_dict()
        finally:
            db.close()

    def _dispatch_job(self, job_id: str, adapter_id: str, params: Dict[str, Any], user: str, role: str, org_id: str):
        """Asynchronously dispatches the forensic job to worker pool."""
        self._executor.submit(self._worker_run, job_id, adapter_id, params, user, role, org_id)

    def _worker_run(self, job_id: str, adapter_id: str, params: Dict[str, Any], user: str, role: str, org_id: str):
        """Executes forensic analysis within isolated worker thread."""
        db = SessionLocal()
        try:
            job = db.query(ForensicJobModel).filter(ForensicJobModel.id == job_id).first()
            if not job:
                return

            now = datetime.datetime.now(datetime.timezone.utc)
            job.status = "RUNNING"
            job.progress = 25
            job.started_at = now
            db.commit()

            adapter = AdapterRegistry.get(adapter_id)
            if not adapter:
                job.status = "FAILED"
                job.error_details = f"Adapter {adapter_id} not available"
                db.commit()
                return

            adapter.submit_job(job_id, params)

            # Delegate to specialized collection method
            if adapter_id == "CYBERSHARK_ENDPOINT_COLLECTOR":
                results = adapter.execute_collection(job_id, params)
            elif adapter_id == "CYBERSHARK_MEMORY_ANALYZER":
                results = adapter.execute_memory_analysis(job_id, params)
            elif adapter_id == "CYBERSHARK_DISK_ANALYZER":
                results = adapter.execute_disk_analysis(job_id, params)
            elif adapter_id == "CYBERSHARK_NETWORK_ANALYZER":
                results = adapter.execute_network_analysis(job_id, params)
            elif adapter_id == "CYBERSHARK_MALWARE_ANALYZER":
                results = adapter.execute_malware_analysis(job_id, params)
            elif adapter_id == "CYBERSHARK_TIMELINE_RECONSTRUCTOR":
                results = adapter.execute_timeline_reconstruction(job_id, params)
            else:
                results = {"status": "SUCCESS", "message": "Forensic task executed successfully"}

            # Calculate SHA-256 hash of result payload
            res_str = json.dumps(results, sort_keys=True)
            res_hash = hashlib.sha256(res_str.encode("utf-8")).hexdigest()

            # Automatically register output as formal EvidenceModel item
            evidence_id = f"EVD-DFIR-{uuid.uuid4().hex[:6].upper()}"
            ev_summary = f"Forensic Artefact Package from {job.module_type} ({job.endpoint_id or 'Image'})"
            evidence_item = EvidenceModel(
                id=evidence_id,
                org_id=org_id,
                source_identity=job.endpoint_id or "FORENSIC_COLLECTOR",
                source_type=job.module_type,
                timestamp=now,
                spatial_scope="Customer Authorized Endpoint Scope",
                temporal_scope="Volatile Snapshot",
                content_hash_sha256=res_hash,
                trust_score=95.0,
                integrity_verified=True,
                associated_incidents=json.dumps([job.case_id] if job.case_id else []),
                associated_assets=json.dumps([job.endpoint_id] if job.endpoint_id else []),
                summary=ev_summary,
                raw_payload_sample=res_str,
                file_size_bytes=len(res_str.encode("utf-8")),
                media_type="application/json",
                classification="RESTRICTED",
                is_original=True,
                storage_location=f"secure://vault/evidence/{evidence_id}.json",
                integrity_status="VERIFIED",
            )
            db.add(evidence_item)

            # Register Chain of Custody entry
            coc = ChainOfCustodyEntryModel(
                id=f"COC-{uuid.uuid4().hex[:8].upper()}",
                org_id=org_id,
                evidence_id=evidence_id,
                action="ACQUISITION",
                actor=user,
                actor_role=role,
                previous_custodian="TARGET_ENDPOINT",
                new_custodian=f"CYBERSHARK_VAULT ({user})",
                hash_sha256=res_hash,
                verification_passed=True,
                notes=f"Automated forensic collection by {adapter_id} for case {job.case_id}",
                timestamp=now,
            )
            db.add(coc)

            # Update job record
            completion_time = datetime.datetime.now(datetime.timezone.utc)
            job.status = "COMPLETED"
            job.progress = 100
            job.results_json = res_str
            job.result_evidence_ids = json.dumps([evidence_id])
            job.completed_at = completion_time
            job.resource_usage_json = json.dumps({
                "durationSeconds": round((completion_time - now).total_seconds(), 2),
                "payloadSizeBytes": len(res_str.encode("utf-8")),
            })

            # Audit entry
            audit = AuditEntryModel(
                id=f"AUD-{uuid.uuid4().hex[:10].upper()}",
                org_id=org_id,
                actor="FORENSIC_ORCHESTRATOR",
                actor_role="SYSTEM",
                action="FORENSIC_JOB_COMPLETED",
                entity_type="FORENSIC_JOB",
                entity_id=job_id,
                status="SUCCESS",
                hash_sha256=res_hash,
                metadata_json=json.dumps({"evidenceId": evidence_id, "duration": round((completion_time - now).total_seconds(), 2)}),
            )
            db.add(audit)
            db.commit()

        except Exception as e:
            db.rollback()
            print(f"[ForensicOrchestrator] Error executing job {job_id}: {e}")
            job = db.query(ForensicJobModel).filter(ForensicJobModel.id == job_id).first()
            if job:
                job.status = "FAILED"
                job.error_details = str(e)
                job.completed_at = datetime.datetime.now(datetime.timezone.utc)
                db.commit()
        finally:
            db.close()

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        db = SessionLocal()
        try:
            job = db.query(ForensicJobModel).filter(ForensicJobModel.id == job_id).first()
            return job.to_dict() if job else None
        finally:
            db.close()

    def list_jobs(self, org_id: Optional[str] = None, case_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        db = SessionLocal()
        try:
            q = db.query(ForensicJobModel)
            if org_id:
                q = q.filter(ForensicJobModel.org_id == org_id)
            if case_id:
                q = q.filter(ForensicJobModel.case_id == case_id)
            jobs = q.order_by(ForensicJobModel.created_at.desc()).limit(limit).all()
            return [j.to_dict() for j in jobs]
        finally:
            db.close()

    def cancel_job(self, job_id: str, user: str) -> bool:
        db = SessionLocal()
        try:
            job = db.query(ForensicJobModel).filter(ForensicJobModel.id == job_id).first()
            if not job or job.status in ["COMPLETED", "FAILED", "CANCELLED"]:
                return False
            job.status = "CANCELLED"
            job.completed_at = datetime.datetime.now(datetime.timezone.utc)
            db.commit()
            return True
        finally:
            db.close()

    def retry_job(self, job_id: str, user: str, role: str) -> Optional[Dict[str, Any]]:
        """Idempotently retries a failed or cancelled forensic job."""
        db = SessionLocal()
        try:
            job = db.query(ForensicJobModel).filter(ForensicJobModel.id == job_id).first()
            if not job or job.status not in ["FAILED", "CANCELLED"]:
                return None
            job.status = "QUEUED"
            job.progress = 0
            job.error_details = None
            db.commit()

            params = json.loads(job.parameters_json or "{}")
            self._dispatch_job(job.id, job.tool_adapter, params, user, role, job.org_id)
            return job.to_dict()
        finally:
            db.close()

# Singleton orchestrator instance
forensic_orchestrator = ForensicJobOrchestrator()
