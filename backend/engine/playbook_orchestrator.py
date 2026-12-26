"""
CyberShark Defense — Stateful Playbook Orchestrator (Manual, AI-Assisted & Automatic Modes)
Implements pause, resume, mid-step manual takeover with in-flight reconciliation,
step retry with exhaustion guards, skip-with-reason, rollback with irreversible checks,
and cryptographic SHA-256 audit logging on every transition.
"""

from __future__ import annotations

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.database.models import (
    AlertModel,
    IncidentModel,
    PlaybookDefinitionModel,
    PlaybookModel,
    PlaybookRunModel,
)
from backend.engine.audit_logger import log_audit_event
from backend.engine.soar_engine import soar_engine

VALID_MODES = ("MANUAL", "AI_ASSISTED", "AUTO_EXECUTE")
HIGH_IMPACT_ACTIONS = {"ISOLATE_ENDPOINT", "BLOCK_IP", "BLOCK_IP_FIREWALL", "REVOKE_USER_SESSION", "KILL_PROCESS"}
IRREVERSIBLE_ACTIONS = {"KILL_PROCESS", "REVOKE_USER_SESSION"}
MAX_STEP_ATTEMPTS = 3


def _utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _default_steps(playbook_name: str) -> List[Dict[str, Any]]:
    return [
        {"stepIndex": 0, "id": "s1", "title": "Collect Alert & Entity Context", "type": "TRIGGER", "actionType": "COLLECT_CONTEXT", "highImpact": False, "reversible": True},
        {"stepIndex": 1, "id": "s2", "title": "Preserve Volatility & Event Snapshot", "type": "EVIDENCE_CAPTURE", "actionType": "EVIDENCE_CAPTURE", "highImpact": False, "reversible": True},
        {"stepIndex": 2, "id": "s3", "title": "AI / Analyst Triage Evaluation", "type": "AI_TRIAGE", "actionType": "AI_TRIAGE", "highImpact": False, "reversible": True},
        {"stepIndex": 3, "id": "s4", "title": "Request Gated Containment Approval", "type": "RESPONSE_ACTION", "actionType": "RUN_FIM_SCAN", "highImpact": False, "reversible": True},
        {"stepIndex": 4, "id": "s5", "title": "Verify Outcome & Record Audit Closure", "type": "VERIFY_OUTCOME", "actionType": "VERIFY_OUTCOME", "highImpact": False, "reversible": True},
    ]


def _normalize_steps(raw_steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for idx, s in enumerate(raw_steps):
        stype = str(s.get("type") or "STEP").upper()
        act = str(s.get("actionType") or stype).upper()
        high_impact = bool(s.get("highImpact", act in HIGH_IMPACT_ACTIONS or stype == "RESPONSE_ACTION" and act in HIGH_IMPACT_ACTIONS))
        reversible = bool(s.get("reversible", act not in IRREVERSIBLE_ACTIONS))
        out.append({
            "stepIndex": idx,
            "id": str(s.get("id") or f"step-{idx + 1}"),
            "title": str(s.get("title") or s.get("label") or act.replace("_", " ").title()),
            "type": stype,
            "actionType": act,
            "highImpact": high_impact,
            "reversible": reversible,
            "status": "REQUESTED",
            "attempts": 0,
            "maxAttempts": int(s.get("maxAttempts") or MAX_STEP_ATTEMPTS),
            "soarActionId": None,
            "compensationStatus": "NONE",
            "skipReason": None,
            "error": None,
            "result": None,
            "completedAt": None,
            "completedBy": None,
        })
    return out


def _build_ai_suggestion(db: Session, org_id: str, run: PlaybookRunModel, step: Dict[str, Any], simulate_ai_unavailable: bool = False) -> Dict[str, Any]:
    if simulate_ai_unavailable:
        return {
            "stepIndex": step["stepIndex"],
            "available": False,
            "mode": "AI_UNAVAILABLE_FALLBACK",
            "recommendedAction": f"Continue manually with step '{step['title']}'",
            "confidence": 0.0,
            "evidenceIds": [],
            "rationale": "AI provider unavailable; manual analyst verification required.",
            "generatedAt": _utc_iso(),
        }
    inc = db.query(IncidentModel).filter(IncidentModel.id == run.incident_id, IncidentModel.org_id == org_id).first()
    alerts = db.query(AlertModel).filter(AlertModel.org_id == org_id).order_by(AlertModel.timestamp.desc()).limit(3).all()
    ev_ids = []
    if inc and inc.evidence_ids:
        try:
            ev_ids.extend(json.loads(inc.evidence_ids)[:3])
        except Exception:
            pass
    for a in alerts:
        ev_ids.append(a.id)
    action_word = "Proceed safely" if not step["highImpact"] else "Stage for human L3 approval"
    return {
        "stepIndex": step["stepIndex"],
        "available": True,
        "mode": "GROUNDED_ADVISORY",
        "recommendedAction": f"{action_word}: {step['title']} on target {run.target_entity}",
        "confidence": 0.88 if inc else 0.72,
        "evidenceIds": list(dict.fromkeys(ev_ids))[:5],
        "rationale": (
            f"Grounded against incident {run.incident_id} ({inc.severity if inc else 'N/A'}) and "
            f"{len(alerts)} recent tenant telemetry alert(s)."
        ),
        "decision": "PENDING_ANALYST",
        "generatedAt": _utc_iso(),
    }


class PlaybookRunOrchestrator:
    """Persistent execution controller supporting Manual, AI-Assisted, and Automatic SOAR modes."""

    def _get_run(self, db: Session, org_id: str, run_id: str) -> Optional[PlaybookRunModel]:
        return db.query(PlaybookRunModel).filter(PlaybookRunModel.id == run_id, PlaybookRunModel.org_id == org_id).first()

    def _append_ownership(self, run: PlaybookRunModel, owner_type: str, actor: str, reason: str, mode: str) -> None:
        hist = json.loads(run.ownership_history_json or "[]")
        hist.append({
            "ownerType": owner_type,
            "actor": actor,
            "reason": reason,
            "mode": mode,
            "at": _utc_iso(),
        })
        run.ownership_history_json = json.dumps(hist)
        run.owner_type = owner_type
        run.owner_actor = actor

    def _execute_single_step_internal(
        self,
        db: Session,
        org_id: str,
        run: PlaybookRunModel,
        steps: List[Dict[str, Any]],
        step_index: int,
        actor: str,
        actor_role: str,
        simulate_failure: bool = False,
        manual_note: Optional[str] = None,
    ) -> Dict[str, Any]:
        step = steps[step_index]
        # Strict idempotency guard (B14): never re-execute completed/verified/skipped steps
        if step["status"] in ("COMPLETED", "VERIFIED", "SKIPPED", "ROLLED_BACK"):
            return step

        step["attempts"] = int(step.get("attempts") or 0) + 1
        step["status"] = "RUNNING"
        run.active_step_in_flight = step_index
        db.commit()

        if simulate_failure or step["attempts"] > int(step.get("maxAttempts") or MAX_STEP_ATTEMPTS):
            step["status"] = "FAILED"
            step["error"] = (
                f"Retry limit ({step.get('maxAttempts', MAX_STEP_ATTEMPTS)}) exhausted."
                if step["attempts"] > int(step.get("maxAttempts") or MAX_STEP_ATTEMPTS)
                else f"Step execution failed during {step['actionType']}."
            )
            run.active_step_in_flight = None
            run.status = "FAILED"
            run.error_message = step["error"]
            return step

        act = step["actionType"]
        if step["highImpact"] or act in ("RUN_FIM_SCAN", "RESTART_AGENT") and step["type"] == "RESPONSE_ACTION":
            req_out = soar_engine.create_action_request(
                db=db,
                org_id=org_id,
                incident_id=run.incident_id,
                action_type=act if act in ("ISOLATE_ENDPOINT", "BLOCK_IP", "BLOCK_IP_FIREWALL", "REVOKE_USER_SESSION", "KILL_PROCESS", "RESTART_AGENT", "RUN_FIM_SCAN") else "RUN_FIM_SCAN",
                target_entity=run.target_entity,
                target_type="NETWORK" if "IP" in act else "ENDPOINT",
                analyst_name=actor,
                analyst_role=actor_role,
                playbook_id=run.playbook_id,
                playbook_version=run.playbook_version,
                idempotency_key=f"{run.id}:step:{step_index}",
            )
            step["soarActionId"] = req_out["id"]
            if step["highImpact"]:
                step["status"] = "REQUESTED"
                step["result"] = {"queuedActionId": req_out["id"], "awaitingApproval": True}
                run.active_step_in_flight = None
                run.status = "PAUSED"
                return step

        step["status"] = "VERIFIED" if step["type"] == "VERIFY_OUTCOME" else "COMPLETED"
        step["completedAt"] = _utc_iso()
        step["completedBy"] = actor
        step["error"] = None
        step["result"] = {
            "executedBy": actor,
            "targetEntity": run.target_entity,
            "note": manual_note or f"Completed {step['title']}",
        }
        run.active_step_in_flight = None
        return step

    def start_run(
        self,
        db: Session,
        org_id: str,
        *,
        playbook_id: str,
        incident_id: str,
        target_entity: str,
        mode: str,
        actor: str,
        actor_role: str,
        steps_override: Optional[List[Dict[str, Any]]] = None,
        pause_after_step: Optional[int] = None,
        simulate_failure_step: Optional[int] = None,
        simulate_in_flight_step: Optional[int] = None,
        simulate_ai_unavailable: bool = False,
    ) -> Dict[str, Any]:
        norm_mode = (mode or "MANUAL").strip().upper()
        if norm_mode not in VALID_MODES:
            raise ValueError(f"Unsupported SOAR mode '{mode}'. Use MANUAL, AI_ASSISTED, or AUTO_EXECUTE.")

        pb_name = playbook_id
        pb_ver = "1.0.0"
        raw_steps: Optional[List[Dict[str, Any]]] = steps_override
        pb = db.query(PlaybookModel).filter(PlaybookModel.id == playbook_id, PlaybookModel.org_id == org_id).first()
        pb_def = db.query(PlaybookDefinitionModel).filter(PlaybookDefinitionModel.id == playbook_id, PlaybookDefinitionModel.org_id == org_id).first()
        if pb_def:
            pb_name = pb_def.name
            pb_ver = pb_def.version
            if not raw_steps:
                raw_steps = json.loads(pb_def.nodes_json or "[]")
        elif pb:
            pb_name = pb.name
            if not raw_steps:
                raw_steps = json.loads(pb.steps_json or "[]")
        if not raw_steps:
            raw_steps = _default_steps(pb_name)

        steps = _normalize_steps(raw_steps)
        run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
        run = PlaybookRunModel(
            id=run_id,
            org_id=org_id,
            playbook_id=playbook_id,
            playbook_name=pb_name,
            playbook_version=pb_ver,
            incident_id=incident_id,
            target_entity=target_entity,
            mode=norm_mode,
            status="APPROVED" if norm_mode == "AUTO_EXECUTE" else "REQUESTED",
            current_step_index=0,
            owner_type="AUTOMATION" if norm_mode == "AUTO_EXECUTE" else "HUMAN",
            owner_actor="SOAR Automation Engine" if norm_mode == "AUTO_EXECUTE" else actor,
            ownership_history_json=json.dumps([{
                "ownerType": "AUTOMATION" if norm_mode == "AUTO_EXECUTE" else "HUMAN",
                "actor": "SOAR Automation Engine" if norm_mode == "AUTO_EXECUTE" else actor,
                "reason": f"Started run in {norm_mode} mode",
                "mode": norm_mode,
                "at": _utc_iso(),
            }]),
            steps_state_json=json.dumps(steps),
            started_by=actor,
        )
        db.add(run)
        db.commit()
        db.refresh(run)

        if norm_mode == "AI_ASSISTED" and steps:
            sugg = _build_ai_suggestion(db, org_id, run, steps[0], simulate_ai_unavailable=simulate_ai_unavailable)
            run.ai_suggestions_json = json.dumps({"0": sugg})
            run.status = "ACCEPTED"
            db.commit()
        elif norm_mode == "AUTO_EXECUTE":
            run.status = "RUNNING"
            for idx in range(len(steps)):
                if simulate_in_flight_step is not None and idx == simulate_in_flight_step:
                    steps[idx]["status"] = "RUNNING"
                    run.active_step_in_flight = idx
                    run.current_step_index = idx
                    run.status = "RUNNING"
                    break
                step_out = self._execute_single_step_internal(
                    db, org_id, run, steps, idx, "SOAR Automation Engine", actor_role,
                    simulate_failure=(simulate_failure_step == idx),
                )
                run.current_step_index = idx
                if step_out["status"] in ("FAILED", "REQUESTED", "PAUSED"):
                    break
                if pause_after_step is not None and idx >= pause_after_step:
                    run.status = "PAUSED"
                    break
            else:
                run.status = "VERIFIED" if steps and steps[-1]["status"] == "VERIFIED" else "COMPLETED"
                run.completed_at = datetime.datetime.now(datetime.timezone.utc)
            run.steps_state_json = json.dumps(steps)
            db.commit()

        db.refresh(run)
        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="SOAR_RUN_CREATED",
            entity_type="PLAYBOOK_RUN",
            entity_id=run_id,
            status="SUCCESS" if run.status != "FAILED" else "FAILED",
            org_id=org_id,
            metadata={"playbookId": playbook_id, "incidentId": incident_id, "mode": norm_mode, "runStatus": run.status},
        )
        return run.to_dict()

    def ask_ai(self, db: Session, org_id: str, run_id: str, actor: str, actor_role: str, step_index: Optional[int] = None, simulate_ai_unavailable: bool = False) -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        steps = json.loads(run.steps_state_json or "[]")
        idx = run.current_step_index if step_index is None else int(step_index)
        if idx < 0 or idx >= len(steps):
            raise ValueError("Invalid step index")
        sugg = _build_ai_suggestion(db, org_id, run, steps[idx], simulate_ai_unavailable=simulate_ai_unavailable)
        all_sugg = json.loads(run.ai_suggestions_json or "{}")
        all_sugg[str(idx)] = sugg
        run.ai_suggestions_json = json.dumps(all_sugg)
        db.commit()
        db.refresh(run)
        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="SOAR_RUN_ASK_AI",
            entity_type="PLAYBOOK_RUN",
            entity_id=run_id,
            status="SUCCESS",
            org_id=org_id,
            metadata={"stepIndex": idx, "aiAvailable": sugg["available"]},
        )
        return run.to_dict()

    def run_step(self, db: Session, org_id: str, run_id: str, step_index: int, actor: str, actor_role: str, manual_note: Optional[str] = None, simulate_failure: bool = False) -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        if run.status in ("STOPPED", "ROLLED_BACK"):
            raise ValueError(f"Run is halted ({run.status})")
        steps = json.loads(run.steps_state_json or "[]")
        if step_index < 0 or step_index >= len(steps):
            raise ValueError("Invalid step index")
        step_out = self._execute_single_step_internal(
            db, org_id, run, steps, step_index, actor, actor_role, simulate_failure=simulate_failure, manual_note=manual_note
        )
        run.current_step_index = step_index
        if all(s["status"] in ("COMPLETED", "VERIFIED", "SKIPPED") for s in steps):
            run.status = "VERIFIED" if steps and steps[-1]["status"] == "VERIFIED" else "COMPLETED"
            run.completed_at = datetime.datetime.now(datetime.timezone.utc)
        elif step_out["status"] == "FAILED":
            run.status = "PARTIALLY_COMPLETED" if any(s["status"] in ("COMPLETED", "VERIFIED") for s in steps) else "FAILED"
        elif run.status not in ("PAUSED", "MANUAL_TAKEOVER"):
            run.status = "ACCEPTED"
        run.steps_state_json = json.dumps(steps)
        db.commit()
        db.refresh(run)
        log_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="SOAR_STEP_EXECUTED",
            entity_type="PLAYBOOK_RUN",
            entity_id=run_id,
            status="FAILED" if step_out["status"] == "FAILED" else "SUCCESS",
            org_id=org_id,
            metadata={"stepIndex": step_index, "stepStatus": step_out["status"]},
        )
        return run.to_dict()

    def ai_decision(self, db: Session, org_id: str, run_id: str, step_index: int, decision: str, actor: str, actor_role: str, reason: str = "", edited_note: str = "") -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        dec = (decision or "").strip().lower()
        if dec not in ("accept", "reject", "edit", "skip"):
            raise ValueError("decision must be accept, reject, edit, or skip")
        all_sugg = json.loads(run.ai_suggestions_json or "{}")
        entry = all_sugg.get(str(step_index), {})
        entry["decision"] = dec.upper()
        entry["decidedBy"] = actor
        entry["decidedAt"] = _utc_iso()
        if edited_note:
            entry["editedNote"] = edited_note
        all_sugg[str(step_index)] = entry
        run.ai_suggestions_json = json.dumps(all_sugg)
        db.commit()
        if dec in ("accept", "edit"):
            return self.run_step(db, org_id, run_id, step_index, actor, actor_role, manual_note=edited_note or None)
        if dec == "skip":
            return self.skip_step(db, org_id, run_id, step_index, reason or "AI suggestion skipped by analyst", actor, actor_role)
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_AI_SUGGESTION_REJECTED",
            entity_type="PLAYBOOK_RUN", entity_id=run_id, status="REJECTED", org_id=org_id,
            metadata={"stepIndex": step_index, "reason": reason or "Analyst rejected AI recommendation"},
        )
        return run.to_dict()

    def skip_step(self, db: Session, org_id: str, run_id: str, step_index: int, reason: str, actor: str, actor_role: str) -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        if len((reason or "").strip()) < 3:
            raise ValueError("Skip reason must be at least 3 characters")
        steps = json.loads(run.steps_state_json or "[]")
        if step_index < 0 or step_index >= len(steps):
            raise ValueError("Invalid step index")
        steps[step_index]["status"] = "SKIPPED"
        steps[step_index]["skipReason"] = reason.strip()
        steps[step_index]["completedAt"] = _utc_iso()
        steps[step_index]["completedBy"] = actor
        run.current_step_index = step_index
        if all(s["status"] in ("COMPLETED", "VERIFIED", "SKIPPED") for s in steps):
            run.status = "COMPLETED"
            run.completed_at = datetime.datetime.now(datetime.timezone.utc)
        run.steps_state_json = json.dumps(steps)
        db.commit()
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_STEP_SKIPPED",
            entity_type="PLAYBOOK_RUN", entity_id=run_id, status="SUCCESS", org_id=org_id,
            metadata={"stepIndex": step_index, "reason": reason.strip()},
        )
        return run.to_dict()

    def retry_step(self, db: Session, org_id: str, run_id: str, step_index: int, actor: str, actor_role: str, simulate_failure: bool = False) -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        steps = json.loads(run.steps_state_json or "[]")
        if step_index < 0 or step_index >= len(steps):
            raise ValueError("Invalid step index")
        if steps[step_index]["status"] != "FAILED":
            raise ValueError("Only FAILED steps can be retried")
        steps[step_index]["status"] = "REQUESTED"
        run.status = "RUNNING"
        run.steps_state_json = json.dumps(steps)
        db.commit()
        return self.run_step(db, org_id, run_id, step_index, actor, actor_role, simulate_failure=simulate_failure)

    def pause_run(self, db: Session, org_id: str, run_id: str, actor: str, actor_role: str, reason: str = "Operator paused automation") -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        run.status = "PAUSED"
        db.commit()
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_RUN_PAUSED",
            entity_type="PLAYBOOK_RUN", entity_id=run_id, status="SUCCESS", org_id=org_id,
            metadata={"reason": reason, "currentStepIndex": run.current_step_index},
        )
        return run.to_dict()

    def take_manual_control(self, db: Session, org_id: str, run_id: str, actor: str, actor_role: str, reason: str = "Analyst took manual control") -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        steps = json.loads(run.steps_state_json or "[]")
        reconciled_step: Optional[int] = None
        if run.active_step_in_flight is not None:
            idx = int(run.active_step_in_flight)
            run.takeover_requested = True
            if 0 <= idx < len(steps) and steps[idx]["status"] == "RUNNING":
                steps[idx]["status"] = "COMPLETED"
                steps[idx]["completedAt"] = _utc_iso()
                steps[idx]["completedBy"] = "SOAR Automation Engine (reconciled before handoff)"
                steps[idx]["result"] = {"reconciledBeforeTakeover": True}
                reconciled_step = idx
            run.active_step_in_flight = None
        run.steps_state_json = json.dumps(steps)
        run.status = "MANUAL_TAKEOVER"
        self._append_ownership(run, "HUMAN", actor, reason, "MANUAL")
        db.commit()
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_MANUAL_TAKEOVER",
            entity_type="PLAYBOOK_RUN", entity_id=run_id, status="SUCCESS", org_id=org_id,
            metadata={"reason": reason, "reconciledInFlightStep": reconciled_step},
        )
        return run.to_dict()

    def investigate_manually(self, db: Session, org_id: str, run_id: str, note: str, actor: str, actor_role: str) -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        notes = json.loads(run.manual_notes_json or "[]")
        notes.append({"actor": actor, "note": note.strip() or "Analyst manual investigation opened", "at": _utc_iso()})
        run.manual_notes_json = json.dumps(notes)
        if run.owner_type != "HUMAN":
            self._append_ownership(run, "HUMAN", actor, "Investigate Manually", "MANUAL")
        if run.status not in ("COMPLETED", "VERIFIED", "ROLLED_BACK", "STOPPED"):
            run.status = "MANUAL_TAKEOVER"
        db.commit()
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_INVESTIGATE_MANUALLY",
            entity_type="PLAYBOOK_RUN", entity_id=run_id, status="SUCCESS", org_id=org_id,
            metadata={"reason": note[:200]},
        )
        return run.to_dict()

    def resume_or_automate_remaining(self, db: Session, org_id: str, run_id: str, actor: str, actor_role: str, reason: str = "Resumed remaining eligible automation") -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        if run.status in ("STOPPED", "ROLLED_BACK"):
            raise ValueError(f"Cannot resume halted run ({run.status})")
        steps = json.loads(run.steps_state_json or "[]")
        self._append_ownership(run, "AUTOMATION", f"SOAR Automation Engine (resumed by {actor})", reason, "AUTO_EXECUTE")
        run.takeover_requested = False
        run.status = "RUNNING"
        executed_now = 0
        for idx, step in enumerate(steps):
            if step["status"] in ("COMPLETED", "VERIFIED", "SKIPPED", "ROLLED_BACK"):
                continue
            step_out = self._execute_single_step_internal(db, org_id, run, steps, idx, "SOAR Automation Engine", actor_role)
            run.current_step_index = idx
            executed_now += 1
            if step_out["status"] in ("FAILED", "REQUESTED", "PAUSED"):
                break
        if all(s["status"] in ("COMPLETED", "VERIFIED", "SKIPPED") for s in steps):
            run.status = "VERIFIED" if steps and steps[-1]["status"] == "VERIFIED" else "COMPLETED"
            run.completed_at = datetime.datetime.now(datetime.timezone.utc)
        run.steps_state_json = json.dumps(steps)
        db.commit()
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_RUN_RESUMED",
            entity_type="PLAYBOOK_RUN", entity_id=run_id, status="SUCCESS", org_id=org_id,
            metadata={"reason": reason, "stepsAdvanced": executed_now, "finalStatus": run.status},
        )
        return run.to_dict()

    def rollback_run(self, db: Session, org_id: str, run_id: str, actor: str, actor_role: str, simulate_compensation_failure: bool = False) -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        steps = json.loads(run.steps_state_json or "[]")
        had_partial = False
        for step in reversed(steps):
            if step["status"] in ("COMPLETED", "VERIFIED"):
                if not step.get("reversible", True):
                    step["compensationStatus"] = "IRREVERSIBLE_NOT_REVERSED"
                    had_partial = True
                elif simulate_compensation_failure:
                    step["compensationStatus"] = "COMPENSATION_FAILED"
                    had_partial = True
                else:
                    step["status"] = "ROLLED_BACK"
                    step["compensationStatus"] = "ROLLED_BACK"
                    if step.get("soarActionId"):
                        soar_engine.rollback_action(step["soarActionId"], actor, actor_role)
        run.status = "PARTIALLY_COMPLETED" if had_partial else "ROLLED_BACK"
        run.steps_state_json = json.dumps(steps)
        db.commit()
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_RUN_ROLLED_BACK",
            entity_type="PLAYBOOK_RUN", entity_id=run_id,
            status="FAILED" if had_partial else "SUCCESS",
            org_id=org_id,
            metadata={"runStatus": run.status, "hadUnreversedSteps": had_partial},
        )
        return run.to_dict()

    def stop_run(self, db: Session, org_id: str, run_id: str, reason: str, actor: str, actor_role: str) -> Optional[Dict[str, Any]]:
        run = self._get_run(db, org_id, run_id)
        if not run:
            return None
        steps = json.loads(run.steps_state_json or "[]")
        if run.active_step_in_flight is not None:
            idx = int(run.active_step_in_flight)
            if 0 <= idx < len(steps) and steps[idx]["status"] == "RUNNING":
                steps[idx]["status"] = "FAILED"
                steps[idx]["error"] = f"Stopped by {actor}: {reason}"
            run.active_step_in_flight = None
        has_done = any(s["status"] in ("COMPLETED", "VERIFIED") for s in steps)
        run.status = "PARTIALLY_COMPLETED" if has_done else "STOPPED"
        run.error_message = reason
        run.steps_state_json = json.dumps(steps)
        db.commit()
        db.refresh(run)
        log_audit_event(
            db, actor=actor, actor_role=actor_role, action="SOAR_RUN_STOPPED",
            entity_type="PLAYBOOK_RUN", entity_id=run_id, status="SUCCESS", org_id=org_id,
            metadata={"reason": reason, "runStatus": run.status},
        )
        return run.to_dict()


playbook_orchestrator = PlaybookRunOrchestrator()
