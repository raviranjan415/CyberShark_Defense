"""
CyberShark Defense AI — Advanced Evidence & Attack Graph Service
Builds dynamic investigation graphs from real PostgreSQL Incidents/Evidence/Assets plus
live telemetry alerts, CVEs, FIM records, and Syscollector endpoint context.
Enforces evidence-grounded relationships, ready-to-run CSQL pivot queries, chronological
kill-chain timeline events, neighbor expansion, and explicit offline diagnostics.
"""

import datetime
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database.models import (
    AlertModel,
    AssetModel,
    EvidenceGraphEdgeModel,
    EvidenceGraphNodeModel,
    EvidenceModel,
    ForwarderModel,
    GraphAnnotationModel,
    IncidentModel,
)
from backend.engine.event_store import event_store
from backend.infrastructure.opensearch import opensearch_service
from backend.infrastructure.wazuh_client import wazuh_client
from backend.inventory.base import sanitize_engine_brand
from backend.inventory.registry import inventory_registry

ENTITY_TYPES = [
    "Organization",
    "User",
    "Account",
    "Endpoint",
    "Server",
    "Process",
    "File",
    "Hash",
    "IP",
    "Domain",
    "URL",
    "NetworkConnection",
    "AuthenticationSession",
    "Event",
    "Alert",
    "Incident",
    "Vulnerability",
    "ThreatIndicator",
    "ForensicEvidence",
    "ForensicJob",
    "ResponseAction",
    "ATTACKTechnique",
    "DetectionRule",
    # Canonical Stage 4A lowercase entity types
    "host",
    "user",
    "src_ip",
    "dst_ip",
    "process",
    "file",
    "cve",
    "mitre",
    "incident",
    "evidence",
]

_CANONICAL_TYPE_ALIAS = {
    "host": "host",
    "endpoint": "host",
    "server": "host",
    "user": "user",
    "account": "user",
    "src_ip": "src_ip",
    "ip": "src_ip",
    "dst_ip": "dst_ip",
    "process": "process",
    "file": "file",
    "cve": "cve",
    "vulnerability": "cve",
    "mitre": "mitre",
    "attacktechnique": "mitre",
    "incident": "incident",
    "forensicevidence": "evidence",
    "evidence": "evidence",
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _escape_csql_val(value: Any) -> str:
    return str(value or "").replace('"', '\\"').strip()


def build_csql_pivot_query(entity_type: str, entity_value: Any, host_hint: Optional[str] = None) -> str:
    """Build a valid Stage 3A CSQL search query for pivoting from a graph node."""
    val = _escape_csql_val(entity_value)
    norm = _CANONICAL_TYPE_ALIAS.get((entity_type or "").lower(), (entity_type or "").lower())
    if not val:
        return 'search severity="high" | sort -timestamp | head 50'
    if norm == "host":
        return f'search host="{val}" | sort -timestamp | head 50'
    if norm == "user":
        return f'search user="{val}" | sort -timestamp | head 50'
    if norm == "src_ip":
        return f'search src_ip="{val}" | sort -timestamp | head 50'
    if norm == "dst_ip":
        return f'search dst_ip="{val}" | sort -timestamp | head 50'
    if norm == "process":
        return f'search process="{val}" | sort -timestamp | head 50'
    if norm == "file":
        return f'search file="{val}" | sort -timestamp | head 50'
    if norm == "mitre":
        return f'search mitre="{val}" | sort -timestamp | head 50'
    if norm == "cve":
        if host_hint:
            return f'search host="{_escape_csql_val(host_hint)}" | sort -timestamp | head 50'
        return f'search severity="critical" OR severity="high" | sort -timestamp | head 50'
    if norm in ("incident", "evidence"):
        return f'search "{val}" | sort -timestamp | head 50'
    return f'search "{val}" | sort -timestamp | head 50'


def _severity_from_alert(hit: Dict[str, Any]) -> str:
    if hit.get("severity"):
        return str(hit["severity"]).lower()
    rule = hit.get("rule") if isinstance(hit.get("rule"), dict) else {}
    lvl = int(rule.get("level") or hit.get("rule_level") or 0)
    if lvl >= 12:
        return "critical"
    if lvl >= 8:
        return "high"
    if lvl >= 4:
        return "medium"
    return "low"


def _resolve_agent_id_for_host(db: Session, org_id: str, identifier: str) -> Optional[str]:
    clean = (identifier or "").strip()
    if not clean:
        return None
    if clean.isdigit():
        return clean
    fwd = (
        db.query(ForwarderModel)
        .filter(
            ForwarderModel.org_id == org_id,
            (ForwarderModel.id == clean)
            | (ForwarderModel.hostname == clean)
            | (ForwarderModel.assigned_asset_id == clean),
        )
        .first()
    )
    if fwd and fwd.id:
        return fwd.id
    asset = (
        db.query(AssetModel)
        .filter(
            AssetModel.org_id == org_id,
            (AssetModel.id == clean) | (AssetModel.hostname == clean) | (AssetModel.ip == clean),
        )
        .first()
    )
    if asset:
        fwd2 = (
            db.query(ForwarderModel)
            .filter(
                ForwarderModel.org_id == org_id,
                (ForwarderModel.assigned_asset_id == asset.id) | (ForwarderModel.hostname == asset.hostname),
            )
            .first()
        )
        if fwd2:
            return fwd2.id
        if asset.id.isdigit():
            return asset.id
    return clean if len(clean) <= 16 and clean.isdigit() else None


class _DynamicGraphAccumulator:
    """In-memory deduplicated graph collector supporting typed nodes, edges, and kill-chain timeline."""

    def __init__(self):
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self.timeline: List[Dict[str, Any]] = []

    def add_node(
        self,
        node_id: str,
        node_type: str,
        label: str,
        entity_key: Optional[str] = None,
        risk_score: float = 50.0,
        trust_score: float = 95.0,
        severity: str = "medium",
        metadata: Optional[Dict[str, Any]] = None,
        csql_pivot_query: Optional[str] = None,
        host_hint: Optional[str] = None,
        epistemic_type: str = "CONFIRMED_OBSERVATION",
    ) -> Dict[str, Any]:
        safe_label = sanitize_engine_brand(label)
        safe_key = entity_key if entity_key is not None else node_id
        pivot = csql_pivot_query or build_csql_pivot_query(node_type, safe_key, host_hint=host_hint)
        existing = self.nodes.get(node_id)
        if existing:
            existing["riskScore"] = max(float(existing.get("riskScore", 0)), float(risk_score))
            if _SEVERITY_RANK.get(severity.lower(), 0) > _SEVERITY_RANK.get(str(existing.get("severity", "info")).lower(), 0):
                existing["severity"] = severity.lower()
            if metadata:
                merged_meta = dict(existing.get("metadata") or {})
                merged_meta.update(metadata)
                existing["metadata"] = merged_meta
            return existing

        node_obj = {
            "id": node_id,
            "label": safe_label,
            "type": node_type,
            "entityType": node_type,
            "entityKey": str(safe_key),
            "riskScore": float(risk_score),
            "trustScore": float(trust_score),
            "severity": severity.lower(),
            "epistemicType": epistemic_type,
            "csql_pivot_query": pivot,
            "metadata": metadata or {},
        }
        self.nodes[node_id] = node_obj
        return node_obj

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        relationship: str,
        evidence_reference: str,
        confidence: float = 92.0,
        timestamp: Optional[str] = None,
        description: Optional[str] = None,
        severity: str = "medium",
        epistemic_type: str = "CONFIRMED_OBSERVATION",
    ) -> None:
        if not evidence_reference or source_id not in self.nodes or target_id not in self.nodes:
            return
        key = (source_id, target_id, relationship)
        if key not in self.edges:
            edge_id = f"EDGE-{uuid.uuid5(uuid.NAMESPACE_OID, f'{source_id}:{target_id}:{relationship}').hex[:8].upper()}"
            ts = timestamp or datetime.datetime.now(datetime.timezone.utc).isoformat()
            edge_obj = {
                "id": edge_id,
                "source": source_id,
                "target": target_id,
                "sourceNodeId": source_id,
                "targetNodeId": target_id,
                "relationship": relationship,
                "relationshipType": relationship,
                "evidenceReference": evidence_reference,
                "supportingEvidenceIds": [evidence_reference],
                "epistemicType": epistemic_type,
                "confidence": float(confidence),
                "provenance": "CyberShark Defense Correlation Engine",
                "timestamp": ts,
            }
            self.edges[key] = edge_obj
            self.timeline.append({
                "timestamp": ts,
                "source": source_id,
                "target": target_id,
                "sourceLabel": self.nodes[source_id]["label"],
                "targetLabel": self.nodes[target_id]["label"],
                "relationship": relationship,
                "description": sanitize_engine_brand(
                    description or f"{self.nodes[source_id]['label']} --[{relationship}]--> {self.nodes[target_id]['label']}"
                ),
                "severity": severity.lower(),
                "evidenceId": evidence_reference,
                "csql_pivot_query": self.nodes[target_id]["csql_pivot_query"],
            })
        else:
            refs = self.edges[key]["supportingEvidenceIds"]
            if evidence_reference not in refs:
                refs.append(evidence_reference)


class EvidenceGraphService:
    @staticmethod
    def get_or_create_node(
        db: Session,
        org_id: str,
        entity_type: str,
        entity_key: str,
        label: str,
        risk_score: float = 0.0,
        trust_score: float = 90.0,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EvidenceGraphNodeModel:
        norm_type = next((t for t in ENTITY_TYPES if t.upper() == entity_type.upper()), None)
        if not norm_type:
            raise ValueError(f"Entity type '{entity_type}' not in recognized graph entities: {ENTITY_TYPES}")
        entity_type = norm_type

        node = db.query(EvidenceGraphNodeModel).filter(
            EvidenceGraphNodeModel.org_id == org_id,
            EvidenceGraphNodeModel.entity_type == entity_type,
            EvidenceGraphNodeModel.entity_key == entity_key,
        ).first()

        safe_label = sanitize_engine_brand(label)
        enriched_meta = dict(metadata or {})
        enriched_meta.setdefault("csql_pivot_query", build_csql_pivot_query(entity_type, entity_key))

        if not node:
            node_id = f"NODE-{uuid.uuid4().hex[:8].upper()}"
            node = EvidenceGraphNodeModel(
                id=node_id,
                org_id=org_id,
                entity_type=entity_type,
                entity_key=entity_key,
                label=safe_label,
                risk_score=risk_score,
                trust_score=trust_score,
                metadata_json=json.dumps(enriched_meta),
                created_at=datetime.datetime.now(datetime.timezone.utc),
            )
            db.add(node)
            db.commit()
            db.refresh(node)
        return node

    @staticmethod
    def add_relationship(
        db: Session,
        org_id: str,
        source_node_id: str,
        target_node_id: str,
        relationship_type: str,
        evidence_reference: str,
        confidence: float = 95.0,
        provenance: str = "CyberShark Ingestion Pipeline",
    ) -> EvidenceGraphEdgeModel:
        """
        Adds a strictly evidence-grounded edge between two nodes.
        Requires evidence_reference to prove relationship existence.
        """
        if not evidence_reference:
            raise ValueError("Evidence reference is mandatory. Arbitrary graph edges are prohibited.")

        edge = db.query(EvidenceGraphEdgeModel).filter(
            EvidenceGraphEdgeModel.org_id == org_id,
            EvidenceGraphEdgeModel.source_node_id == source_node_id,
            EvidenceGraphEdgeModel.target_node_id == target_node_id,
            EvidenceGraphEdgeModel.relationship_type == relationship_type,
        ).first()

        now = datetime.datetime.now(datetime.timezone.utc)
        if not edge:
            edge_id = f"EDGE-{uuid.uuid4().hex[:8].upper()}"
            edge = EvidenceGraphEdgeModel(
                id=edge_id,
                org_id=org_id,
                source_node_id=source_node_id,
                target_node_id=target_node_id,
                relationship_type=relationship_type,
                evidence_reference=evidence_reference,
                confidence=confidence,
                provenance=sanitize_engine_brand(provenance),
                timestamp=now,
                created_at=now,
            )
            db.add(edge)
            db.commit()
            db.refresh(edge)
        return edge

    @staticmethod
    def build_case_graph(
        db: Session,
        org_id: str,
        case_id: str,
        min_confidence: float = 0.0,
    ) -> Dict[str, Any]:
        """Preserves synchronous DB-only graph synthesis for backwards-compatible callers."""
        incident = db.query(IncidentModel).filter(
            IncidentModel.id == case_id,
            IncidentModel.org_id == org_id,
        ).first()
        if not incident:
            return {"nodes": [], "edges": [], "links": [], "timeline": [], "summary": "Case not found"}

        acc = _DynamicGraphAccumulator()
        EvidenceGraphService._ingest_db_incident_context(db, org_id, incident, acc, min_severity_rank=0)

        # Include persisted explicit graph nodes & edges created via POST /dfir/graph/nodes|edges
        persisted_nodes = db.query(EvidenceGraphNodeModel).filter(EvidenceGraphNodeModel.org_id == org_id).all()
        for pn in persisted_nodes:
            pmeta = json.loads(pn.metadata_json or "{}") if pn.metadata_json else {}
            acc.add_node(
                node_id=pn.id,
                node_type=pn.entity_type,
                label=pn.label,
                entity_key=pn.entity_key,
                risk_score=pn.risk_score or 50.0,
                trust_score=pn.trust_score or 90.0,
                metadata=pmeta,
                csql_pivot_query=pmeta.get("csql_pivot_query"),
            )

        persisted_edges = db.query(EvidenceGraphEdgeModel).filter(
            EvidenceGraphEdgeModel.org_id == org_id,
            EvidenceGraphEdgeModel.confidence >= min_confidence,
        ).all()
        for pe in persisted_edges:
            if pe.source_node_id in acc.nodes and pe.target_node_id in acc.nodes:
                acc.add_edge(
                    source_id=pe.source_node_id,
                    target_id=pe.target_node_id,
                    relationship=pe.relationship_type,
                    evidence_reference=pe.evidence_reference or f"EVD-{case_id}",
                    confidence=pe.confidence or 95.0,
                    timestamp=pe.timestamp.isoformat() if pe.timestamp else None,
                )

        edges_list = [e for e in acc.edges.values() if e["confidence"] >= min_confidence]
        nodes_list = list(acc.nodes.values())
        timeline = sorted(acc.timeline, key=lambda x: x.get("timestamp") or "")
        return {
            "caseId": case_id,
            "nodeCount": len(nodes_list),
            "edgeCount": len(edges_list),
            "nodes": nodes_list,
            "edges": edges_list,
            "links": edges_list,
            "timeline": timeline,
            "entityTypesRepresented": sorted({n["type"] for n in nodes_list}),
        }

    @staticmethod
    def _ingest_db_incident_context(
        db: Session,
        org_id: str,
        incident: IncidentModel,
        acc: _DynamicGraphAccumulator,
        min_severity_rank: int = 0,
    ) -> List[str]:
        """Populate PostgreSQL incident, evidence, assets, attacker IPs, MITRE & linked events."""
        inc_sev = (incident.severity or "medium").lower()
        inc_ts = incident.created_at.isoformat() if incident.created_at else datetime.datetime.now(datetime.timezone.utc).isoformat()
        affected_names = json.loads(incident.affected_asset_names or "[]")
        affected_ids = json.loads(incident.affected_asset_ids or "[]")
        attacker_ips = json.loads(incident.attacker_ips or "[]")
        mitre_list = json.loads(incident.mitre_techniques or "[]")
        raw_ev_ids = json.loads(incident.evidence_ids or "[]")

        first_host_pivot = affected_names[0] if affected_names else (affected_ids[0] if affected_ids else None)
        inc_pivot = (
            build_csql_pivot_query("host", first_host_pivot)
            if first_host_pivot
            else (build_csql_pivot_query("src_ip", attacker_ips[0]) if attacker_ips else build_csql_pivot_query("incident", incident.id))
        )

        acc.add_node(
            node_id=incident.id,
            node_type="incident",
            label=sanitize_engine_brand(incident.title[:60]),
            entity_key=incident.id,
            risk_score=90.0 if inc_sev == "critical" else (75.0 if inc_sev == "high" else 50.0),
            trust_score=95.0,
            severity=inc_sev,
            metadata={
                "status": incident.status,
                "lifecyclePhase": incident.lifecycle_phase,
                "assignedAnalyst": incident.assigned_analyst,
            },
            csql_pivot_query=inc_pivot,
        )

        evidence_items = (
            db.query(EvidenceModel)
            .filter(EvidenceModel.org_id == org_id, EvidenceModel.associated_incidents.contains(incident.id))
            .all()
        )
        primary_ev_ref = evidence_items[0].id if evidence_items else (str(raw_ev_ids[0]) if raw_ev_ids else incident.id)

        for ev in evidence_items:
            ev_sev = "critical" if ev.trust_score < 70 or ev.integrity_status == "COMPROMISED" else "info"
            acc.add_node(
                node_id=ev.id,
                node_type="evidence",
                label=f"{ev.id} ({ev.source_type})",
                entity_key=ev.id,
                risk_score=20.0,
                trust_score=float(ev.trust_score or 95.0),
                severity=ev_sev,
                metadata={"sha256": ev.content_hash_sha256, "sourceIdentity": ev.source_identity},
                csql_pivot_query=f'search "{_escape_csql_val(ev.source_identity)}" | head 50',
            )
            acc.add_edge(
                ev.id,
                incident.id,
                "linked_evidence",
                evidence_reference=ev.id,
                confidence=99.0,
                timestamp=ev.timestamp.isoformat() if ev.timestamp else inc_ts,
                description=f"Forensic evidence {ev.id} verifies incident {incident.id}",
                severity=inc_sev,
            )

        resolved_agent_ids: List[str] = []
        seen_hosts = set()
        for target in affected_ids + affected_names:
            asset = (
                db.query(AssetModel)
                .filter(AssetModel.org_id == org_id, (AssetModel.id == target) | (AssetModel.hostname == target))
                .first()
            )
            if asset:
                seen_hosts.add(asset.hostname)
                acc.add_node(
                    node_id=asset.id,
                    node_type="host",
                    label=f"{asset.hostname} ({asset.ip})",
                    entity_key=asset.hostname,
                    risk_score=float(asset.risk_score or 50),
                    trust_score=float(asset.evidence_trust_score or 95),
                    severity="critical" if (asset.risk_score or 0) >= 80 else ("high" if (asset.risk_score or 0) >= 60 else "medium"),
                    metadata={"assetId": asset.id, "hostname": asset.hostname, "ip": asset.ip, "os": asset.os},
                )
                acc.add_edge(
                    incident.id,
                    asset.id,
                    "AFFECTS_ASSET",
                    evidence_reference=primary_ev_ref,
                    confidence=95.0,
                    timestamp=inc_ts,
                    description=f"Incident {incident.id} affects host {asset.hostname}",
                    severity=inc_sev,
                )
                aid = _resolve_agent_id_for_host(db, org_id, asset.id)
                if aid and aid not in resolved_agent_ids:
                    resolved_agent_ids.append(aid)
            elif target and target not in seen_hosts:
                seen_hosts.add(target)
                host_node_id = f"host:{target}"
                acc.add_node(
                    node_id=host_node_id,
                    node_type="host",
                    label=target,
                    entity_key=target,
                    risk_score=70.0,
                    severity=inc_sev,
                )
                acc.add_edge(
                    incident.id,
                    host_node_id,
                    "triggered",
                    evidence_reference=primary_ev_ref,
                    confidence=90.0,
                    timestamp=inc_ts,
                )
                aid = _resolve_agent_id_for_host(db, org_id, target)
                if aid and aid not in resolved_agent_ids:
                    resolved_agent_ids.append(aid)

        for ip in attacker_ips:
            if not ip:
                continue
            ip_nid = f"src_ip:{ip}"
            acc.add_node(
                node_id=ip_nid,
                node_type="src_ip",
                label=ip,
                entity_key=ip,
                risk_score=90.0,
                severity="high",
            )
            acc.add_edge(
                ip_nid,
                incident.id,
                "triggered",
                evidence_reference=primary_ev_ref,
                confidence=92.0,
                timestamp=inc_ts,
                description=f"Source IP {ip} triggered incident {incident.id}",
                severity=inc_sev,
            )

        for tech in mitre_list:
            if not tech:
                continue
            mitre_nid = f"mitre:{tech}"
            acc.add_node(
                node_id=mitre_nid,
                node_type="mitre",
                label=tech,
                entity_key=tech,
                risk_score=80.0,
                severity=inc_sev,
            )
            acc.add_edge(
                incident.id,
                mitre_nid,
                "triggered",
                evidence_reference=primary_ev_ref,
                confidence=90.0,
                timestamp=inc_ts,
                description=f"Incident {incident.id} mapped to ATT&CK {tech}",
                severity=inc_sev,
            )

        # Correlate linked local EventStore raw events by event_id
        for eid in raw_ev_ids[:50]:
            ev_rec = event_store.get_event_by_id(str(eid))
            if not ev_rec or (ev_rec.get("orgId") or ev_rec.get("org_id")) != org_id:
                continue
            if _SEVERITY_RANK.get(str(ev_rec.get("severity") or "medium").lower(), 1) < min_severity_rank:
                continue
            EvidenceGraphService._ingest_event_hit(ev_rec, acc, default_incident_id=incident.id)

        return resolved_agent_ids

    @staticmethod
    def _ingest_event_hit(
        hit: Dict[str, Any],
        acc: _DynamicGraphAccumulator,
        default_incident_id: Optional[str] = None,
    ) -> Optional[str]:
        """Extract host, user, src_ip, dst_ip, process, file, and mitre nodes from one alert/event hit."""
        data = hit.get("data") if isinstance(hit.get("data"), dict) else {}
        win_ev = ((data.get("win") or {}).get("eventdata") or {}) if isinstance(data.get("win"), dict) else {}
        syscheck = hit.get("syscheck") if isinstance(hit.get("syscheck"), dict) else {}
        rule = hit.get("rule") if isinstance(hit.get("rule"), dict) else {}
        agent = hit.get("agent") if isinstance(hit.get("agent"), dict) else {}

        sev = _severity_from_alert(hit)
        ts = str(hit.get("timestamp") or hit.get("@timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat())
        ev_ref = str(hit.get("event_id") or hit.get("id") or f"EVT-{uuid.uuid4().hex[:6].upper()}")

        hostname = hit.get("host") or hit.get("hostname") or agent.get("name")
        host_ip = hit.get("host_ip") or agent.get("ip")
        agent_id = hit.get("agent_id") or agent.get("id")
        user_name = hit.get("user") or data.get("dstuser") or data.get("srcuser") or win_ev.get("targetUserName")
        src_ip = hit.get("src_ip") or hit.get("source_ip") or hit.get("sourceIp") or data.get("srcip")
        dst_ip = hit.get("dst_ip") or hit.get("destination_ip") or hit.get("destinationIp") or data.get("dstip")
        process_name = hit.get("process_name") or hit.get("processName") or hit.get("process") or win_ev.get("image")
        file_path = hit.get("file_path") or hit.get("file") or syscheck.get("path")
        rule_desc = sanitize_engine_brand(hit.get("ruleName") or hit.get("eventType") or hit.get("event_type") or rule.get("description") or "Security Event")

        mitre_ids = hit.get("mitre") or ((rule.get("mitre") or {}).get("id") if isinstance(rule.get("mitre"), dict) else None)
        if isinstance(mitre_ids, str):
            mitre_list = [mitre_ids]
        elif isinstance(mitre_ids, list):
            mitre_list = [str(m) for m in mitre_ids if m]
        else:
            mitre_list = []

        host_nid = None
        if hostname:
            host_nid = f"host:{hostname}"
            acc.add_node(
                node_id=host_nid,
                node_type="host",
                label=f"{hostname} ({host_ip})" if host_ip else str(hostname),
                entity_key=str(hostname),
                risk_score=85.0 if sev == "critical" else (70.0 if sev == "high" else 45.0),
                severity=sev,
                metadata={"agentId": agent_id, "hostIp": host_ip},
            )
            if default_incident_id:
                acc.add_edge(
                    default_incident_id,
                    host_nid,
                    "triggered",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"{rule_desc} observed on {hostname}",
                    severity=sev,
                )

        user_nid = None
        if user_name:
            user_nid = f"user:{user_name}"
            acc.add_node(
                node_id=user_nid,
                node_type="user",
                label=str(user_name),
                entity_key=str(user_name),
                risk_score=70.0 if sev in ("critical", "high") else 40.0,
                severity=sev,
            )
            if host_nid:
                acc.add_edge(
                    user_nid,
                    host_nid,
                    "authenticated_from",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"User {user_name} active on host {hostname}",
                    severity=sev,
                )

        if src_ip:
            src_nid = f"src_ip:{src_ip}"
            acc.add_node(
                node_id=src_nid,
                node_type="src_ip",
                label=str(src_ip),
                entity_key=str(src_ip),
                risk_score=85.0 if sev in ("critical", "high") else 50.0,
                severity=sev,
            )
            if user_nid:
                acc.add_edge(
                    user_nid,
                    src_nid,
                    "authenticated_from",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"User {user_name} authenticated from {src_ip}",
                    severity=sev,
                )
            elif host_nid:
                acc.add_edge(
                    host_nid,
                    src_nid,
                    "authenticated_from",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"Connection on {hostname} originated from {src_ip}",
                    severity=sev,
                )

        if dst_ip:
            dst_nid = f"dst_ip:{dst_ip}"
            acc.add_node(
                node_id=dst_nid,
                node_type="dst_ip",
                label=str(dst_ip),
                entity_key=str(dst_ip),
                risk_score=75.0 if sev in ("critical", "high") else 40.0,
                severity=sev,
            )
            if host_nid:
                acc.add_edge(
                    host_nid,
                    dst_nid,
                    "triggered",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"{hostname} communicated with destination {dst_ip}",
                    severity=sev,
                )

        proc_nid = None
        if process_name:
            proc_nid = f"process:{process_name}"
            acc.add_node(
                node_id=proc_nid,
                node_type="process",
                label=str(process_name),
                entity_key=str(process_name),
                risk_score=80.0 if sev in ("critical", "high") else 50.0,
                severity=sev,
            )
            if host_nid:
                acc.add_edge(
                    host_nid,
                    proc_nid,
                    "executed",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"Host {hostname} executed process {process_name}",
                    severity=sev,
                )
            elif user_nid:
                acc.add_edge(
                    user_nid,
                    proc_nid,
                    "executed",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"User {user_name} executed process {process_name}",
                    severity=sev,
                )

        if file_path:
            file_nid = f"file:{file_path}"
            acc.add_node(
                node_id=file_nid,
                node_type="file",
                label=str(file_path),
                entity_key=str(file_path),
                risk_score=75.0 if sev in ("critical", "high") else 45.0,
                severity=sev,
                metadata={"sha256": hit.get("hash_sha256") or syscheck.get("sha256_after")},
            )
            if proc_nid:
                acc.add_edge(
                    proc_nid,
                    file_nid,
                    "modified_file",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"Process {process_name} modified {file_path}",
                    severity=sev,
                )
            elif host_nid:
                acc.add_edge(
                    host_nid,
                    file_nid,
                    "modified_file",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"File {file_path} modified on {hostname}",
                    severity=sev,
                )

        for tech in mitre_list:
            mitre_nid = f"mitre:{tech}"
            acc.add_node(
                node_id=mitre_nid,
                node_type="mitre",
                label=tech,
                entity_key=tech,
                risk_score=80.0,
                severity=sev,
            )
            src_anchor = proc_nid or host_nid or default_incident_id
            if src_anchor:
                acc.add_edge(
                    src_anchor,
                    mitre_nid,
                    "triggered",
                    evidence_reference=ev_ref,
                    timestamp=ts,
                    description=f"{rule_desc} triggered MITRE ATT&CK {tech}",
                    severity=sev,
                )

        return str(agent_id) if agent_id else None

    @staticmethod
    async def build_attack_graph(
        db: Session,
        org_id: str,
        case_id: Optional[str] = None,
        severity: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        min_confidence: float = 0.0,
        include_live: bool = True,
        max_nodes: int = 150,
        max_edges: int = 300,
        max_depth: int = 3,
    ) -> Dict[str, Any]:
        """
        Synthesize real attack/investigation graph across PostgreSQL Incidents/Evidence/Assets,
        OpenSearch engine alerts & vulnerabilities, FIM files, and Syscollector asset context.
        Enforces bounded graph size/depth (O(V + E)) and tags epistemic categories cleanly.
        """
        t0 = time.perf_counter()
        min_rank = _SEVERITY_RANK.get((severity or "").lower(), 0)
        acc = _DynamicGraphAccumulator()
        candidate_agents: List[Tuple[str, str]] = []  # (agent_id, host_node_id)

        incidents_q = db.query(IncidentModel).filter(IncidentModel.org_id == org_id)
        if case_id:
            incidents_q = incidents_q.filter(IncidentModel.id == case_id)
        incidents = incidents_q.order_by(IncidentModel.created_at.desc()).limit(25).all()

        for inc in incidents:
            if _SEVERITY_RANK.get((inc.severity or "medium").lower(), 0) < min_rank:
                continue
            resolved_aids = EvidenceGraphService._ingest_db_incident_context(db, org_id, inc, acc, min_severity_rank=min_rank)
            for aid in resolved_aids:
                host_nid = next(
                    (nid for nid, n in acc.nodes.items() if n["type"] == "host" and (n["id"] == aid or n["entityKey"] == aid or (n["metadata"] or {}).get("agentId") == aid)),
                    f"host:{aid}",
                )
                candidate_agents.append((aid, host_nid))

        if not case_id:
            for a in db.query(AssetModel).filter(AssetModel.org_id == org_id).all():
                a_sev = "high" if (a.risk_score or 0) >= 70 else ("medium" if (a.risk_score or 0) >= 40 else "low")
                if _SEVERITY_RANK.get(a_sev, 0) < min_rank:
                    continue
                acc.add_node(
                    node_id=a.id,
                    node_type="host",
                    label=a.hostname,
                    entity_key=a.hostname,
                    risk_score=float(a.risk_score or 0),
                    trust_score=float(a.evidence_trust_score or 100),
                    severity=a_sev,
                    metadata={"assetId": a.id, "ip": a.ip, "os": a.os},
                )
                aid = _resolve_agent_id_for_host(db, org_id, a.id)
                if aid:
                    candidate_agents.append((aid, a.id))

            for ev in db.query(EvidenceModel).filter(EvidenceModel.org_id == org_id).all():
                ev_sev = "critical" if ev.trust_score < 70 or ev.integrity_status == "COMPROMISED" else "info"
                acc.add_node(
                    node_id=ev.id,
                    node_type="evidence",
                    label=ev.id,
                    entity_key=ev.id,
                    trust_score=float(ev.trust_score or 95.0),
                    severity=ev_sev,
                    metadata={"sourceType": ev.source_type, "sha256": ev.content_hash_sha256},
                )
                for inc_id in json.loads(ev.associated_incidents or "[]"):
                    if inc_id in acc.nodes:
                        acc.add_edge(
                            ev.id,
                            inc_id,
                            "linked_evidence",
                            evidence_reference=ev.id,
                            confidence=98.0,
                            timestamp=ev.timestamp.isoformat() if ev.timestamp else None,
                        )

        # Include persisted explicit graph nodes & edges
        for pn in db.query(EvidenceGraphNodeModel).filter(EvidenceGraphNodeModel.org_id == org_id).all():
            pmeta = json.loads(pn.metadata_json or "{}") if pn.metadata_json else {}
            acc.add_node(
                node_id=pn.id,
                node_type=pn.entity_type,
                label=pn.label,
                entity_key=pn.entity_key,
                risk_score=pn.risk_score or 50.0,
                trust_score=pn.trust_score or 90.0,
                metadata=pmeta,
                csql_pivot_query=pmeta.get("csql_pivot_query"),
            )
        for pe in db.query(EvidenceGraphEdgeModel).filter(
            EvidenceGraphEdgeModel.org_id == org_id,
            EvidenceGraphEdgeModel.confidence >= min_confidence,
        ).all():
            if pe.source_node_id in acc.nodes and pe.target_node_id in acc.nodes:
                acc.add_edge(
                    pe.source_node_id,
                    pe.target_node_id,
                    pe.relationship_type,
                    evidence_reference=pe.evidence_reference or "EVD-PERSISTED",
                    confidence=pe.confidence or 95.0,
                    timestamp=pe.timestamp.isoformat() if pe.timestamp else None,
                )

        indexer_connected = False
        indexer_error: Optional[str] = None
        engine_connected = False
        engine_error: Optional[str] = None

        if include_live:
            # 1) Query live OpenSearch alerts
            try:
                search_kwargs: Dict[str, Any] = {
                    "org_id": org_id,
                    "start_time": start_time,
                    "end_time": end_time,
                    "size": 100,
                }
                if severity:
                    search_kwargs["severity"] = severity.lower()
                alerts_res = opensearch_service.search_wazuh_alerts(**search_kwargs)
                indexer_connected = True
                for hit in alerts_res.get("events", []):
                    hit_sev = _severity_from_alert(hit)
                    if _SEVERITY_RANK.get(hit_sev, 0) < min_rank:
                        continue
                    aid = EvidenceGraphService._ingest_event_hit(hit, acc, default_incident_id=case_id if case_id in acc.nodes else None)
                    host_val = hit.get("host") or hit.get("hostname") or ((hit.get("agent") or {}).get("name") if isinstance(hit.get("agent"), dict) else None)
                    if aid and host_val:
                        candidate_agents.append((aid, f"host:{host_val}"))
            except Exception as exc:
                indexer_connected = False
                indexer_error = sanitize_engine_brand(exc)

            # 2) Query live CVEs from vulnerability indexer
            seen_aids: List[Tuple[str, str]] = []
            seen_ids_set = set()
            for aid, hnid in candidate_agents:
                if aid and aid not in seen_ids_set and hnid in acc.nodes:
                    seen_ids_set.add(aid)
                    seen_aids.append((aid, hnid))

            if seen_aids and indexer_connected:
                for aid, hnid in seen_aids[:5]:
                    host_label = acc.nodes[hnid]["entityKey"]
                    try:
                        v_res = opensearch_service.search_wazuh_vulnerabilities(agent_id=aid, size=25)
                        for v in v_res.get("vulnerabilities", []):
                            vuln = v.get("vulnerability") if isinstance(v.get("vulnerability"), dict) else {}
                            cve_id = vuln.get("id") or v.get("cve_id") or v.get("id")
                            if not cve_id:
                                continue
                            v_sev = str(vuln.get("severity") or v.get("severity") or "high").lower()
                            if _SEVERITY_RANK.get(v_sev, 0) < min_rank:
                                continue
                            cve_nid = f"cve:{cve_id}"
                            acc.add_node(
                                node_id=cve_nid,
                                node_type="cve",
                                label=str(cve_id),
                                entity_key=str(cve_id),
                                risk_score=85.0 if v_sev == "critical" else 70.0,
                                severity=v_sev,
                                host_hint=host_label,
                                metadata={
                                    "package": (v.get("package") or {}).get("name") if isinstance(v.get("package"), dict) else None,
                                    "score": vuln.get("score"),
                                    "description": sanitize_engine_brand(vuln.get("description") or ""),
                                },
                            )
                            acc.add_edge(
                                hnid,
                                cve_nid,
                                "vulnerable_to",
                                evidence_reference=f"CVE-STATE-{aid}-{cve_id}",
                                confidence=97.0,
                                description=f"Host {host_label} is vulnerable to {cve_id} ({v_sev.upper()})",
                                severity=v_sev,
                            )
                    except Exception as exc:
                        if not indexer_error:
                            indexer_error = sanitize_engine_brand(exc)

            # 3) Query live FIM + Syscollector engine context for resolved endpoint IDs
            fim_fn = getattr(wazuh_client, "get_agent_fim_files", None) or wazuh_client.get_syscheck_files
            if seen_aids:
                for aid, hnid in seen_aids[:3]:
                    host_label = acc.nodes[hnid]["entityKey"]
                    try:
                        fim_res = await fim_fn(aid, limit=25)
                        engine_connected = True
                        fim_items = ((fim_res or {}).get("data") or {}).get("affected_items", [])
                        for fitem in fim_items[:15]:
                            fpath = fitem.get("file") or fitem.get("path")
                            if not fpath:
                                continue
                            file_nid = f"file:{fpath}"
                            acc.add_node(
                                node_id=file_nid,
                                node_type="file",
                                label=str(fpath),
                                entity_key=str(fpath),
                                risk_score=65.0,
                                severity="medium",
                                metadata={
                                    "sha256": fitem.get("sha256"),
                                    "md5": fitem.get("md5"),
                                    "owner": fitem.get("uname"),
                                    "modifiedAt": fitem.get("mtime") or fitem.get("date"),
                                },
                            )
                            acc.add_edge(
                                hnid,
                                file_nid,
                                "modified_file",
                                evidence_reference=f"FIM-{aid}-{fitem.get('sha256') or fpath}",
                                confidence=95.0,
                                timestamp=fitem.get("mtime") or fitem.get("date"),
                                description=f"FIM recorded file state {fpath} on {host_label}",
                                severity="medium",
                            )
                    except Exception as exc:
                        if not engine_error:
                            engine_error = sanitize_engine_brand(exc)

                    try:
                        inv = await inventory_registry.collect_all(aid)
                        core_inv = inv.get("core-endpoint-hygiene", {})
                        if core_inv.get("engine_connected"):
                            engine_connected = True
                            for proc in (core_inv.get("processes") or [])[:10]:
                                pname = proc.get("name") or proc.get("cmd")
                                if not pname:
                                    continue
                                p_nid = f"process:{pname}"
                                acc.add_node(
                                    node_id=p_nid,
                                    node_type="process",
                                    label=str(pname),
                                    entity_key=str(pname),
                                    risk_score=55.0,
                                    severity="info",
                                    metadata={"pid": proc.get("pid"), "state": proc.get("state")},
                                )
                                acc.add_edge(
                                    hnid,
                                    p_nid,
                                    "executed",
                                    evidence_reference=f"SYSCOLL-PROC-{aid}-{proc.get('pid') or pname}",
                                    confidence=94.0,
                                    description=f"Running process {pname} collected from {host_label}",
                                    severity="info",
                                )
                        elif core_inv.get("engine_error") and not engine_error:
                            engine_error = sanitize_engine_brand(core_inv.get("engine_error"))
                    except Exception as exc:
                        if not engine_error:
                            engine_error = sanitize_engine_brand(exc)
            else:
                try:
                    hc = await wazuh_client.health_check()
                    engine_connected = bool((hc or {}).get("connected"))
                    if not engine_connected:
                        engine_error = sanitize_engine_brand((hc or {}).get("error") or "CyberShark Engine unreachable")
                except Exception as exc:
                    engine_connected = False
                    engine_error = sanitize_engine_brand(exc)

        edges_list = [e for e in acc.edges.values() if e["confidence"] >= min_confidence]
        nodes_list = list(acc.nodes.values())
        capped_nodes = nodes_list[: max(10, min(500, int(max_nodes)))]
        kept_ids = {n["id"] for n in capped_nodes}
        capped_edges = [
            e for e in edges_list if e["source"] in kept_ids and e["target"] in kept_ids
        ][: max(10, min(1000, int(max_edges)))]
        truncated = (len(nodes_list) > len(capped_nodes)) or (len(edges_list) > len(capped_edges))
        timeline = sorted(acc.timeline, key=lambda x: x.get("timestamp") or "")

        ann_q = db.query(GraphAnnotationModel).filter(GraphAnnotationModel.org_id == org_id)
        if case_id:
            ann_q = ann_q.filter((GraphAnnotationModel.case_id == case_id) | (GraphAnnotationModel.case_id.is_(None)))
        annotations = [a.to_dict() for a in ann_q.order_by(GraphAnnotationModel.created_at.desc()).limit(100).all()]
        ann_by_node: Dict[str, List[Dict[str, Any]]] = {}
        for an in annotations:
            ann_by_node.setdefault(an["nodeId"], []).append(an)
        for n in capped_nodes:
            if n["id"] in ann_by_node:
                n["annotations"] = ann_by_node[n["id"]]

        compute_ms = round((time.perf_counter() - t0) * 1000, 2)
        epistemic_summary = {
            "confirmedObservations": sum(1 for n in capped_nodes if n.get("epistemicType") == "CONFIRMED_OBSERVATION"),
            "analystHypotheses": sum(1 for a in annotations if a.get("epistemicType") == "ANALYST_HYPOTHESIS"),
            "aiInferences": sum(1 for a in annotations if a.get("epistemicType") == "AI_INFERENCE"),
            "missingInformation": sum(1 for a in annotations if a.get("epistemicType") == "MISSING_INFORMATION"),
        }

        return {
            "caseId": case_id,
            "nodeCount": len(capped_nodes),
            "edgeCount": len(capped_edges),
            "totalNodes": len(capped_nodes),
            "totalLinks": len(capped_edges),
            "truncated": truncated,
            "limits": {"maxNodes": max_nodes, "maxEdges": max_edges, "maxDepth": max_depth},
            "traversalMetrics": {
                "nodesVisited": len(nodes_list),
                "edgesTraversed": len(edges_list),
                "renderedNodes": len(capped_nodes),
                "renderedEdges": len(capped_edges),
                "totalCandidateNodes": len(nodes_list),
                "maxNodesLimit": max_nodes,
                "maxEdgesLimit": max_edges,
                "maxDepthLimit": max_depth,
                "boundedTruncated": truncated,
                "complexityBound": "O(V + E)",
                "computeMs": compute_ms,
            },
            "epistemicSummary": epistemic_summary,
            "annotations": annotations,
            "nodes": capped_nodes,
            "edges": capped_edges,
            "links": capped_edges,
            "timeline": timeline,
            "entityTypesRepresented": sorted({n["type"] for n in capped_nodes}),
            "engine_connected": engine_connected,
            "engine_error": engine_error,
            "indexer_connected": indexer_connected,
            "indexer_error": indexer_error,
        }

    @staticmethod
    async def expand_node(
        db: Session,
        org_id: str,
        node_id: Optional[str] = None,
        entity_type: Optional[str] = None,
        entity_value: Optional[str] = None,
        severity: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Expand direct neighbors for a node via live alerts, CVEs, FIM, Syscollector, and DB context."""
        derived_type = entity_type
        derived_val = entity_value
        if node_id and ":" in node_id and not (derived_type and derived_val):
            prefix, rest = node_id.split(":", 1)
            derived_type = derived_type or prefix
            derived_val = derived_val or rest

        norm_type = _CANONICAL_TYPE_ALIAS.get((derived_type or "").lower(), (derived_type or "host").lower())
        val = (derived_val or node_id or "").strip()
        if not val:
            raise ValueError("nodeId or entityValue is required for graph neighbor expansion")

        root_nid = node_id or f"{norm_type}:{val}"
        acc = _DynamicGraphAccumulator()
        acc.add_node(
            node_id=root_nid,
            node_type=norm_type,
            label=val,
            entity_key=val,
            risk_score=70.0,
            severity=(severity or "medium").lower(),
        )

        # 1) DB matches (Assets, Incidents, Evidence)
        if norm_type == "incident":
            inc = db.query(IncidentModel).filter(IncidentModel.org_id == org_id, IncidentModel.id == val).first()
            if inc:
                EvidenceGraphService._ingest_db_incident_context(db, org_id, inc, acc)
        elif norm_type == "host":
            asset = (
                db.query(AssetModel)
                .filter(AssetModel.org_id == org_id, (AssetModel.id == val) | (AssetModel.hostname == val) | (AssetModel.ip == val))
                .first()
            )
            if asset:
                acc.add_node(
                    node_id=root_nid,
                    node_type="host",
                    label=f"{asset.hostname} ({asset.ip})",
                    entity_key=asset.hostname,
                    risk_score=float(asset.risk_score or 50),
                )
            for inc in db.query(IncidentModel).filter(IncidentModel.org_id == org_id).all():
                if val in (inc.affected_asset_ids or "") or val in (inc.affected_asset_names or ""):
                    acc.add_node(inc.id, "incident", sanitize_engine_brand(inc.title[:60]), entity_key=inc.id, severity=(inc.severity or "medium").lower())
                    acc.add_edge(inc.id, root_nid, "triggered", evidence_reference=inc.id)
        elif norm_type == "src_ip":
            for inc in db.query(IncidentModel).filter(IncidentModel.org_id == org_id).all():
                if val in (inc.attacker_ips or ""):
                    acc.add_node(inc.id, "incident", sanitize_engine_brand(inc.title[:60]), entity_key=inc.id, severity=(inc.severity or "medium").lower())
                    acc.add_edge(root_nid, inc.id, "triggered", evidence_reference=inc.id)

        # 2) Live OpenSearch alerts pivot
        indexer_connected = False
        indexer_error: Optional[str] = None
        engine_connected = False
        engine_error: Optional[str] = None
        min_rank = _SEVERITY_RANK.get((severity or "").lower(), 0)

        try:
            search_kwargs: Dict[str, Any] = {
                "org_id": org_id,
                "start_time": start_time,
                "end_time": end_time,
                "size": 50,
            }
            if norm_type == "host":
                search_kwargs["hostname"] = val
            elif norm_type == "src_ip":
                search_kwargs["source_ip"] = val
            elif norm_type == "dst_ip":
                search_kwargs["destination_ip"] = val
            elif norm_type == "user":
                search_kwargs["user"] = val
            else:
                search_kwargs["query"] = val

            res = opensearch_service.search_wazuh_alerts(**search_kwargs)
            indexer_connected = True
            for hit in res.get("events", []):
                if _SEVERITY_RANK.get(_severity_from_alert(hit), 0) < min_rank:
                    continue
                EvidenceGraphService._ingest_event_hit(hit, acc)
        except Exception as exc:
            indexer_connected = False
            indexer_error = sanitize_engine_brand(exc)

        # 3) Live Engine & CVE expansion for host targets
        if norm_type == "host":
            aid = _resolve_agent_id_for_host(db, org_id, val)
            if aid:
                if indexer_connected:
                    try:
                        vres = opensearch_service.search_wazuh_vulnerabilities(agent_id=aid, size=25)
                        for v in vres.get("vulnerabilities", []):
                            vuln = v.get("vulnerability") if isinstance(v.get("vulnerability"), dict) else {}
                            cve_id = vuln.get("id") or v.get("cve_id") or v.get("id")
                            if not cve_id:
                                continue
                            v_sev = str(vuln.get("severity") or "high").lower()
                            cve_nid = f"cve:{cve_id}"
                            acc.add_node(cve_nid, "cve", str(cve_id), entity_key=str(cve_id), risk_score=80.0, severity=v_sev, host_hint=val)
                            acc.add_edge(root_nid, cve_nid, "vulnerable_to", evidence_reference=f"CVE-{aid}-{cve_id}", severity=v_sev)
                    except Exception as exc:
                        if not indexer_error:
                            indexer_error = sanitize_engine_brand(exc)

                fim_fn = getattr(wazuh_client, "get_agent_fim_files", None) or wazuh_client.get_syscheck_files
                try:
                    fres = await fim_fn(aid, limit=25)
                    engine_connected = True
                    for fitem in ((fres or {}).get("data") or {}).get("affected_items", [])[:15]:
                        fpath = fitem.get("file") or fitem.get("path")
                        if not fpath:
                            continue
                        file_nid = f"file:{fpath}"
                        acc.add_node(file_nid, "file", str(fpath), entity_key=str(fpath), risk_score=65.0, metadata={"sha256": fitem.get("sha256")})
                        acc.add_edge(root_nid, file_nid, "modified_file", evidence_reference=f"FIM-{aid}-{fitem.get('sha256') or fpath}")
                except Exception as exc:
                    engine_error = sanitize_engine_brand(exc)

                try:
                    inv = await inventory_registry.collect_all(aid)
                    core_inv = inv.get("core-endpoint-hygiene", {})
                    if core_inv.get("engine_connected"):
                        engine_connected = True
                        for proc in (core_inv.get("processes") or [])[:15]:
                            pname = proc.get("name") or proc.get("cmd")
                            if not pname:
                                continue
                            p_nid = f"process:{pname}"
                            acc.add_node(p_nid, "process", str(pname), entity_key=str(pname), risk_score=55.0)
                            acc.add_edge(root_nid, p_nid, "executed", evidence_reference=f"PROC-{aid}-{pname}")
                except Exception as exc:
                    if not engine_error:
                        engine_error = sanitize_engine_brand(exc)

        edges_list = list(acc.edges.values())
        nodes_list = list(acc.nodes.values())
        timeline = sorted(acc.timeline, key=lambda x: x.get("timestamp") or "")
        return {
            "rootNodeId": root_nid,
            "nodeCount": len(nodes_list),
            "edgeCount": len(edges_list),
            "nodes": nodes_list,
            "edges": edges_list,
            "links": edges_list,
            "timeline": timeline,
            "engine_connected": engine_connected,
            "engine_error": engine_error,
            "indexer_connected": indexer_connected,
            "indexer_error": indexer_error,
        }


evidence_graph_service = EvidenceGraphService()
