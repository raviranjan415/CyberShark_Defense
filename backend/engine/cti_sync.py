"""CyberShark Defense — Continuous Threat Intelligence (CTI) & Knowledge Evolution Engine.

Provides zero-budget, live-compatible synchronization and knowledge-base versioning across:
- CISA Known Exploited Vulnerabilities (KEV) JSON feed
- FIRST Exploit Prediction Scoring System (EPSS) REST API
- MITRE ATT&CK Enterprise STIX live index & catalog upgrade/rollback (preserving historical mappings)
- Open TAXII 2.1 / STIX 2.1 bundle ingestion with deduplication and TTL expiration
- Quarantined SigmaHQ YAML rule import (DISABLED until approved by APPROVE_RULES)
- Last-Known-Good (LKG) snapshot preservation on upstream sync failures
- Historical EventStore retromatching against active CTI indicators

Zero paid external dependencies; uses Python stdlib urllib/json + SQLAlchemy models.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import ssl
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from backend.database.models import (
    AlertModel,
    CTIFeedSyncModel,
    DetectionRuleModel,
    MITRECatalogSnapshotModel,
    MITREMappingModel,
    MITRETechniqueModel,
    ThreatIntelligenceModel,
    VulnerabilityModel,
)
from backend.database.session import SessionLocal
from backend.dfir.frameworks_catalog import CATALOG_PROVENANCE
from backend.engine.audit_logger import log_audit_event
from backend.engine.event_store import event_store
from backend.engine.sigma_compiler import validate_and_compile_sigma

logger = logging.getLogger("cybershark.cti_sync")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
MITRE_INDEX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
USER_AGENT = "CyberShark-Defense-CTI/3.0 (+https://cybershark.local)"


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def _fetch_json(
    url: str,
    timeout: float = 20.0,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[Any, str]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read()
    digest = hashlib.sha256(raw).hexdigest()
    return json.loads(raw.decode("utf-8")), digest


def _fetch_text(url: str, timeout: float = 15.0) -> Tuple[str, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read()
    return raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()


def _upsert_indicator(
    db: Session,
    *,
    org_id: str,
    indicator: str,
    indicator_type: str,
    name: str,
    source: str,
    severity: str = "high",
    confidence: int = 85,
    description: str = "",
    threat_actor: str = "External Advisory",
    campaign: str = "CTI Continuous Feed",
    tags: Optional[List[str]] = None,
    mitre_techniques: Optional[List[str]] = None,
) -> Tuple[ThreatIntelligenceModel, bool]:
    """Deduplicating upsert for (org_id, indicator, indicator_type)."""
    existing = (
        db.query(ThreatIntelligenceModel)
        .filter(
            ThreatIntelligenceModel.org_id == org_id,
            ThreatIntelligenceModel.indicator == indicator,
            ThreatIntelligenceModel.indicator_type == indicator_type,
        )
        .first()
    )
    now = _utc_now()
    if existing:
        existing.last_seen = now
        existing.ioc_count = int(existing.ioc_count or 1) + 1
        existing.confidence = max(int(existing.confidence or 0), int(confidence))
        if description and len(description) > len(existing.description or ""):
            existing.description = description
        merged_tags = sorted(set(json.loads(existing.tags or "[]")) | set(tags or []))
        existing.tags = json.dumps(merged_tags)
        if mitre_techniques:
            merged_m = sorted(set(json.loads(existing.mitre_techniques or "[]")) | set(mitre_techniques))
            existing.mitre_techniques = json.dumps(merged_m)
        return existing, False

    row = ThreatIntelligenceModel(
        id=f"TI-{uuid.uuid4().hex[:8].upper()}",
        org_id=org_id,
        indicator=indicator,
        indicator_type=indicator_type,
        name=name[:255],
        threat_actor=threat_actor[:127],
        campaign=campaign[:127],
        severity=severity,
        confidence=confidence,
        tags=json.dumps(sorted(set(tags or []))),
        description=description or f"{indicator_type} indicator imported from {source}",
        first_seen=now,
        last_seen=now,
        mitre_techniques=json.dumps(sorted(set(mitre_techniques or []))),
        ioc_count=1,
        source=source[:127],
    )
    db.add(row)
    return row, True


def _record_lkg_failure(
    db: Session,
    *,
    org_id: str,
    provider: str,
    source_url: str,
    error_message: str,
) -> Dict[str, Any]:
    last_good = (
        db.query(CTIFeedSyncModel)
        .filter(
            CTIFeedSyncModel.org_id == org_id,
            CTIFeedSyncModel.provider == provider,
            CTIFeedSyncModel.status == "SYNCED",
        )
        .order_by(CTIFeedSyncModel.synced_at.desc())
        .first()
    )
    row = CTIFeedSyncModel(
        org_id=org_id,
        provider=provider,
        feed_version=last_good.feed_version if last_good else "NONE",
        source_url=source_url,
        record_count=last_good.record_count if last_good else 0,
        new_count=0,
        expired_count=0,
        payload_sha256=last_good.payload_sha256 if last_good else ("0" * 64),
        status="FAILED_FALLBACK_LKG",
        snapshot_json=json.dumps({
            "fallbackToLkg": bool(last_good),
            "lkgSyncId": last_good.id if last_good else None,
            "lkgVersion": last_good.feed_version if last_good else None,
        }),
        error_message=error_message[:1000],
        synced_at=_utc_now(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    out = row.to_dict()
    out["fallbackUsed"] = True
    out["lastKnownGoodSyncId"] = last_good.id if last_good else None
    out["lastKnownGoodVersion"] = last_good.feed_version if last_good else None
    return out


class CTISyncService:
    """Continuous Threat Intelligence feed orchestrator with LKG fallback & MITRE versioning."""

    def sync_cisa_kev(
        self,
        db: Session,
        org_id: str = "ORG-CYBERSHARK",
        *,
        limit: int = 100,
        source_url: str = CISA_KEV_URL,
        payload_override: Optional[Dict[str, Any]] = None,
        actor: str = "system",
    ) -> Dict[str, Any]:
        try:
            if payload_override is not None:
                data = payload_override
                digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
            else:
                data, digest = _fetch_json(source_url, timeout=20.0)
            vulns = list(data.get("vulnerabilities") or [])
            if not isinstance(vulns, list):
                raise ValueError("Invalid CISA KEV schema: vulnerabilities must be a list")
        except Exception as exc:
            return _record_lkg_failure(
                db,
                org_id=org_id,
                provider="CISA_KEV",
                source_url=source_url,
                error_message=f"{type(exc).__name__}: {exc}",
            )

        version = str(data.get("catalogVersion") or data.get("dateReleased") or "kev-live")
        # Sort newest first when dateAdded exists so latest active KEVs appear first
        vulns_sorted = sorted(vulns, key=lambda v: str(v.get("dateAdded") or ""), reverse=True)[: max(1, int(limit))]
        new_count = 0
        matched_local_vulns = 0
        sample_cves: List[str] = []

        org_vulns = {
            str(v.cve_id).upper(): v
            for v in db.query(VulnerabilityModel).filter(VulnerabilityModel.org_id == org_id).all()
        }

        for item in vulns_sorted:
            cve_id = str(item.get("cveID") or "").strip().upper()
            if not cve_id:
                continue
            sample_cves.append(cve_id)
            vendor = str(item.get("vendorProject") or "Vendor").strip()
            product = str(item.get("product") or "Product").strip()
            vuln_name = str(item.get("vulnerabilityName") or f"{vendor} {product} KEV").strip()
            desc = str(item.get("shortDescription") or vuln_name).strip()
            ransomware = str(item.get("knownRansomwareCampaignUse") or "Unknown")
            tags = ["cisa-kev", f"kev:{version}"]
            if ransomware.lower() == "known":
                tags.append("ransomware-campaign")

            _, created = _upsert_indicator(
                db,
                org_id=org_id,
                indicator=cve_id,
                indicator_type="CVE",
                name=f"{cve_id}: {vuln_name}"[:250],
                source="CISA_KEV",
                severity="critical" if ransomware.lower() == "known" else "high",
                confidence=95,
                description=f"{desc} | Required Action: {item.get('requiredAction', 'Apply vendor mitigation')} | Due: {item.get('dueDate', 'N/A')}",
                threat_actor=f"{vendor} Exploitation",
                campaign="CISA KEV Catalog",
                tags=tags,
            )
            if created:
                new_count += 1
            local_v = org_vulns.get(cve_id)
            if local_v:
                local_v.exploit_available = True
                matched_local_vulns += 1

        sync_row = CTIFeedSyncModel(
            org_id=org_id,
            provider="CISA_KEV",
            feed_version=version,
            source_url=source_url,
            record_count=len(vulns_sorted),
            new_count=new_count,
            expired_count=0,
            payload_sha256=digest,
            status="SYNCED",
            snapshot_json=json.dumps({
                "totalCatalogCount": len(vulns),
                "ingestedSubset": len(vulns_sorted),
                "matchedLocalVulnerabilities": matched_local_vulns,
                "sampleCves": sample_cves[:10],
            }),
            expires_at=_utc_now() + dt.timedelta(days=30),
        )
        db.add(sync_row)
        db.commit()
        db.refresh(sync_row)
        log_audit_event(
            db, actor=actor, actor_role="SYSTEM", action="CTI_KEV_SYNCED",
            entity_type="CTI_FEED", entity_id=sync_row.id, org_id=org_id,
            metadata={"version": version, "records": len(vulns_sorted), "new": new_count},
        )
        out = sync_row.to_dict()
        out.update({
            "totalCatalogCount": len(vulns),
            "matchedLocalVulnerabilities": matched_local_vulns,
            "sampleCves": sample_cves[:10],
        })
        return out

    def sync_first_epss(
        self,
        db: Session,
        org_id: str = "ORG-CYBERSHARK",
        *,
        cves: Optional[List[str]] = None,
        source_url: str = FIRST_EPSS_URL,
        payload_override: Optional[Dict[str, Any]] = None,
        actor: str = "system",
    ) -> Dict[str, Any]:
        target_cves = [c.strip().upper() for c in (cves or []) if c and c.strip()]
        if not target_cves:
            local_cves = [
                str(v.cve_id).upper()
                for v in db.query(VulnerabilityModel).filter(VulnerabilityModel.org_id == org_id).limit(20).all()
                if v.cve_id
            ]
            kev_cves = [
                str(t.indicator).upper()
                for t in db.query(ThreatIntelligenceModel)
                .filter(ThreatIntelligenceModel.org_id == org_id, ThreatIntelligenceModel.indicator_type == "CVE")
                .limit(20)
                .all()
            ]
            target_cves = sorted(set(local_cves + kev_cves)) or ["CVE-2024-3094", "CVE-2021-44228", "CVE-2023-4966"]

        query_url = f"{source_url}?cve={','.join(target_cves[:25])}"
        try:
            if payload_override is not None:
                data = payload_override
                digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
            else:
                data, digest = _fetch_json(query_url, timeout=20.0)
            rows = list(data.get("data") or [])
        except Exception as exc:
            return _record_lkg_failure(
                db,
                org_id=org_id,
                provider="FIRST_EPSS",
                source_url=query_url,
                error_message=f"{type(exc).__name__}: {exc}",
            )

        version = str(data.get("model_version") or data.get("score_date") or "epss-v2025")
        new_count = 0
        scores: List[Dict[str, Any]] = []
        for entry in rows:
            cve = str(entry.get("cve") or "").upper()
            if not cve:
                continue
            epss_val = float(entry.get("epss") or 0.0)
            pct_val = float(entry.get("percentile") or 0.0)
            sev = "critical" if epss_val >= 0.7 else ("high" if epss_val >= 0.3 else "medium")
            _, created = _upsert_indicator(
                db,
                org_id=org_id,
                indicator=cve,
                indicator_type="CVE",
                name=f"{cve} (EPSS {epss_val:.3f})",
                source="FIRST_EPSS",
                severity=sev,
                confidence=min(99, max(50, int(round(pct_val * 100)))),
                description=f"FIRST EPSS probability={epss_val:.4f}, percentile={pct_val:.4f}, date={entry.get('date', 'live')}",
                tags=["first-epss", f"epss-sev:{sev}"],
            )
            if created:
                new_count += 1
            scores.append({"cve": cve, "epss": epss_val, "percentile": pct_val, "date": entry.get("date")})

        sync_row = CTIFeedSyncModel(
            org_id=org_id,
            provider="FIRST_EPSS",
            feed_version=version,
            source_url=query_url,
            record_count=len(scores),
            new_count=new_count,
            expired_count=0,
            payload_sha256=digest,
            status="SYNCED",
            snapshot_json=json.dumps({"scores": scores[:20]}),
            expires_at=_utc_now() + dt.timedelta(days=7),
        )
        db.add(sync_row)
        db.commit()
        db.refresh(sync_row)
        log_audit_event(
            db, actor=actor, actor_role="SYSTEM", action="CTI_EPSS_SYNCED",
            entity_type="CTI_FEED", entity_id=sync_row.id, org_id=org_id,
            metadata={"version": version, "records": len(scores)},
        )
        out = sync_row.to_dict()
        out["scores"] = scores
        return out

    def _ensure_baseline_mitre_snapshot(self, db: Session) -> MITRECatalogSnapshotModel:
        existing_active = (
            db.query(MITRECatalogSnapshotModel)
            .filter(MITRECatalogSnapshotModel.is_active.is_(True))
            .order_by(MITRECatalogSnapshotModel.activated_at.desc())
            .first()
        )
        if existing_active:
            return existing_active
        techs = db.query(MITRETechniqueModel).all()
        cur_ver = techs[0].version if techs and techs[0].version else CATALOG_PROVENANCE["mitre_attack"]["releaseVersion"]
        snap = MITRECatalogSnapshotModel(
            version=cur_ver,
            source_url=CATALOG_PROVENANCE["mitre_attack"]["sourceUrl"],
            technique_count=len(techs),
            techniques_json=json.dumps([
                {
                    "id": t.id,
                    "name": t.name,
                    "tactic": t.tactic,
                    "description": t.description,
                    "platforms_json": t.platforms_json,
                    "mitigations_json": t.mitigations_json,
                    "detection_strategies_json": t.detection_strategies_json,
                    "data_components_json": t.data_components_json,
                    "version": t.version,
                }
                for t in techs
            ]),
            is_active=True,
        )
        db.add(snap)
        db.commit()
        db.refresh(snap)
        return snap

    def sync_mitre_attack_live(
        self,
        db: Session,
        org_id: str = "ORG-CYBERSHARK",
        *,
        index_url: str = MITRE_INDEX_URL,
        stix_bundle_override: Optional[Dict[str, Any]] = None,
        target_version: Optional[str] = None,
        max_techniques: int = 250,
        actor: str = "system",
    ) -> Dict[str, Any]:
        """Upgrade MITRE ATT&CK Enterprise catalog cleanly while preserving historical mappings & rollback snapshot."""
        from backend.dfir.mitre_service import mitre_service

        mitre_service.initialize_knowledge_base(db)
        prev_snapshot = self._ensure_baseline_mitre_snapshot(db)
        prev_version = prev_snapshot.version

        resolved_url = index_url
        live_version = target_version or "v20.2"
        try:
            if stix_bundle_override is not None:
                bundle = stix_bundle_override
                digest = hashlib.sha256(json.dumps(bundle, sort_keys=True).encode("utf-8")).hexdigest()
            else:
                idx_json, _ = _fetch_json(index_url, timeout=20.0)
                collections = idx_json.get("collections") or []
                ent = next((c for c in collections if "enterprise" in str(c.get("id", "")).lower() or "enterprise" in str(c.get("name", "")).lower()), None)
                if not ent or not ent.get("versions"):
                    raise ValueError("MITRE index missing Enterprise ATT&CK versions")
                latest = ent["versions"][0]
                ver_str = str(latest.get("version") or "20.2")
                live_version = target_version or (ver_str if ver_str.startswith("v") else f"v{ver_str}")
                resolved_url = str(latest.get("url") or "")
                if not resolved_url:
                    raise ValueError("MITRE latest version missing bundle URL")
                bundle, digest = _fetch_json(resolved_url, timeout=45.0)
            stix_objs = list(bundle.get("objects") or [])
        except Exception as exc:
            return _record_lkg_failure(
                db,
                org_id=org_id,
                provider="MITRE_ATTACK",
                source_url=resolved_url,
                error_message=f"{type(exc).__name__}: {exc}",
            )

        parsed_rows: List[Dict[str, Any]] = []
        seen_ids: set[str] = set()
        for obj in stix_objs:
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            ext_id = None
            for ref in obj.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = str(ref["external_id"]).strip()
                    break
            if not ext_id or ext_id in seen_ids:
                continue
            # Prefer parent + core techniques cleanly bounded to keep SQLite responsive
            if "." in ext_id and len(parsed_rows) >= max_techniques // 2:
                continue
            seen_ids.add(ext_id)
            phases = obj.get("kill_chain_phases") or []
            tactic = "Defense Evasion"
            for p in phases:
                if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name"):
                    tactic = str(p["phase_name"]).replace("-", " ").title()
                    break
            parsed_rows.append({
                "id": ext_id,
                "name": str(obj.get("name") or ext_id)[:250],
                "tactic": tactic[:120],
                "description": str(obj.get("description") or f"MITRE ATT&CK technique {ext_id}")[:2000],
                "platforms_json": json.dumps(obj.get("x_mitre_platforms") or ["Windows", "Linux"]),
                "mitigations_json": json.dumps(["Least Privilege & EDR Behavioral Telemetry"]),
                "detection_strategies_json": json.dumps([f"Process/API monitoring for {ext_id}"]),
                "data_components_json": json.dumps(obj.get("x_mitre_data_sources") or ["Process Creation"]),
                "version": live_version,
            })
            if len(parsed_rows) >= max_techniques:
                break

        if not parsed_rows:
            return _record_lkg_failure(
                db,
                org_id=org_id,
                provider="MITRE_ATTACK",
                source_url=resolved_url,
                error_message="No valid STIX attack-pattern entries extracted from MITRE bundle",
            )

        now = _utc_now()
        added_count = 0
        updated_count = 0
        for row in parsed_rows:
            existing = db.query(MITRETechniqueModel).filter(MITRETechniqueModel.id == row["id"]).first()
            if existing:
                existing.name = row["name"]
                existing.tactic = row["tactic"]
                existing.description = row["description"]
                existing.platforms_json = row["platforms_json"]
                existing.data_components_json = row["data_components_json"]
                existing.version = live_version
                existing.last_imported_at = now
                updated_count += 1
            else:
                db.add(MITRETechniqueModel(
                    id=row["id"],
                    name=row["name"],
                    tactic=row["tactic"],
                    description=row["description"],
                    platforms_json=row["platforms_json"],
                    mitigations_json=row["mitigations_json"],
                    detection_strategies_json=row["detection_strategies_json"],
                    data_components_json=row["data_components_json"],
                    version=live_version,
                    last_imported_at=now,
                ))
                added_count += 1

        db.flush()
        # Snapshot full current catalog after upgrade so rollback toggles between real snapshots
        all_techs = db.query(MITRETechniqueModel).all()
        db.query(MITRECatalogSnapshotModel).update({MITRECatalogSnapshotModel.is_active: False})
        new_snap = MITRECatalogSnapshotModel(
            version=live_version,
            source_url=resolved_url,
            technique_count=len(all_techs),
            techniques_json=json.dumps([
                {
                    "id": t.id,
                    "name": t.name,
                    "tactic": t.tactic,
                    "description": t.description,
                    "platforms_json": t.platforms_json,
                    "mitigations_json": t.mitigations_json,
                    "detection_strategies_json": t.detection_strategies_json,
                    "data_components_json": t.data_components_json,
                    "version": t.version,
                }
                for t in all_techs
            ]),
            is_active=True,
            activated_at=now,
        )
        db.add(new_snap)

        CATALOG_PROVENANCE["mitre_attack"]["releaseVersion"] = live_version
        CATALOG_PROVENANCE["mitre_attack"]["sourceUrl"] = resolved_url
        CATALOG_PROVENANCE["mitre_attack"]["retrievedAt"] = now.strftime("%Y-%m-%d")

        sync_row = CTIFeedSyncModel(
            org_id=org_id,
            provider="MITRE_ATTACK",
            feed_version=live_version,
            source_url=resolved_url,
            record_count=len(all_techs),
            new_count=added_count,
            expired_count=0,
            payload_sha256=digest,
            status="SYNCED",
            snapshot_json=json.dumps({
                "previousVersion": prev_version,
                "previousSnapshotId": prev_snapshot.id,
                "newSnapshotId": new_snap.id,
                "addedTechniques": added_count,
                "updatedTechniques": updated_count,
                "historicalMappingsPreserved": db.query(MITREMappingModel).count(),
            }),
        )
        db.add(sync_row)
        db.commit()
        db.refresh(new_snap)

        log_audit_event(
            db, actor=actor, actor_role="SYSTEM", action="MITRE_CATALOG_UPGRADED",
            entity_type="MITRE_CATALOG", entity_id=new_snap.id, org_id=org_id,
            metadata={"from": prev_version, "to": live_version, "added": added_count, "updated": updated_count},
        )
        return {
            "status": "UPGRADED",
            "previousVersion": prev_version,
            "currentVersion": live_version,
            "snapshotId": new_snap.id,
            "previousSnapshotId": prev_snapshot.id,
            "totalCatalogTechniques": len(all_techs),
            "addedTechniques": added_count,
            "updatedTechniques": updated_count,
            "historicalMappingsPreserved": db.query(MITREMappingModel).count(),
            "sourceUrl": resolved_url,
        }

    def rollback_mitre_catalog(
        self,
        db: Session,
        org_id: str = "ORG-CYBERSHARK",
        *,
        snapshot_id: Optional[str] = None,
        actor: str = "system",
    ) -> Dict[str, Any]:
        active = (
            db.query(MITRECatalogSnapshotModel)
            .filter(MITRECatalogSnapshotModel.is_active.is_(True))
            .order_by(MITRECatalogSnapshotModel.activated_at.desc())
            .first()
        )
        if snapshot_id:
            target = db.query(MITRECatalogSnapshotModel).filter(MITRECatalogSnapshotModel.id == snapshot_id).first()
        else:
            q = db.query(MITRECatalogSnapshotModel)
            if active:
                q = q.filter(MITRECatalogSnapshotModel.id != active.id)
            target = q.order_by(MITRECatalogSnapshotModel.activated_at.desc()).first()

        if not target:
            raise ValueError("No prior MITRE ATT&CK snapshot available for rollback")

        rows = json.loads(target.techniques_json or "[]")
        target_ids = {str(r["id"]) for r in rows}
        now = _utc_now()

        # Remove techniques added only in newer snapshot while keeping historical MITREMappingModel intact
        for t in db.query(MITRETechniqueModel).all():
            if t.id not in target_ids:
                db.delete(t)
        db.flush()

        for r in rows:
            existing = db.query(MITRETechniqueModel).filter(MITRETechniqueModel.id == r["id"]).first()
            if existing:
                existing.name = r["name"]
                existing.tactic = r["tactic"]
                existing.description = r["description"]
                existing.platforms_json = r.get("platforms_json", "[]")
                existing.mitigations_json = r.get("mitigations_json", "[]")
                existing.detection_strategies_json = r.get("detection_strategies_json", "[]")
                existing.data_components_json = r.get("data_components_json", "[]")
                existing.version = target.version
                existing.last_imported_at = now
            else:
                db.add(MITRETechniqueModel(
                    id=r["id"],
                    name=r["name"],
                    tactic=r["tactic"],
                    description=r["description"],
                    platforms_json=r.get("platforms_json", "[]"),
                    mitigations_json=r.get("mitigations_json", "[]"),
                    detection_strategies_json=r.get("detection_strategies_json", "[]"),
                    data_components_json=r.get("data_components_json", "[]"),
                    version=target.version,
                    last_imported_at=now,
                ))

        db.query(MITRECatalogSnapshotModel).update({MITRECatalogSnapshotModel.is_active: False})
        target.is_active = True
        target.rolled_back_from = active.id if active else None

        CATALOG_PROVENANCE["mitre_attack"]["releaseVersion"] = target.version
        CATALOG_PROVENANCE["mitre_attack"]["sourceUrl"] = target.source_url or CATALOG_PROVENANCE["mitre_attack"]["sourceUrl"]

        db.commit()
        log_audit_event(
            db, actor=actor, actor_role="SYSTEM", action="MITRE_CATALOG_ROLLED_BACK",
            entity_type="MITRE_CATALOG", entity_id=target.id, org_id=org_id,
            metadata={"restoredVersion": target.version, "rolledBackFrom": active.version if active else None},
        )
        return {
            "status": "ROLLED_BACK",
            "restoredVersion": target.version,
            "restoredSnapshotId": target.id,
            "rolledBackFromVersion": active.version if active else None,
            "totalCatalogTechniques": db.query(MITRETechniqueModel).count(),
            "historicalMappingsPreserved": db.query(MITREMappingModel).count(),
        }

    def sync_taxii_stix(
        self,
        db: Session,
        org_id: str = "ORG-CYBERSHARK",
        *,
        collection_url: str = "",
        stix_bundle_override: Optional[Dict[str, Any]] = None,
        actor: str = "system",
    ) -> Dict[str, Any]:
        """Free TAXII 2.1 / STIX 2.1 indicator ingestion with dedup and valid_until expiration."""
        if not collection_url and stix_bundle_override is None:
            raise ValueError("Provide a TAXII 2.1 collection URL or STIX 2.1 bundle")
        try:
            if stix_bundle_override is not None:
                data = stix_bundle_override
                digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
            else:
                data, digest = _fetch_json(
                    collection_url,
                    timeout=20.0,
                    headers={"Accept": "application/taxii+json;version=2.1, application/stix+json;version=2.1, application/json"},
                )
            objects = list(data.get("objects") or [])
        except Exception as exc:
            return _record_lkg_failure(
                db,
                org_id=org_id,
                provider="TAXII_STIX",
                source_url=collection_url or "taxii-inline",
                error_message=f"{type(exc).__name__}: {exc}",
            )

        now = dt.datetime.now(dt.timezone.utc)
        new_count = 0
        expired_count = 0
        processed = 0
        pat_re = re.compile(r"\[([a-zA-Z0-9_.\-']+):(?:value|hashes\.'SHA-256')\s*=\s*'([^']+)'\]")

        for obj in objects:
            if obj.get("type") != "indicator":
                continue
            valid_until_raw = obj.get("valid_until")
            if valid_until_raw:
                try:
                    vu = dt.datetime.fromisoformat(str(valid_until_raw).replace("Z", "+00:00"))
                    if vu.tzinfo is None:
                        vu = vu.replace(tzinfo=dt.timezone.utc)
                    if vu < now:
                        expired_count += 1
                        continue
                except ValueError:
                    pass
            pattern = str(obj.get("pattern") or "")
            m = pat_re.search(pattern)
            if not m:
                continue
            obj_type, val = m.group(1).lower(), m.group(2).strip()
            ind_type = "IP" if "ipv4" in obj_type or "ipv6" in obj_type else (
                "DOMAIN" if "domain" in obj_type else (
                    "URL" if "url" in obj_type else "HASH_SHA256"
                )
            )
            processed += 1
            _, created = _upsert_indicator(
                db,
                org_id=org_id,
                indicator=val,
                indicator_type=ind_type,
                name=str(obj.get("name") or f"STIX {ind_type} {val}"),
                source="TAXII_STIX",
                severity="high",
                confidence=int(obj.get("confidence") or 80),
                description=str(obj.get("description") or f"STIX pattern: {pattern}"),
                tags=["taxii-2.1", *(obj.get("labels") or [])],
            )
            if created:
                new_count += 1

        sync_row = CTIFeedSyncModel(
            org_id=org_id,
            provider="TAXII_STIX",
            feed_version=str(data.get("spec_version") or "2.1"),
            source_url=collection_url or "taxii-inline",
            record_count=processed,
            new_count=new_count,
            expired_count=expired_count,
            payload_sha256=digest,
            status="SYNCED",
            snapshot_json=json.dumps({"processed": processed, "new": new_count, "expiredSkipped": expired_count}),
            expires_at=_utc_now() + dt.timedelta(days=14),
        )
        db.add(sync_row)
        db.commit()
        db.refresh(sync_row)
        log_audit_event(
            db, actor=actor, actor_role="SYSTEM", action="CTI_TAXII_SYNCED",
            entity_type="CTI_FEED", entity_id=sync_row.id, org_id=org_id,
            metadata={"processed": processed, "new": new_count, "expired": expired_count},
        )
        return sync_row.to_dict()

    def ingest_sigma_feed_quarantined(
        self,
        db: Session,
        org_id: str = "ORG-CYBERSHARK",
        *,
        yaml_documents: Optional[List[str]] = None,
        feed_url: Optional[str] = None,
        actor: str = "system",
    ) -> Dict[str, Any]:
        """Import open-source Sigma YAML rules STRICTLY in DISABLED/PENDING_VALIDATION quarantine."""
        docs = list(yaml_documents or [])
        source_label = feed_url or "sigma-hq-curated"
        try:
            if feed_url and not docs:
                text, digest = _fetch_text(feed_url, timeout=15.0)
                docs = [text]
            else:
                digest = hashlib.sha256("\n---\n".join(docs).encode("utf-8")).hexdigest()
        except Exception as exc:
            return _record_lkg_failure(
                db,
                org_id=org_id,
                provider="SIGMA_HQ",
                source_url=source_label,
                error_message=f"{type(exc).__name__}: {exc}",
            )

        imported: List[Dict[str, Any]] = []
        rejected: List[Dict[str, Any]] = []
        for raw_yaml in docs:
            try:
                comp = validate_and_compile_sigma(raw_yaml)
                if not comp.get("valid"):
                    raise ValueError(comp.get("error") or "Invalid Sigma rule")
                title = str(comp["title"])
                rule_id = f"RULE-SIG-{hashlib.sha256((org_id + title).encode()).hexdigest()[:8].upper()}"
                existing = db.query(DetectionRuleModel).filter(DetectionRuleModel.id == rule_id).first()
                if not existing:
                    row = DetectionRuleModel(
                        id=rule_id,
                        org_id=org_id,
                        name=title[:250],
                        description=f"[QUARANTINED CTI SIGMA - PENDING HUMAN APPROVAL] {comp.get('description', '')}"[:1000],
                        rule_type="SIGMA",
                        logic=raw_yaml,
                        rule_config_json=json.dumps({
                            "compiledCsql": comp.get("compiledCsql"),
                            "quarantined": True,
                            "logsource": comp.get("logsource") or {},
                            "tags": comp.get("tags") or [],
                        }),
                        severity=comp.get("severity") or "medium",
                        status="DISABLED",
                        mitre_tactics=json.dumps(comp.get("mitreTactics") or ["Execution"]),
                        mitre_techniques=json.dumps(comp.get("mitreTechniques") or []),
                        technique_id=comp.get("techniqueId"),
                        author="CTI Quarantined (SigmaHQ)",
                    )
                    db.add(row)
                    imported.append({"id": rule_id, "name": row.name, "status": "DISABLED", "quarantined": True})
                else:
                    imported.append({"id": existing.id, "name": existing.name, "status": existing.status, "deduplicated": True})
            except Exception as exc:
                rejected.append({"error": str(exc)})

        sync_row = CTIFeedSyncModel(
            org_id=org_id,
            provider="SIGMA_HQ",
            feed_version="sigma-2.0-quarantined",
            source_url=source_label,
            record_count=len(imported),
            new_count=sum(1 for i in imported if not i.get("deduplicated")),
            expired_count=len(rejected),
            payload_sha256=digest,
            status="SYNCED",
            snapshot_json=json.dumps({"imported": imported, "rejected": rejected}),
        )
        db.add(sync_row)
        db.commit()
        return {
            "syncId": sync_row.id,
            "quarantined": True,
            "importedCount": len(imported),
            "rejectedCount": len(rejected),
            "rules": imported,
            "rejected": rejected,
        }

    def match_retained_events(
        self,
        db: Session,
        org_id: str = "ORG-CYBERSHARK",
        *,
        limit: int = 1000,
    ) -> Dict[str, Any]:
        """Scan hot retained EventStore logs for IOC hits from active ThreatIntelligenceModel indicators."""
        indicators = (
            db.query(ThreatIntelligenceModel)
            .filter(ThreatIntelligenceModel.org_id == org_id)
            .all()
        )
        events, total_scanned = event_store.query_events(org_id=org_id, limit=limit)
        by_val = {str(ind.indicator).strip().lower(): ind for ind in indicators if ind.indicator}

        matches: List[Dict[str, Any]] = []
        for ev in events:
            candidates = {
                str(ev.get("sourceIp") or ev.get("src_ip") or "").strip().lower(),
                str(ev.get("destIp") or ev.get("dst_ip") or "").strip().lower(),
                str(ev.get("fileHash") or ev.get("sha256") or "").strip().lower(),
                str(ev.get("domain") or "").strip().lower(),
                str(ev.get("url") or "").strip().lower(),
            }
            candidates.discard("")
            msg_lower = str(ev.get("message") or "").lower()
            hit_ind = None
            for cand in candidates:
                if cand in by_val:
                    hit_ind = by_val[cand]
                    break
            if not hit_ind:
                for val_lower, ind_obj in by_val.items():
                    if len(val_lower) >= 7 and val_lower in msg_lower:
                        hit_ind = ind_obj
                        break
            if hit_ind:
                matches.append({
                    "eventId": ev.get("id"),
                    "host": ev.get("host"),
                    "timestamp": ev.get("timestamp"),
                    "indicatorId": hit_ind.id,
                    "indicator": hit_ind.indicator,
                    "indicatorType": hit_ind.indicator_type,
                    "source": hit_ind.source,
                    "severity": hit_ind.severity,
                })
        return {
            "orgId": org_id,
            "eventsScanned": len(events),
            "totalRetained": total_scanned,
            "indicatorsChecked": len(indicators),
            "matchCount": len(matches),
            "matches": matches[:100],
        }

    def sync_due_feeds(self, trigger: str = "scheduler") -> Dict[str, Any]:
        """Background sync tick runnable cleanly without any open browser session."""
        db = SessionLocal()
        try:
            org_id = "ORG-CYBERSHARK"
            kev = self.sync_cisa_kev(db, org_id=org_id, limit=50, actor=trigger)
            epss = self.sync_first_epss(db, org_id=org_id, actor=trigger)
            retromatch = self.match_retained_events(db, org_id=org_id, limit=500)
            return {
                "trigger": trigger,
                "cisaKevStatus": kev.get("status"),
                "firstEpssStatus": epss.get("status"),
                "retromatchHits": retromatch.get("matchCount", 0),
            }
        finally:
            db.close()


cti_sync_service = CTISyncService()
