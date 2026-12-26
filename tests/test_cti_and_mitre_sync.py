"""Continuous Threat Intelligence (CTI), MITRE ATT&CK v20.2 Upgrade/Rollback & Scheduler Tests."""

import datetime
import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from backend.database.models import CTIFeedSyncModel, DetectionRuleModel, MITRECatalogSnapshotModel, MITREMappingModel, VulnerabilityModel
from backend.database.session import SessionLocal
from backend.engine.event_store import event_store
from backend.main import app

client = TestClient(app)
API = "/api/v1"
PW = "CtiQa!2026-Strong"


def _login(uid: str, password: str = PW) -> dict:
    r = client.post(f"{API}/auth/login", json={"identifier": uid, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def _hdr(sess: dict) -> dict:
    return {"Authorization": f"Bearer {sess['token']}"}


@pytest.fixture(scope="module")
def admin_hdr():
    return _hdr(_login("CSDSADMIN_1011", "@Lpucap1970"))


def test_cti_rbac_lkg_fallback_taxii_sigma_quarantine_and_retromatch(admin_hdr):
    # Create default L1 user (no THREAT_HUNTING by default)
    l1_uid = f"CTI_L1_{uuid.uuid4().hex[:6]}".upper()
    res = client.post(
        f"{API}/users",
        headers=admin_hdr,
        json={"userId": l1_uid, "name": l1_uid, "email": f"{l1_uid.lower()}@qa.local", "password": PW, "role": "L1_ANALYST"},
    )
    assert res.status_code == 200, res.text
    l1_hdr = _hdr(_login(l1_uid))
    assert client.get(f"{API}/threats", headers=l1_hdr).status_code == 403
    assert client.get(f"{API}/threats/cti/status", headers=l1_hdr).status_code == 403

    # Seed a matching local CVE vulnerability for ORG-CYBERSHARK
    test_cve = f"CVE-2026-{int(uuid.uuid4().hex[:4], 16):04d}"
    db = SessionLocal()
    try:
        db.add(VulnerabilityModel(
            id=f"VULN-{uuid.uuid4().hex[:6].upper()}",
            org_id="ORG-CYBERSHARK",
            cve_id=test_cve,
            title=f"Local test advisory {test_cve}",
            description="Created to test KEV enrichment",
            cvss_score=9.1,
            severity="critical",
            exploit_available=False,
            remediation_plan="Patch vendor package",
        ))
        db.commit()
    finally:
        db.close()

    # Sync CISA KEV payload -> marks matching CVE exploit_available=True
    kev_payload = {
        "catalogVersion": "2026.12.26",
        "dateReleased": "2026-12-26T00:00:00Z",
        "vulnerabilities": [
            {
                "cveID": test_cve,
                "vendorProject": "Acme",
                "product": "Gateway",
                "vulnerabilityName": "Acme Gateway Auth Bypass",
                "shortDescription": "Remote authentication bypass actively exploited in wild",
                "requiredAction": "Upgrade to >= 4.2.1",
                "dueDate": "2027-01-15",
                "knownRansomwareCampaignUse": "Known",
                "dateAdded": "2026-12-26",
            }
        ],
    }
    kev1 = client.post(f"{API}/threats/cti/sync/kev", headers=admin_hdr, json={"limit": 10, "payloadOverride": kev_payload})
    assert kev1.status_code == 200, kev1.text
    kd1 = kev1.json()
    assert kd1["status"] == "SYNCED"
    assert kd1["feedVersion"] == "2026.12.26"
    assert kd1["matchedLocalVulnerabilities"] >= 1

    # Verify DB exploit_available updated
    db = SessionLocal()
    try:
        vrow = db.query(VulnerabilityModel).filter(VulnerabilityModel.cve_id == test_cve).first()
        assert vrow is not None and vrow.exploit_available is True
    finally:
        db.close()

    # Repeat same KEV sync -> dedup: newCount must be 0
    kev2 = client.post(f"{API}/threats/cti/sync/kev", headers=admin_hdr, json={"limit": 10, "payloadOverride": kev_payload})
    assert kev2.status_code == 200
    assert kev2.json()["newCount"] == 0

    # Sync failure -> preserves Last-Known-Good (LKG) snapshot
    kev_fail = client.post(
        f"{API}/threats/cti/sync/kev",
        headers=admin_hdr,
        json={"limit": 5, "sourceUrl": "http://127.0.0.1:9/nonexistent-kev.json"},
    )
    assert kev_fail.status_code == 200
    kf = kev_fail.json()
    assert kf["status"] == "FAILED_FALLBACK_LKG"
    assert kf["fallbackUsed"] is True
    assert kf["lastKnownGoodVersion"] == "2026.12.26"

    # FIRST EPSS sync
    epss_res = client.post(
        f"{API}/threats/cti/sync/epss",
        headers=admin_hdr,
        json={
            "cves": [test_cve],
            "payloadOverride": {
                "status": "OK",
                "model_version": "epss-v2025.03",
                "data": [{"cve": test_cve, "epss": "0.9123", "percentile": "0.9942", "date": "2026-12-26"}],
            },
        },
    )
    assert epss_res.status_code == 200
    assert epss_res.json()["recordCount"] == 1
    assert epss_res.json()["scores"][0]["epss"] == pytest.approx(0.9123)

    # TAXII 2.1 bundle ingestion with 1 active IOC and 1 expired IOC
    bad_ip = f"198.51.100.{(uuid.uuid4().int % 200) + 10}"
    taxii_res = client.post(
        f"{API}/threats/cti/sync/taxii",
        headers=admin_hdr,
        json={
            "collectionUrl": "https://cti-test.invalid/taxii2/collections/1/objects/",
            "stixBundleOverride": {
                "spec_version": "2.1",
                "objects": [
                    {
                        "type": "indicator",
                        "name": "Active C2 Beacon",
                        "pattern": f"[ipv4-addr:value = '{bad_ip}']",
                        "valid_until": "2030-01-01T00:00:00Z",
                        "confidence": 92,
                        "labels": ["c2"],
                    },
                    {
                        "type": "indicator",
                        "name": "Expired Indicator",
                        "pattern": "[ipv4-addr:value = '203.0.113.250']",
                        "valid_until": "2020-01-01T00:00:00Z",
                        "confidence": 70,
                    },
                ],
            },
        },
    )
    assert taxii_res.status_code == 200, taxii_res.text
    td = taxii_res.json()
    assert td["recordCount"] == 1
    assert td["expiredCount"] == 1

    # Quarantined Sigma ingest -> valid rule created DISABLED; invalid YAML rejected safely
    sigma_yaml = """
title: QA Suspicious Encoded PowerShell Quarantine Test
id: qa-sigma-001
status: test
level: high
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    process|contains: powershell
    message|contains: -enc
  condition: selection
"""
    sig_res = client.post(
        f"{API}/threats/cti/sync/sigma",
        headers=admin_hdr,
        json={"yamlDocuments": [sigma_yaml, "not_valid: [yaml: missing"]},
    )
    assert sig_res.status_code == 200, sig_res.text
    sd = sig_res.json()
    assert sd["quarantined"] is True
    assert sd["importedCount"] == 1
    assert sd["rejectedCount"] == 1
    assert sd["rules"][0]["status"] == "DISABLED"

    # Retromatch over retained EventStore events
    ev = event_store.ingest_event({
        "orgId": "ORG-CYBERSHARK",
        "source": "firewall",
        "eventType": "OutboundConnection",
        "severity": "medium",
        "host": "HOST-RETRO-01",
        "sourceIp": bad_ip,
        "message": f"Firewall allowed outbound packet to {bad_ip}",
    })
    retro = client.post(f"{API}/threats/cti/retromatch", headers=admin_hdr)
    assert retro.status_code == 200, retro.text
    rd = retro.json()
    assert rd["matchCount"] >= 1
    assert any(m["indicator"] == bad_ip and m["eventId"] == ev["id"] for m in rd["matches"])

    # Status ledger check
    status_res = client.get(f"{API}/threats/cti/status", headers=admin_hdr)
    assert status_res.status_code == 200
    assert "CISA_KEV" in status_res.json()["providers"]
    assert "TAXII_STIX" in status_res.json()["providers"]


def test_mitre_live_upgrade_preserves_historical_mappings_and_rollback(admin_hdr):
    # Create historical MITRE mapping on canonical T1059 prior to upgrade
    map_res = client.post(
        f"{API}/mitre/mappings",
        headers=admin_hdr,
        json={
            "techniqueId": "T1059",
            "entityId": "INC-HIST-001",
            "entityType": "INCIDENT",
            "rationale": "Pre-upgrade historical mapping evidence",
            "evidenceRefs": ["EVD-HIST-1"],
        },
    )
    assert map_res.status_code == 200, map_res.text
    mapping_id = map_res.json()["id"]

    # Upgrade to v20.2 via synthetic STIX bundle (real live bundle also validated separately)
    bundle_v20 = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Command and Scripting Interpreter",
                "description": "Updated v20.2 description",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "x_mitre_platforms": ["Windows", "Linux", "macOS"],
                "x_mitre_data_sources": ["Process Creation", "Script Execution"],
            },
            {
                "type": "attack-pattern",
                "name": "AI Agent Prompt Hijack (v20.2 Test Entry)",
                "description": "Newer technique introduced after baseline snapshot",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1999"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "x_mitre_platforms": ["SaaS", "Linux"],
            },
        ],
    }
    up = client.post(
        f"{API}/mitre/upgrade-live",
        headers=admin_hdr,
        json={"targetVersion": "v20.2", "stixBundleOverride": bundle_v20},
    )
    assert up.status_code == 200, up.text
    upd = up.json()
    assert upd["status"] == "UPGRADED"
    assert upd["currentVersion"] == "v20.2"
    assert upd["historicalMappingsPreserved"] >= 1

    cov_after = client.get(f"{API}/mitre/coverage", headers=admin_hdr).json()
    assert "v20.2" in cov_after["frameworkVersion"]

    # Historical mapping still intact
    maps = client.get(f"{API}/mitre/mappings?entityId=INC-HIST-001", headers=admin_hdr).json()
    assert any(m["id"] == mapping_id for m in maps)

    # Rollback to prior snapshot (v15.1) -> restores catalog while preserving mappings
    rb = client.post(f"{API}/mitre/rollback", headers=admin_hdr, json={})
    assert rb.status_code == 200, rb.text
    rbd = rb.json()
    assert rbd["status"] == "ROLLED_BACK"
    assert rbd["restoredVersion"] == upd["previousVersion"]

    cov_rb = client.get(f"{API}/mitre/coverage", headers=admin_hdr).json()
    assert upd["previousVersion"] in cov_rb["frameworkVersion"]
    maps_after_rb = client.get(f"{API}/mitre/mappings?entityId=INC-HIST-001", headers=admin_hdr).json()
    assert any(m["id"] == mapping_id for m in maps_after_rb)


def test_stdlib_scheduler_status_and_trigger(admin_hdr):
    st = client.get(f"{API}/system-health/scheduler", headers=admin_hdr)
    assert st.status_code == 200, st.text
    body = st.json()
    assert body["implementation"] == "stdlib_asyncio"
    assert body["apschedulerRequired"] is False
    names = {j["name"] for j in body["jobs"]}
    assert {"retention_prune_7d", "scheduled_csql_rules", "cti_feed_sync", "storage_health_check"}.issubset(names)

    run_st = client.post(f"{API}/system-health/scheduler/run/storage_health_check", headers=admin_hdr)
    assert run_st.status_code == 200, run_st.text
    assert run_st.json()["status"] == "SUCCESS"
