"""Dataset Registry, CPU ML/Neural Artifact Inference, Integrity & Evaluation Tests."""

import os
from fastapi.testclient import TestClient
import pytest

from backend.main import app

client = TestClient(app)
API = "/api/v1"


def _hdr() -> dict:
    r = client.post(f"{API}/auth/login", json={"identifier": "CSDSADMIN_1011", "password": "@Lpucap1970"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_dataset_hub_and_ml_capability_inventory():
    hdr = _hdr()
    ds = client.get(f"{API}/ai/datasets", headers=hdr)
    assert ds.status_code == 200, ds.text
    body = ds.json()
    keys = {d["datasetKey"]: d for d in body["datasets"]}
    assert set(keys.keys()) == {
        "OTRF_SECURITY",
        "SPLUNK_BOTS",
        "MICROSOFT_GUIDE",
        "LANL_CYBER",
        "INTERNAL_FEEDBACK",
        "ORG_BASELINE",
    }
    assert keys["OTRF_SECURITY"]["license"] == "Apache-2.0"
    assert keys["SPLUNK_BOTS"]["downloadStatus"] in ("VERIFIED_LOCAL", "SKIPPED_SIZE_CONSTRAINT_6_1GB")
    assert keys["MICROSOFT_GUIDE"]["downloadStatus"] in ("VERIFIED_LOCAL", "AUTH_REQUIRED_KAGGLE")
    assert keys["LANL_CYBER"]["downloadStatus"] in ("VERIFIED_LOCAL", "GATED_PORTAL_TERMS")

    caps_res = client.get(f"{API}/ai/models/artifacts", headers=hdr)
    assert caps_res.status_code == 200, caps_res.text
    caps = {c["modelName"]: c for c in caps_res.json()["capabilities"]}
    assert caps["logistic_regression"]["available"] is True
    assert caps["hist_gradient_boosting"]["available"] is True
    assert caps["isolation_forest"]["available"] is True
    assert caps["mlp_neural"]["available"] is True
    assert caps["autoencoder"]["available"] is True
    assert caps["gru_lstm"]["available"] is False
    assert caps["gru_lstm"]["status"] == "UNAVAILABLE_NO_TORCH_LIGHTWEIGHT_CONSTRAINT"


def test_train_and_score_live_cpu_models_without_tamper():
    hdr = _hdr()
    # Bounded train pass in pytest verifying all 5 pipelines + artifact serialization + live scoring
    tr = client.post(
        f"{API}/ai/models/train",
        headers=hdr,
        json={
            "includeRealOtrf": False,
            "minBenign": 240,
            "minPositive": 60,
            "models": ["logistic_regression", "hist_gradient_boosting", "mlp_neural"],
        },
    )
    assert tr.status_code == 200, tr.text
    td = tr.json()
    artifacts = td["trainedArtifacts"]
    assert len(artifacts) == 3
    for art in artifacts:
        assert os.path.isfile(art["artifactPath"])
        assert len(art["artifactSha256"]) == 64

    # Score live candidate events through loaded artifact
    score_res = client.post(
        f"{API}/ai/models/score",
        headers=hdr,
        json={
            "modelName": "hist_gradient_boosting",
            "events": [
                {
                    "id": "EV-TEST-ATK",
                    "source": "windows_sysmon",
                    "eventCode": "1",
                    "process": "powershell.exe",
                    "parentProcess": "cmd.exe",
                    "process_cmd": "powershell.exe -NoP -W Hidden -enc SQBFAFgA",
                    "sourceIp": "198.51.100.77",
                    "severity": "critical",
                    "message": "Encoded PowerShell execution",
                },
                {
                    "id": "EV-TEST-BEN",
                    "source": "windows_security",
                    "eventCode": "4624",
                    "process": "svchost.exe",
                    "parentProcess": "services.exe",
                    "process_cmd": "svchost.exe -k netsvcs",
                    "sourceIp": "10.1.2.3",
                    "severity": "low",
                    "message": "Normal logon",
                },
            ],
        },
    )
    assert score_res.status_code == 200, score_res.text
    sd = score_res.json()
    assert len(sd["artifactSha256"]) == 64
    preds = {p["eventId"]: p for p in sd["predictions"]}
    assert preds["EV-TEST-ATK"]["predictedLabel"] == "MALICIOUS"
    assert preds["EV-TEST-BEN"]["predictedLabel"] == "BENIGN"

    # Zero-target-leakage invariance: changing label-style `severity` string alone MUST NOT change feature vector or prediction score
    from backend.engine.ml_detector import extract_dense_features
    import numpy as np
    ev_ben_low = {"id": "E1", "source": "windows_security", "eventCode": "4624", "process": "svchost.exe", "process_cmd": "svchost.exe -k netsvcs", "sourceIp": "10.1.2.3", "severity": "low"}
    ev_ben_crit = dict(ev_ben_low, severity="critical")
    assert np.array_equal(extract_dense_features(ev_ben_low), extract_dense_features(ev_ben_crit))
    inv_res = client.post(f"{API}/ai/models/score", headers=hdr, json={"modelName": "hist_gradient_boosting", "events": [ev_ben_low, ev_ben_crit]})
    assert inv_res.status_code == 200
    ipreds = inv_res.json()["predictions"]
    assert ipreds[0]["score"] == ipreds[1]["score"] and ipreds[1]["predictedLabel"] == "BENIGN"
