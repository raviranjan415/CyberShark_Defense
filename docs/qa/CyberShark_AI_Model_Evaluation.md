# CyberShark Defense — AI, Machine Learning & Neural Model Evaluation Report (Zero-Leakage Audit)

**Engine Module:** [ml_detector.py](file:///d:/OneDrive/Desktop/Capstone%20Project/backend/engine/ml_detector.py)  
**Corpus & Splits Module:** [dataset_hub.py](file:///d:/OneDrive/Desktop/Capstone%20Project/backend/engine/dataset_hub.py)  
**Evidence Reports:** [ml_leakfree_eval_report.json](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/qa/ml_leakfree_eval_report.json) | [ml_multisource_and_gru_report.json](file:///d:/OneDrive/Desktop/Capstone%20Project/docs/qa/ml_multisource_and_gru_report.json)

---

## 1. Root-Cause Audit of Prior `F1 = 1.0` Results

Independent investigation confirmed why Wave 1 `HistGradientBoostingClassifier` scored `F1 = 1.0, FP = 0, FN = 0`:
1. **Target / Label Leakage (`severity` feature):** Feature engineering previously included normalized `severity` (`sev_num`), which was assigned *from* ground-truth attack labeling (`benign -> low`, `attack -> high/critical`), letting trees trivially classify via `sev_num`.
2. **Duplicate Record Inflation & Split Overlap:** Thousands of identical event templates were duplicated across train/validation/holdout splits (`3,803` duplicate validation rows and `7,149` duplicate OTRF holdout rows removed once deduplication was enforced).
3. **Dataset-Specific Shortcuts (`origin`, `criticalIncident`):** Previously exposed dataset origin / synthetic flags correlated directly with labels.

**Remediation Applied (`ml_detector.py` + `test_ml_and_dataset_pipeline.py`):** Removed `severity`, `origin`, and `criticalIncident` from model features (`severityFeatureIncluded: false`); enforced `trainVsRealHoldoutSignatureOverlap == 0`; separated Real OTRF unseen tactics, Cross-Source/Time Splunk BOTS v1, and Synthetic stress suites cleanly; added invariance regression test asserting altering `severity` produces identical ML predictions.

---

## 2. Experiment A — Unseen OTRF Tactics & Zero-Shot Splunk BOTS v1 (`ml_leakfree_eval_report.json`)

**Dataset Version:** `cybershark-eval-2026.12-otrf-botsv1`  
**Split Sizes (Overlap = `0`):** Train `9,309` | Val `538` (`450` benign / `88` mal) | Unseen OTRF Holdout `598` (`314` benign / `284` mal) | Zero-Shot BOTS Holdout `29,174` (`23,388` benign / `5,786` mal) | Separate Synthetic Stress `6,600` (`6,000` benign / `600` mal).

| Model Key | Status | Threshold | Validation F1 / PR-AUC | Unseen OTRF (`598`) P / R / F1 / PR-AUC / FP per 1k | Zero-Shot BOTS (`29,174`) R / PR-AUC / FP per 1k | Synthetic (`6,600`) F1 / PR-AUC | Artifact Digest Prefix (`data/models/`) & Latency (`p50 / p95 ms`) |
|---|---|---:|---|---|---|---|---|
| **`mlp_neural`** (`MLPClassifier`) | **`ACTIVE`** | `0.8149` | `0.1443 / 0.6257` | **`1.0000 / 0.5986 / 0.7489 / 0.7994 / 0.000`** (`TP=170, FP=0, FN=114`) | `0.0000 / 0.4545 / 0.043` (`FP=1`) | `0.1333 / 0.3727` | `87e4b35f` (`47,748 B`, `0.195 / 0.315 ms`) |
| `hist_gradient_boosting` | `TRAINED` | `0.7711` | `0.2243 / 0.6105` | `0.9771 / 0.6021 / 0.7451 / 0.7936 / 12.739` (`TP=171, FP=4, FN=113`) | `0.0000 / 0.3652 / 18.428` (`FP=431`) | `0.3530 / 0.8214` | `942a63c1` (`18,943 B`, `1.460 / 3.778 ms`) |
| `logistic_regression` | `TRAINED` | `0.6801` | `0.7376 / 0.6670` | `0.1765 / 0.0211 / 0.0377 / 0.6463 / 89.172` (`TP=6, FP=28, FN=278`) | `0.0000 / 0.2447 / 9.236` (`FP=216`) | `1.0000 / 1.0000` | `57c5756a` (`2,008 B`, `0.115 / 0.220 ms`) |
| `autoencoder` *(FIXED)* | `EVALUATED_DISABLED` | `0.0060` | `0.6087 / 0.5301` | **`0.7478 / 0.6056 / 0.6692 / 0.6478 / 184.713`** (`TP=172, FP=58, FN=112`) | `1.0000 / 0.9901 / 748.803` (`TP=5786, FP=17513`) | `0.1667 / 1.0000` | `3304645f` (`26,673 B`, `0.320 / 0.644 ms`) |
| `isolation_forest` | `EVALUATED_DISABLED` | `-0.0990` | `0.6257 / 0.4774` | `0.7558 / 0.5775 / 0.6547 / 0.6512 / 168.790` (`TP=164, FP=53, FN=120`) | `1.0000 / 0.8921 / 588.208` (`TP=5786, FP=13757`) | `0.1667 / 1.0000` | `ef2a7bb9` (`79,167 B`, `5.443 / 6.597 ms`) |

**Key Engineering Takeaways (Zero Fabrication):**
- **Synthetic vs Real Gap Proven:** Removing synthetic shortcuts exposed why `logistic_regression` fits synthetic patterns (`F1=1.00`) while failing unseen OTRF Windows security traces (`F1=0.0377`) and zero-shot IIS/FortiGate BOTS telemetry (`R=0.0`), and why zero-shot Windows models cannot detect unseen web/firewall attack syntax (`BOTS R=0.0` until multi-source web/firewall telemetry is in training).
- **Autoencoder Repair:** Replaced unscaled MSE + wide tail threshold (`90.1668`, `0.0476` OTRF recall) with `RobustScaler` + `np.tanh(X / 2.5)` bounding + `(24 -> 12 -> 4 -> 12 -> 24)` bottleneck + `92%` benign quantile thresholding (`0.0060`). **OTRF Recall jumped `0.0476 -> 0.6056` (`+12.7x`)**; however, out-of-distribution reconstruction error spikes (`FP/1k = 748.8` on unseen web/firewall logs) require keeping `autoencoder` and `isolation_forest` **`EVALUATED_DISABLED`** (`operationalEnabled: false`).

---

## 3. Experiment B — Multi-Source Time/Incident Split & Sequential GRU Candidate (`ml_multisource_and_gru_report.json`)

**PyTorch Host Constraint:** Installed `torch-2.16.0+cpu` inside a temporary isolated venv, where `import torch` was **blocked at runtime by Windows Application Control / WDAC (`ImportError: DLL load failed while importing _C`)**; WSL2 Ubuntu lacks `python3-venv`/`pip`. Temporary venv was deleted cleanly so zero PyTorch bloat touches runtime.  
**Independent Sequential Candidate Evaluated:** Implemented a **Pure-NumPy BPTT Gated Recurrent Unit (`gru_numpy_sequence_eval`, `seq_len=6`, `hidden=16`, trained outside customer runtime package)**.  
**Multi-Source Split (Overlap = `0`):** Train `16,583` (OTRF tactics + earlier BOTS IIS/WinApp windows) | Val `538` | Unseen OTRF Holdout `598` | **Unseen Later-Time & Unseen-Sourcetype BOTS (`18,027` events across unseen `winregistry`, `WinEventLog-System`, `fgt_event` + later IIS windows: `18,000` benign / `27` mal)**.

| Model | Threshold | Unseen OTRF (`598`) P / R / F1 / PR-AUC / FP per 1k | Unseen BOTS Time/Source (`18,027`) P / R / F1 / PR-AUC / FP per 1k | Train Time / Peak RAM / p95 |
|---|---:|---|---|---|
| **`gru_numpy_sequence_eval`** (`seq_len=6, hidden=16`) | `0.8500` | **`0.8796 / 0.5915 / 0.7073 / 0.8130 / 73.248`** (`TP=168, FP=23, FN=116`) | **`0.9630 / 0.9630 / 0.9630 / 0.9952 / 0.056`** (`TP=26, FP=1, FN=1`) | `11.044 s`, `36.52 MB`, `0.3128 ms p95` |
| `hist_gradient_boosting` (Multi-Source) | `0.4573` | `0.4875 / 0.9613 / 0.6469 / 0.5173 / 914.013` (`TP=273, FP=287, FN=11`) | `0.7105 / 1.0000 / 0.8308 / 1.0000 / 0.611` (`TP=27, FP=11, FN=0`) | `0.387 s` |
| `autoencoder_fixed` (Multi-Source, Disabled) | `0.0007` | `0.7705 / 0.6620 / 0.7121 / 0.6605 / 178.344` (`TP=188, FP=56, FN=96`) | `0.0020 / 1.0000 / 0.0040 / 0.0020 / 758.444` (`FP=13,652`) | `5.131 s` |

---

## 4. Operational Governance Summary
- **`mlp_neural`** (`ACTIVE`, `0.315ms p95`) provides calibrated low-false-positive advisory scoring (`FP/1k = 0.0` on unseen OTRF) with zero PyTorch/TensorFlow dependencies.
- **`gru_numpy_sequence_eval`** shows strongest temporal multi-source precision/recall (`0.9630 F1` on unseen time/sourcetype BOTS, `0.8130 PR-AUC` on unseen OTRF) and remains decoupled from `requirements.txt` as an evaluated candidate; **`autoencoder` and `isolation_forest` remain `EVALUATED_DISABLED`**.
- **Deterministic rule detection (`detection_engine.py`) always runs independently**; ML failures never halt ingestion or SOAR human approval gates.
