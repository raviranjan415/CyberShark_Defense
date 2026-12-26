# Detection Engine Accuracy, FP/FN & Rule Governance Evaluation (B08 & Section 8)

- **Live Staging Accuracy Test (`B08`):**
  - Attack Groups Sent: SSH Brute Force Threshold + Sequence (`LNX-*`), Encoded PowerShell `-enc` & Mimikatz `sekurlsa::` (`WIN-*`), and Dynamic Watchlist IOC IP (`FW-*`) — **3/3 detected** (`attack_hosts=['FW-5F24B1', 'LNX-5F24B1', 'WIN-5F24B1']`).
  - Benign Baseline Events Tested: `10` (routine 4624 logon, single 4625 typo below threshold, benign `-Encoding UTF8`, nginx HTTP 200, MsMpEng Defender LSASS read, cron/systemd/DNS) — **0/10 false positives (`0.0%` baseline FP rate)**.
- **Unit Benchmark Suite (`tests/test_stage7_fp_fn_and_pipeline_validation.py`):** Passed cleanly in unsandboxed verification (`5 passed` across Stage 7 + installer E2E).
- **Worker Restart Deduplication (`test_b08_detection_worker_restart_dedup`):** Clearing in-memory `_dedup_cache` and replaying identical event ID triggers DB overlap check inside `_fire_alert()` and produces **0** duplicate alerts (`after == before + 1`).
- **Rule Semantic Versioning & Backtest Gate:** Create -> `v1.0.0`; update -> `v1.0.1`; feedback proposal apply before backtest rejected with `HTTP 400`; backtest (`200`) unlocks apply (`200`) and rollback (`200`).
