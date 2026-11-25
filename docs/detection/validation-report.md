# CyberShark Detection — Validation Report

- **Context-Aware PowerShell Rule (`DET-PROC-001`):** Verified that benign administrative PowerShell (`Get-WinEvent` / `SCCM` / `CyberShark`) produces risk score < 55 and does NOT fire a critical alert, while malicious `-enc` + `downloadstring` + untrusted parent (`winword.exe`) fires with dynamic risk scoring (`tests/test_remediation_phase_8.py`).
- **Labelled Backtesting:** Verified TP/FP/FN/Precision/Recall/F1 calculation on labelled benign vs malicious datasets.
