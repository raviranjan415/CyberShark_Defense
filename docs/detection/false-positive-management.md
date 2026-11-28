# CyberShark Detection — False-Positive Management & Tuning Lifecycle

1. **Canonical Analyst Dispositions (`POST /api/v1/detections/feedback`):** `TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN_POSITIVE`, `EXPECTED_ADMIN_ACTIVITY`, `DUPLICATE_ALERT`, `INSUFFICIENT_EVIDENCE`, `NEEDS_FURTHER_INVESTIGATION`.
2. **No Auto-Suppression:** A single analyst marking an alert `FALSE_POSITIVE` never silently disables a rule.
3. **11-Step Governed Tuning:** Pattern identification $\rightarrow$ filter/logic proposal (`ModelFeedbackModel`) $\rightarrow$ labelled dataset backtest (`POST /detection-engine/rules/{id}/backtest`) $\rightarrow$ Precision/Recall/F1 check $\rightarrow$ Detection Engineer approval (`POST /detection-engine/proposals/{id}/apply`) $\rightarrow$ versioned rollout & rollback monitoring.
