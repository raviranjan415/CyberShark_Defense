# CyberShark Defense — Multi-Model AI & Alert Fatigue Evaluation Report

## 1. Multi-Model Provider Architecture (`backend/engine/ai_providers.py`)
- Supported modular adapters: `openai`, `gemini`, `anthropic`, `ollama`, `private` (OpenAI-compatible), and `local` (deterministic grounded fallback).
- Secrets redacted via `redact_for_ai(...)` before remote transmission: JWT/Bearer tokens, AWS IAM keys (`AKIA*`), credit card numbers, SSNs, email addresses, and credential query parameters.
- Per-tenant encrypted provider API keys, response TTL caching (`AIResponseCacheModel`), token/latency/cost logging (`AIUsageMetricModel`), timeout bounding, and automatic fallback ensure external AI outages never stall SIEM/SOC operations.

## 2. Alert Fatigue & 6-Category Evaluation (`backend/engine/ai_evaluation.py`)
- Canonical evaluation taxonomy: `TRUE_POSITIVE`, `FALSE_POSITIVE`, `TRUE_NEGATIVE`, `FALSE_NEGATIVE`, `INSUFFICIENT_EVIDENCE`, `REQUIRES_HUMAN_REVIEW`.
- Separate `tuning` and `holdout` dataset splits support both alerted decisions (`TriageReviewModel`) and non-alerted ground-truth samples (`EvaluationSampleModel`) so false negatives and true negatives are empirically measurable.
- Exact metrics formulas enforced (`N/A` returned when denominator is zero):
  - `Precision = TP / (TP + FP)`
  - `Recall = TP / (TP + FN)`
  - `Specificity = TN / (TN + FP)`
  - `False Positive Rate = FP / (FP + TN)`
  - `False Negative Rate = FN / (FN + TP)`
  - `F1 Score = 2 * Precision * Recall / (Precision + Recall)`
  - `Accuracy = (TP + TN) / (TP + TN + FP + FN)`
- Model drift indicator compares tuning vs holdout F1 (`DRIFT_WARNING` when `holdoutF1 - tuningF1 < -0.10`). Model agreement is tracked strictly as advisory telemetry and never treated as ground truth.

## 3. Empirical Evaluation Results (Automated Holdout Fixture)
Measured inside `tests/test_phase2_ai_and_csql.py::test_phase2_ai_providers_redaction_and_6cat_evaluation`:
- Holdout sample composition: `TP=2`, `FP=1`, `TN=1`, `FN=1`, `INSUFFICIENT_EVIDENCE=1`, `REQUIRES_HUMAN_REVIEW=1`
- Observed Precision: `0.6667` (`2 / 3`)
- Observed Recall: `0.6667` (`2 / 3`)
- Observed Specificity: `0.5000` (`1 / 2`)
- Redaction validation: `AKIAIOSFODNN7EXAMPLE`, SSN `123-45-6789`, JWT Bearer token, and PII email stripped prior to adapter invocation.
- Live external LLM API benchmarks require configured provider credentials and network access (marked `BLOCKED` offline).
