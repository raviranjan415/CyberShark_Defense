"""
CyberShark Defense Phase 2 — AI Alert Fatigue Evaluation & Performance Engine
Supports all 6 canonical evaluation categories (TRUE_POSITIVE, FALSE_POSITIVE,
TRUE_NEGATIVE, FALSE_NEGATIVE, INSUFFICIENT_EVIDENCE, REQUIRES_HUMAN_REVIEW),
separate tuning vs holdout datasets including non-alerted ground-truth events,
and exact confusion-matrix rates (N/A when denominator is zero).
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.database.models import (
    AIUsageMetricModel,
    AlertModel,
    EvaluationDatasetModel,
    EvaluationSampleModel,
    ModelPromotionModel,
    TriageReviewModel,
)

CANONICAL_EVAL_CATEGORIES = (
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "TRUE_NEGATIVE",
    "FALSE_NEGATIVE",
    "INSUFFICIENT_EVIDENCE",
    "REQUIRES_HUMAN_REVIEW",
)


def _safe_rate(num: float, den: float) -> Any:
    if den <= 0:
        return "N/A"
    return round(num / den, 4)


def compute_confusion_metrics(counts: Dict[str, int]) -> Dict[str, Any]:
    tp = int(counts.get("TRUE_POSITIVE", 0))
    fp = int(counts.get("FALSE_POSITIVE", 0))
    tn = int(counts.get("TRUE_NEGATIVE", 0))
    fn = int(counts.get("FALSE_NEGATIVE", 0))
    insuff = int(counts.get("INSUFFICIENT_EVIDENCE", 0))
    review = int(counts.get("REQUIRES_HUMAN_REVIEW", 0))

    precision = _safe_rate(tp, tp + fp)
    recall = _safe_rate(tp, tp + fn)
    specificity = _safe_rate(tn, tn + fp)
    fpr = _safe_rate(fp, fp + tn)
    fnr = _safe_rate(fn, fn + tp)
    if isinstance(precision, float) and isinstance(recall, float) and (precision + recall) > 0:
        f1 = round((2 * precision * recall) / (precision + recall), 4)
    else:
        f1 = "N/A"
    accuracy = _safe_rate(tp + tn, tp + tn + fp + fn)
    total_all = tp + fp + tn + fn + insuff + review
    abstention_rate = _safe_rate(insuff + review, total_all)

    return {
        "counts": {
            "truePositive": tp,
            "falsePositive": fp,
            "trueNegative": tn,
            "falseNegative": fn,
            "insufficientEvidence": insuff,
            "requiresHumanReview": review,
        },
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "falsePositiveRate": fpr,
        "falseNegativeRate": fnr,
        "f1Score": f1,
        "accuracy": accuracy,
        "abstentionRate": abstention_rate,
    }


def record_evaluation_sample(
    db: Session,
    org_id: str,
    *,
    dataset_split: str,
    ground_truth_label: str,
    predicted_label: str,
    evaluation_category: Optional[str] = None,
    event_id: Optional[str] = None,
    alert_id: Optional[str] = None,
    analyst_time_seconds: Optional[float] = None,
    ai_time_seconds: Optional[float] = None,
    model_version: str = "2.0.0",
    reviewed_by: Optional[str] = None,
    notes: Optional[str] = None,
) -> EvaluationSampleModel:
    split = (dataset_split or "holdout").strip().lower()
    if split not in ("tuning", "holdout"):
        raise ValueError("datasetSplit must be 'tuning' or 'holdout'")

    gt = (ground_truth_label or "").strip().upper()
    pred = (predicted_label or "").strip().upper()

    if evaluation_category:
        cat = evaluation_category.strip().upper()
    else:
        if pred == "INSUFFICIENT_EVIDENCE":
            cat = "INSUFFICIENT_EVIDENCE"
        elif pred == "REQUIRES_HUMAN_REVIEW":
            cat = "REQUIRES_HUMAN_REVIEW"
        elif gt == "MALICIOUS" and pred in ("ALERT_POSITIVE", "POSITIVE", "TP"):
            cat = "TRUE_POSITIVE"
        elif gt == "BENIGN" and pred in ("ALERT_POSITIVE", "POSITIVE", "FP"):
            cat = "FALSE_POSITIVE"
        elif gt == "BENIGN" and pred in ("NO_ALERT_NEGATIVE", "NEGATIVE", "TN"):
            cat = "TRUE_NEGATIVE"
        elif gt == "MALICIOUS" and pred in ("NO_ALERT_NEGATIVE", "NEGATIVE", "FN"):
            cat = "FALSE_NEGATIVE"
        else:
            cat = "REQUIRES_HUMAN_REVIEW"

    if cat not in CANONICAL_EVAL_CATEGORIES:
        raise ValueError(f"Unsupported evaluationCategory '{cat}'. Allowed: {', '.join(CANONICAL_EVAL_CATEGORIES)}")

    row = EvaluationSampleModel(
        id=f"EVS-{uuid.uuid4().hex[:8].upper()}",
        org_id=org_id,
        dataset_split=split,
        event_id=event_id,
        alert_id=alert_id,
        ground_truth_label=gt or "UNCERTAIN",
        predicted_label=pred or "REQUIRES_HUMAN_REVIEW",
        evaluation_category=cat,
        analyst_time_seconds=analyst_time_seconds,
        ai_time_seconds=ai_time_seconds,
        model_version=model_version or "2.0.0",
        reviewed_by=reviewed_by,
        notes=notes,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def compute_ai_performance_dashboard(
    db: Session,
    org_id: str,
    dataset_split: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build Section 4 AI Performance Dashboard metrics grounded strictly in stored
    evaluation samples (tuning/holdout), analyst triage reviews, alert totals, and AI usage metrics.
    """
    total_alerts = db.query(AlertModel).filter(AlertModel.org_id == org_id).count()
    sample_q = db.query(EvaluationSampleModel).filter(EvaluationSampleModel.org_id == org_id)
    if dataset_split and dataset_split.lower() in ("tuning", "holdout"):
        sample_q = sample_q.filter(EvaluationSampleModel.dataset_split == dataset_split.lower())
    samples = sample_q.all()

    reviews = db.query(TriageReviewModel).filter(TriageReviewModel.org_id == org_id).all()

    counts: Dict[str, int] = {k: 0 for k in CANONICAL_EVAL_CATEGORIES}
    analyst_times: List[float] = []
    ai_times: List[float] = []

    seen_alert_ids = set()
    for s in samples:
        counts[s.evaluation_category] = counts.get(s.evaluation_category, 0) + 1
        if s.alert_id:
            seen_alert_ids.add(s.alert_id)
        if s.analyst_time_seconds is not None:
            analyst_times.append(float(s.analyst_time_seconds))
        if s.ai_time_seconds is not None:
            ai_times.append(float(s.ai_time_seconds))

    if not dataset_split or dataset_split.lower() == "all":
        for r in reviews:
            if r.alert_id in seen_alert_ids:
                continue
            cat = getattr(r, "evaluation_category", None) or (
                "REQUIRES_HUMAN_REVIEW" if r.decision == "UNCERTAIN" else r.decision
            )
            if cat in counts:
                counts[cat] += 1
            if getattr(r, "analyst_time_seconds", None) is not None:
                analyst_times.append(float(r.analyst_time_seconds))
            if getattr(r, "ai_time_seconds", None) is not None:
                ai_times.append(float(r.ai_time_seconds))

    metrics = compute_confusion_metrics(counts)

    # Compute tuning vs holdout split comparison for model drift indicator
    tuning_counts = {k: 0 for k in CANONICAL_EVAL_CATEGORIES}
    holdout_counts = {k: 0 for k in CANONICAL_EVAL_CATEGORIES}
    for s in db.query(EvaluationSampleModel).filter(EvaluationSampleModel.org_id == org_id).all():
        if s.dataset_split == "tuning":
            tuning_counts[s.evaluation_category] = tuning_counts.get(s.evaluation_category, 0) + 1
        elif s.dataset_split == "holdout":
            holdout_counts[s.evaluation_category] = holdout_counts.get(s.evaluation_category, 0) + 1

    tuning_metrics = compute_confusion_metrics(tuning_counts)
    holdout_metrics = compute_confusion_metrics(holdout_counts)
    drift_indicator: Dict[str, Any] = {
        "status": "INSUFFICIENT_SPLIT_DATA",
        "driftDetected": False,
        "f1Delta": None,
        "tuningF1": tuning_metrics["f1Score"],
        "holdoutF1": holdout_metrics["f1Score"],
    }
    if isinstance(tuning_metrics["f1Score"], float) and isinstance(holdout_metrics["f1Score"], float):
        delta = round(holdout_metrics["f1Score"] - tuning_metrics["f1Score"], 4)
        drift_indicator["f1Delta"] = delta
        drift_indicator["driftDetected"] = delta < -0.1
        drift_indicator["status"] = "DRIFT_WARNING" if drift_indicator["driftDetected"] else "STABLE"

    # AI usage telemetry
    usage_rows = db.query(AIUsageMetricModel).filter(AIUsageMetricModel.org_id == org_id).all()
    total_calls = len(usage_rows)
    disagreements = sum(1 for u in usage_rows if u.models_disagreed)
    total_cost = round(sum(float(u.estimated_cost_usd or 0.0) for u in usage_rows), 6)
    total_tokens = sum(int(u.total_tokens or 0) for u in usage_rows)
    latencies = [float(u.latency_ms) for u in usage_rows if u.latency_ms is not None]
    avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else "N/A"
    cit_total = sum(int(u.citation_total or 0) for u in usage_rows)
    cit_valid = sum(int(u.citation_valid or 0) for u in usage_rows)
    citation_accuracy = _safe_rate(cit_valid, cit_total)
    disagreement_rate = _safe_rate(disagreements, total_calls)

    avg_analyst_sec = round(sum(analyst_times) / len(analyst_times), 2) if analyst_times else "N/A"
    avg_ai_sec = round(sum(ai_times) / len(ai_times), 2) if ai_times else "N/A"
    if isinstance(avg_analyst_sec, float) and isinstance(avg_ai_sec, float) and avg_analyst_sec > 0:
        saved_sec = round(avg_analyst_sec - avg_ai_sec, 2)
        saved_pct = round((saved_sec / avg_analyst_sec) * 100.0, 2)
    else:
        saved_sec = "N/A"
        saved_pct = "N/A"

    return {
        "orgId": org_id,
        "datasetSplit": dataset_split or "all",
        "totalAlerts": total_alerts,
        "confirmedTruePositives": metrics["counts"]["truePositive"],
        "confirmedFalsePositives": metrics["counts"]["falsePositive"],
        "confirmedTrueNegatives": metrics["counts"]["trueNegative"],
        "evaluatedFalseNegatives": metrics["counts"]["falseNegative"],
        "insufficientEvidence": metrics["counts"]["insufficientEvidence"],
        "requiresHumanReview": metrics["counts"]["requiresHumanReview"],
        "precision": metrics["precision"],
        "recall": metrics["recall"],
        "specificity": metrics["specificity"],
        "falsePositiveRate": metrics["falsePositiveRate"],
        "falseNegativeRate": metrics["falseNegativeRate"],
        "f1Score": metrics["f1Score"],
        "accuracy": metrics["accuracy"],
        "abstentionRate": metrics["abstentionRate"],
        "analystInvestigationTimeSeconds": avg_analyst_sec,
        "aiAssistedInvestigationTimeSeconds": avg_ai_sec,
        "estimatedTimeSavedSeconds": saved_sec,
        "estimatedTimeSavedPercent": saved_pct,
        "modelDisagreementRate": disagreement_rate,
        "aiResponseLatencyMs": avg_latency_ms,
        "aiProcessingCostUsd": total_cost,
        "totalTokens": total_tokens,
        "totalAiCalls": total_calls,
        "cacheHitCount": sum(1 for u in usage_rows if u.cache_hit),
        "fallbackCount": sum(1 for u in usage_rows if u.fallback_used),
        "evidenceCitationAccuracy": citation_accuracy,
        "modelDriftIndicators": drift_indicator,
        "splits": {
            "tuning": tuning_metrics,
            "holdout": holdout_metrics,
        },
        "note": "Model agreement is advisory telemetry only and is never treated as ground truth.",
    }


def create_versioned_dataset(
    db: Session,
    org_id: str,
    *,
    name: str,
    version: str,
    dataset_split: str,
    created_by: str,
) -> Dict[str, Any]:
    import hashlib, json as _json
    split_val = (dataset_split or "holdout").strip().lower()
    if split_val not in ("tuning", "holdout", "all"):
        raise ValueError("dataset_split must be 'tuning', 'holdout', or 'all'")
    q = db.query(EvaluationSampleModel).filter(EvaluationSampleModel.org_id == org_id)
    if split_val != "all":
        q = q.filter(EvaluationSampleModel.dataset_split == split_val)
    rows = q.order_by(EvaluationSampleModel.id.asc()).all()
    sample_ids = [r.id for r in rows]
    manifest = hashlib.sha256(_json.dumps({"orgId": org_id, "split": split_val, "sampleIds": sample_ids}, sort_keys=True).encode()).hexdigest()
    ds = EvaluationDatasetModel(
        org_id=org_id,
        name=name.strip(),
        version=version.strip() or "1.0.0",
        dataset_split=split_val,
        sample_count=len(sample_ids),
        sha256_manifest=manifest,
        sample_ids_json=_json.dumps(sample_ids),
        created_by=created_by,
    )
    db.add(ds)
    db.commit()
    db.refresh(ds)
    return ds.to_dict()


def evaluate_candidate_vs_baseline(
    db: Session,
    org_id: str,
    *,
    candidate_version: str,
    baseline_version: str,
    dataset_id: Optional[str] = None,
) -> Dict[str, Any]:
    import json as _json
    samples_q = db.query(EvaluationSampleModel).filter(EvaluationSampleModel.org_id == org_id)
    if dataset_id:
        ds = db.query(EvaluationDatasetModel).filter(EvaluationDatasetModel.id == dataset_id, EvaluationDatasetModel.org_id == org_id).first()
        if not ds:
            raise ValueError("Evaluation dataset not found in organization")
        allowed_ids = set(_json.loads(ds.sample_ids_json or "[]"))
        all_rows = [r for r in samples_q.all() if r.id in allowed_ids]
    else:
        all_rows = samples_q.all()

    def _counts_for(ver: str) -> Dict[str, Any]:
        subset = [r for r in all_rows if (r.model_version or "2.0.0") == ver]
        c = {k: 0 for k in CANONICAL_EVAL_CATEGORIES}
        for r in subset:
            c[r.evaluation_category] = c.get(r.evaluation_category, 0) + 1
        m = compute_confusion_metrics(c)
        m["sampleCount"] = len(subset)
        return m

    cand = _counts_for(candidate_version)
    base = _counts_for(baseline_version)
    cand_f1 = cand["f1Score"] if isinstance(cand["f1Score"], float) else 0.0
    base_f1 = base["f1Score"] if isinstance(base["f1Score"], float) else 0.0
    eligible = cand["sampleCount"] > 0 and cand_f1 >= base_f1
    promo = ModelPromotionModel(
        org_id=org_id,
        candidate_version=candidate_version,
        baseline_version=baseline_version,
        dataset_id=dataset_id,
        status="PENDING_APPROVAL" if eligible else "CANDIDATE_EVALUATED",
        candidate_metrics_json=_json.dumps(cand),
        baseline_metrics_json=_json.dumps(base),
        decision_note=(
            "Candidate met or exceeded baseline on held-out/org evaluation dataset; awaiting human approval."
            if eligible
            else "Candidate kept disabled: insufficient labelled samples or F1 did not improve baseline."
        ),
    )
    db.add(promo)
    db.commit()
    db.refresh(promo)
    return promo.to_dict()


def transition_model_promotion(
    db: Session,
    org_id: str,
    promotion_id: str,
    *,
    action: str,
    actor: str,
    note: str = "",
) -> Optional[Dict[str, Any]]:
    promo = db.query(ModelPromotionModel).filter(ModelPromotionModel.id == promotion_id, ModelPromotionModel.org_id == org_id).first()
    if not promo:
        return None
    act = (action or "").strip().lower()
    if act == "approve":
        cand_m = json.loads(promo.candidate_metrics_json or "{}")
        if int(cand_m.get("sampleCount") or 0) <= 0:
            raise ValueError("Cannot promote candidate without evaluated samples on this tenant dataset.")
        promo.status = "APPROVED_PROMOTED"
        promo.approved_by = actor
    elif act == "rollback":
        promo.status = "ROLLED_BACK"
        promo.approved_by = actor
    elif act == "reject":
        promo.status = "REJECTED"
        promo.approved_by = actor
    else:
        raise ValueError("Unsupported promotion transition")
    if note:
        promo.decision_note = note.strip()
    db.commit()
    db.refresh(promo)
    return promo.to_dict()
