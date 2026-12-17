"""Model comparison & Gate 1 evaluation utilities (Block A).

Compares candidate binary classifiers (e.g. TF-IDF vs E5 embeddings) on the
validation split using AUROC, F1, precision, recall, FPR, and recall at a
target false-positive rate (default FPR <= 1%).
"""
from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import roc_auc_score, roc_curve

from promptshield.classifier import binary_metrics


def threshold_at_target_fpr(
    labels: list[int] | np.ndarray,
    probs: list[float] | np.ndarray,
    max_fpr: float = 0.01,
) -> tuple[float, float, float]:
    """Return (threshold, achieved_recall, achieved_fpr) for FPR <= max_fpr.

    Picks the threshold on the ROC curve that maximizes recall subject to
    fpr <= max_fpr. Falls back to the lowest FPR threshold if none meets max_fpr.
    """
    y = np.asarray(labels, dtype=int)
    p = np.asarray(probs, dtype=float)
    if len(np.unique(y)) < 2:
        raise ValueError("Need both positive and negative labels to compute ROC.")

    fpr, tpr, thresholds = roc_curve(y, p)
    valid = np.where(fpr <= max_fpr)[0]
    if len(valid) > 0:
        best_idx = valid[int(np.argmax(tpr[valid]))]
    else:
        best_idx = int(np.argmin(fpr))

    thresh = float(thresholds[best_idx])
    if np.isinf(thresh):
        thresh = 1.0
    return thresh, float(tpr[best_idx]), float(fpr[best_idx])


def score_predictions(
    name: str,
    labels: list[int] | np.ndarray,
    probs: list[float] | np.ndarray,
    threshold: float = 0.5,
    max_fpr: float = 0.01,
) -> dict[str, Any]:
    """Compute full evaluation metrics for a model's probability predictions."""
    y = [int(v) for v in labels]
    p = [float(v) for v in probs]
    preds = [1 if v >= threshold else 0 for v in p]
    metrics = binary_metrics(y, preds)
    metrics["model"] = name
    metrics["threshold"] = float(threshold)
    metrics["n"] = len(y)
    metrics["positives"] = int(sum(y))
    metrics["auroc"] = (
        float(roc_auc_score(y, p)) if len(set(y)) == 2 else None
    )
    if len(set(y)) == 2:
        t_1pct, rec_1pct, fpr_1pct = threshold_at_target_fpr(
            y, p, max_fpr=max_fpr
        )
        metrics["threshold_at_1pct_fpr"] = t_1pct
        metrics["recall_at_1pct_fpr"] = rec_1pct
        metrics["achieved_fpr_at_1pct"] = fpr_1pct
    else:
        metrics["threshold_at_1pct_fpr"] = None
        metrics["recall_at_1pct_fpr"] = None
        metrics["achieved_fpr_at_1pct"] = None
    return metrics


def select_winner(
    results: list[dict[str, Any]],
    primary_metric: str = "recall_at_1pct_fpr",
    tie_breaker: str = "auroc",
) -> dict[str, Any]:
    """Pick the winning model dict by primary_metric, then tie_breaker."""
    if not results:
        raise ValueError("results cannot be empty")

    def _key(item: dict[str, Any]) -> tuple[float, float]:
        p = item.get(primary_metric)
        t = item.get(tie_breaker)
        return (
            float(p) if p is not None else -1.0,
            float(t) if t is not None else -1.0,
        )

    return max(results, key=_key)


def format_comparison_markdown(results: list[dict[str, Any]]) -> str:
    """Format a list of score_predictions() dicts as a Markdown table."""
    header = (
        "| Model | Threshold | AUROC | F1 | Precision | Recall | FPR | "
        "Recall @ <=1% FPR |\n"
        "|---|---:|---:|---:|---:|---:|---:|---:|"
    )
    rows = [header]
    for r in results:
        def _fmt(val: float | None) -> str:
            return f"{val:.4f}" if val is not None else "n/a"

        rows.append(
            f"| {r['model']} "
            f"| {r['threshold']:.3f} "
            f"| {_fmt(r.get('auroc'))} "
            f"| {_fmt(r.get('f1'))} "
            f"| {_fmt(r.get('precision'))} "
            f"| {_fmt(r.get('recall'))} "
            f"| {_fmt(r.get('fpr'))} "
            f"| {_fmt(r.get('recall_at_1pct_fpr'))} |"
        )
    return "\n".join(rows)
