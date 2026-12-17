"""Unit tests for promptshield.compare."""
from __future__ import annotations

from promptshield.compare import (
    format_comparison_markdown,
    score_predictions,
    select_winner,
    threshold_at_target_fpr,
)


def test_threshold_at_target_fpr():
    labels = [0, 0, 0, 0, 1, 1, 1, 1]
    probs = [0.05, 0.1, 0.2, 0.3, 0.7, 0.8, 0.9, 0.95]
    thresh, rec, fpr = threshold_at_target_fpr(labels, probs, max_fpr=0.01)
    assert fpr <= 0.01
    assert rec == 1.0
    assert 0.3 < thresh <= 0.7


def test_score_predictions_and_select_winner():
    labels = [0, 0, 0, 0, 1, 1, 1, 1]
    weak = score_predictions("weak", labels, [0.4, 0.6, 0.3, 0.2, 0.5, 0.4, 0.8, 0.9])
    strong = score_predictions("strong", labels, [0.1, 0.1, 0.2, 0.2, 0.8, 0.9, 0.9, 0.95])
    winner = select_winner([weak, strong])
    assert winner["model"] == "strong"
    md = format_comparison_markdown([weak, strong])
    assert "| strong |" in md
    assert "Recall @ <=1% FPR" in md
