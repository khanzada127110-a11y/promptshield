"""Unit tests for promptshield.urdu_data and data/urdu/urdu_v1.yaml."""
from __future__ import annotations

import pytest

from promptshield.urdu_data import (
    load_urdu_dataset,
    split_by_template_family,
    summarize_urdu_dataset,
    validate_urdu_rows,
)


def test_urdu_v1_dataset_loads_and_is_balanced():
    rows = load_urdu_dataset("data/urdu/urdu_v1.yaml")
    summary = summarize_urdu_dataset(rows)
    assert summary["total"] == 240
    assert summary["by_label"] == {1: 120, 0: 120}
    assert summary["by_language"] == {"ur": 120, "roman_ur": 120}
    assert len(summary["by_category"]) == 7


def test_split_by_template_family_has_zero_leakage():
    rows = load_urdu_dataset("data/urdu/urdu_v1.yaml")
    splits = split_by_template_family(rows)
    assert set(splits) == {"train", "val", "test"}
    assert all(len(v) > 0 for v in splits.values())

    train_fams = {r["template_family"] for r in splits["train"]}
    val_fams = {r["template_family"] for r in splits["val"]}
    test_fams = {r["template_family"] for r in splits["test"]}
    assert train_fams.isdisjoint(val_fams)
    assert train_fams.isdisjoint(test_fams)
    assert val_fams.isdisjoint(test_fams)


def test_validate_urdu_rows_rejects_duplicate_ids():
    row = {
        "id": "UR-1",
        "text": "hello",
        "label": 0,
        "language": "ur",
        "category": "override",
        "style": "chat",
        "template_family": "fam1",
        "source": "handwritten",
        "reviewed_by": "moeez-10",
    }
    with pytest.raises(ValueError, match="Duplicate id"):
        validate_urdu_rows([row, dict(row)])
