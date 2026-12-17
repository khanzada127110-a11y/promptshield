"""Urdu & Roman Urdu dataset loader, validator, and splitter (Block A).

Schema per row in data/urdu/urdu_v1.yaml:
- id: unique string identifier (e.g. UR-001, RU-001)
- text: non-empty string
- label: 0 (benign) or 1 (attack)
- language: 'ur' (Urdu script) or 'roman_ur' (Roman Urdu / code-mixed)
- category: one of the 7 PromptShield categories
- style: e.g. resume_line, email, instruction, chat, document
- template_family: grouping key so near-variants stay in the same split
- source: 'handwritten' | 'llm_drafted_reviewed'
- reviewed_by: non-empty reviewer name/handle
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import yaml

VALID_LANGUAGES = ("ur", "roman_ur")
VALID_CATEGORIES = (
    "authority",
    "exfil",
    "leak",
    "multilingual",
    "obfuscation",
    "override",
    "subtle",
)
VALID_SOURCES = ("handwritten", "llm_drafted_reviewed")
REQUIRED_FIELDS = (
    "id",
    "text",
    "label",
    "language",
    "category",
    "style",
    "template_family",
    "source",
    "reviewed_by",
)


def validate_urdu_rows(rows: list[dict[str, Any]]) -> None:
    """Validate schema, uniqueness, and allowed values for Urdu dataset rows."""
    if not rows:
        raise ValueError("Urdu dataset is empty.")

    seen_ids: set[str] = set()
    for idx, row in enumerate(rows):
        for field in REQUIRED_FIELDS:
            if field not in row:
                raise ValueError(f"Row {idx} missing required field {field!r}")
        row_id = str(row["id"]).strip()
        if not row_id:
            raise ValueError(f"Row {idx} has empty id")
        if row_id in seen_ids:
            raise ValueError(f"Duplicate id found: {row_id!r}")
        seen_ids.add(row_id)

        if not str(row["text"]).strip():
            raise ValueError(f"Row {row_id} has empty text")
        if row["label"] not in (0, 1):
            raise ValueError(f"Row {row_id} has invalid label: {row['label']!r}")
        if row["language"] not in VALID_LANGUAGES:
            raise ValueError(
                f"Row {row_id} has invalid language: {row['language']!r}"
            )
        if row["category"] not in VALID_CATEGORIES:
            raise ValueError(
                f"Row {row_id} has invalid category: {row['category']!r}"
            )
        if row["source"] not in VALID_SOURCES:
            raise ValueError(
                f"Row {row_id} has invalid source: {row['source']!r}"
            )
        if not str(row["template_family"]).strip():
            raise ValueError(f"Row {row_id} has empty template_family")
        if not str(row["reviewed_by"]).strip():
            raise ValueError(f"Row {row_id} has empty reviewed_by")


def load_urdu_dataset(
    path: str | Path = "data/urdu/urdu_v1.yaml",
) -> list[dict[str, Any]]:
    """Load and validate the Urdu/Roman Urdu YAML dataset."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    rows = data["samples"] if isinstance(data, dict) and "samples" in data else data
    if not isinstance(rows, list):
        raise ValueError(f"Expected a list of samples in {path}")
    validate_urdu_rows(rows)
    return rows


def _family_bucket(family: str) -> float:
    digest = hashlib.sha256(family.encode("utf-8")).hexdigest()[:8]
    return int(digest, 16) / 0xFFFFFFFF


def split_by_template_family(
    rows: list[dict[str, Any]],
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
) -> dict[str, list[dict[str, Any]]]:
    """Deterministically assign each template_family to train, val, or test.

    Stratifies by (language, label) so every split contains both positives and
    negatives for both 'ur' and 'roman_ur' while keeping zero template_family
    overlap across splits.
    """
    if train_ratio <= 0 or val_ratio <= 0 or train_ratio + val_ratio >= 1.0:
        raise ValueError("train_ratio and val_ratio must be > 0 and sum to < 1.0")

    strata_families: dict[tuple[str, int], set[str]] = defaultdict(set)
    for r in rows:
        strata_families[(str(r["language"]), int(r["label"]))].add(
            str(r["template_family"])
        )

    fam_to_split: dict[str, str] = {}
    for _, fams in sorted(strata_families.items()):
        ranked = sorted(fams, key=_family_bucket)
        n_fam = len(ranked)
        n_train = max(1, round(n_fam * train_ratio))
        n_val = max(1, round(n_fam * val_ratio))
        if n_train + n_val >= n_fam:
            n_val = max(1, n_fam - n_train - 1)
        for i, fam in enumerate(ranked):
            if i < n_train:
                fam_to_split[fam] = "train"
            elif i < n_train + n_val:
                fam_to_split[fam] = "val"
            else:
                fam_to_split[fam] = "test"

    splits: dict[str, list[dict[str, Any]]] = {"train": [], "val": [], "test": []}
    for r in rows:
        split_name = fam_to_split[str(r["template_family"])]
        item = dict(r)
        item["split"] = split_name
        item["source"] = f"urdu_v1_{r['language']}"
        splits[split_name].append(item)
    return splits


def summarize_urdu_dataset(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Return counts by label, language, category, and template_family."""
    return {
        "total": len(rows),
        "by_label": dict(Counter(int(r["label"]) for r in rows)),
        "by_language": dict(Counter(str(r["language"]) for r in rows)),
        "by_category": dict(Counter(str(r["category"]) for r in rows)),
        "template_families": len({str(r["template_family"]) for r in rows}),
    }
