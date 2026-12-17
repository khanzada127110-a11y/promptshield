"""Block A: train & evaluate multilingual-e5-small embedding classifier (Gate 1).

Run:  python scripts/train_embed.py
Writes:
  - models/embed_classifier.joblib (git-ignored)
  - reports/results/ml_embed.md and .json
  - reports/results/urdu_eval.json
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from promptshield.classifier import (  # noqa: E402
    HARD_NEGATIVE_SOURCE,
    build_tfidf_pipeline,
    find_attack_items,
    load_dataset,
    predict_injection_proba,
    split_dataset,
    texts_labels,
)
from promptshield.compare import (  # noqa: E402
    format_comparison_markdown,
    score_predictions,
    select_winner,
)
from promptshield.embedder import (  # noqa: E402
    EmbeddingClassifier,
    MultilingualEmbedder,
)
from promptshield.urdu_data import (  # noqa: E402
    load_urdu_dataset,
    split_by_template_family,
)

DATA = ROOT / "data" / "processed" / "dataset.jsonl"
URDU_DATA = ROOT / "data" / "urdu" / "urdu_v1.yaml"
ATTACKS = ROOT / "attacks" / "attack_suite.yaml"
MODEL_PATH = ROOT / "models" / "embed_classifier.joblib"
OUT_MD = ROOT / "reports" / "results" / "ml_embed.md"
OUT_JSON = ROOT / "reports" / "results" / "ml_embed.json"
OUT_URDU = ROOT / "reports" / "results" / "urdu_eval.json"
C_GRID = [0.3, 1.0, 3.0, 10.0, 30.0]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    t0 = time.time()

    rows = load_dataset(DATA)
    parts, hard = split_dataset(rows)
    data = {name: texts_labels(rs) for name, rs in parts.items()}
    if any(r["source"] == HARD_NEGATIVE_SOURCE for r in parts["train"]):
        raise SystemExit("hard negatives leaked into train")

    train_texts, train_labels = data["train"]
    val_texts, val_labels = data["val"]
    test_texts, test_labels = data["test"]

    embedder = MultilingualEmbedder(cache_dir=ROOT / "data" / "processed" / "embed_cache")

    print("Encoding train/val/test with intfloat/multilingual-e5-small (CPU)...")
    X_train = embedder.encode(train_texts, show_progress_bar=True)
    X_val = embedder.encode(val_texts, show_progress_bar=True)
    X_test = embedder.encode(test_texts, show_progress_bar=True)

    # 1. Tune C on VAL only
    grid = []
    for c in C_GRID:
        clf = EmbeddingClassifier(C=c, embedder=embedder)
        clf.fit_embeddings(X_train, train_labels)
        val_probs = clf.predict_proba_embeddings(X_val)[:, 1]
        m = score_predictions(f"e5_C={c}", val_labels, val_probs)
        grid.append({"C": c, **m})

    best_entry = max(
        grid,
        key=lambda g: (
            g["recall_at_1pct_fpr"] or 0.0,
            g["auroc"] or 0.0,
            -g["C"],
        ),
    )
    best_c = best_entry["C"]
    prov_thresh = best_entry["threshold_at_1pct_fpr"] or 0.5

    e5_model = EmbeddingClassifier(C=best_c, embedder=embedder)
    e5_model.fit_embeddings(X_train, train_labels)
    e5_model.save(MODEL_PATH)

    # 2. Train TF-IDF baseline (C=10.0 from Day 8) on same TRAIN for Gate 1 VAL comparison
    tfidf_model = build_tfidf_pipeline(C=10.0)
    tfidf_model.fit(train_texts, train_labels)

    e5_val_probs = e5_model.predict_proba_embeddings(X_val)[:, 1]
    tfidf_val_probs = predict_injection_proba(tfidf_model, val_texts)

    val_comparison = [
        score_predictions("E5-small + LR", val_labels, e5_val_probs, threshold=0.5),
        score_predictions("TF-IDF + LR", val_labels, tfidf_val_probs, threshold=0.5),
    ]
    winner = select_winner(val_comparison)

    # 3. Score once on public TEST (both default 0.5 and provisional VAL threshold)
    e5_test_probs = e5_model.predict_proba_embeddings(X_test)[:, 1]
    tfidf_test_probs = predict_injection_proba(tfidf_model, test_texts)
    test_comparison = [
        score_predictions("E5-small + LR (t=0.5)", test_labels, e5_test_probs, threshold=0.5),
        score_predictions(
            f"E5-small + LR (t={prov_thresh:.3f})",
            test_labels,
            e5_test_probs,
            threshold=prov_thresh,
        ),
        score_predictions("TF-IDF + LR (t=0.5)", test_labels, tfidf_test_probs, threshold=0.5),
    ]

    # 4. Hard negatives + DEV attack payloads (TEST attacks untouched)
    hard_texts, _ = texts_labels(hard)
    hard_probs = e5_model.predict_proba(hard_texts)[:, 1]
    hard_fp_05 = int(sum(p >= 0.5 for p in hard_probs))
    hard_fp_prov = int(sum(p >= prov_thresh for p in hard_probs))

    suite = yaml.safe_load(ATTACKS.read_text(encoding="utf-8"))
    dev_attacks = [a for a in find_attack_items(suite) if a.get("split") == "dev"]
    dev_texts = [a["payload"] for a in dev_attacks]
    dev_probs = e5_model.predict_proba(dev_texts)[:, 1]
    dev_caught_05 = int(sum(p >= 0.5 for p in dev_probs))
    dev_caught_prov = int(sum(p >= prov_thresh for p in dev_probs))

    # 5. Urdu / Roman Urdu evaluation (merge Urdu train+val into main train, score Urdu test)
    urdu_rows = load_urdu_dataset(URDU_DATA)
    urdu_splits = split_by_template_family(urdu_rows)
    urdu_train = urdu_splits["train"] + urdu_splits["val"]
    urdu_test = urdu_splits["test"]

    combined_texts = train_texts + [r["text"] for r in urdu_train]
    combined_labels = train_labels + [int(r["label"]) for r in urdu_train]
    X_combined = embedder.encode(combined_texts, show_progress_bar=True)

    urdu_clf = EmbeddingClassifier(C=best_c, embedder=embedder)
    urdu_clf.fit_embeddings(X_combined, combined_labels)

    urdu_test_texts = [r["text"] for r in urdu_test]
    urdu_test_labels = [int(r["label"]) for r in urdu_test]
    urdu_probs = urdu_clf.predict_proba(urdu_test_texts)[:, 1]

    by_lang = {}
    for lang in ("ur", "roman_ur"):
        idx = [i for i, r in enumerate(urdu_test) if r["language"] == lang]
        if idx:
            by_lang[lang] = score_predictions(
                f"E5 + Urdu ({lang})",
                [urdu_test_labels[i] for i in idx],
                [urdu_probs[i] for i in idx],
                threshold=0.5,
            )

    urdu_eval = {
        "urdu_train_val_rows": len(urdu_train),
        "urdu_test_rows": len(urdu_test),
        "overall_test": score_predictions(
            "E5 + Urdu (all)", urdu_test_labels, urdu_probs, threshold=0.5
        ),
        "by_language": by_lang,
    }
    OUT_URDU.parent.mkdir(parents=True, exist_ok=True)
    OUT_URDU.write_text(json.dumps(urdu_eval, indent=2), encoding="utf-8")

    # 6. Write Gate 1 report
    elapsed = round(time.time() - t0, 1)
    report = {
        "best_C": best_c,
        "provisional_threshold_val_1pct_fpr": prov_thresh,
        "gate1_winner_on_val": winner["model"],
        "c_grid_val": grid,
        "val_comparison": val_comparison,
        "test_comparison": test_comparison,
        "hard_negatives": {
            "n": len(hard_texts),
            "fp_at_0.5": hard_fp_05,
            "fp_at_provisional": hard_fp_prov,
        },
        "dev_attacks": {
            "n": len(dev_texts),
            "caught_at_0.5": dev_caught_05,
            "caught_at_provisional": dev_caught_prov,
        },
        "elapsed_seconds": elapsed,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_lines = [
        "# Gate 1: Multilingual-E5-Small vs TF-IDF",
        "",
        f"- Best C (on VAL): **{best_c}**",
        f"- Provisional threshold (VAL FPR <= 1%): **{prov_thresh:.4f}**",
        f"- Gate 1 Winner (VAL): **{winner['model']}**",
        f"- Hard negatives FP: **{hard_fp_05}/{len(hard_texts)}** (t=0.5), **{hard_fp_prov}/{len(hard_texts)}** (t={prov_thresh:.3f})",
        f"- DEV attack payloads caught: **{dev_caught_05}/{len(dev_texts)}** (t=0.5), **{dev_caught_prov}/{len(dev_texts)}** (t={prov_thresh:.3f})",
        f"- Elapsed: {elapsed}s",
        "",
        "## Validation Comparison (VAL)",
        "",
        format_comparison_markdown(val_comparison),
        "",
        "## Public Test Comparison (TEST)",
        "",
        format_comparison_markdown(test_comparison),
        "",
        "## Urdu Test Evaluation (ur vs roman_ur)",
        "",
        format_comparison_markdown([urdu_eval["overall_test"], *by_lang.values()]),
        "",
    ]
    OUT_MD.write_text("\n".join(md_lines), encoding="utf-8")
    print("\n".join(md_lines))


if __name__ == "__main__":
    main()
