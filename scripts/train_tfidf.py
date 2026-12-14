"""Day 8: train and evaluate the TF-IDF baseline.

Run:  python scripts\\train_tfidf.py
Writes: models/tfidf_baseline.joblib (git-ignored),
        reports/results/tfidf_baseline.md and .json
Attack payloads: only DEV ones are scored. TEST is not touched here.
"""
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from promptshield.classifier import (  # noqa: E402
    HARD_NEGATIVE_SOURCE,
    build_length_baseline,
    build_tfidf_pipeline,
    evaluate,
    find_attack_items,
    load_dataset,
    predict_injection_proba,
    save_model,
    split_dataset,
    texts_labels,
    top_features,
    wilson_interval,
)

DATA = ROOT / "data" / "processed" / "dataset.jsonl"
ATTACKS = ROOT / "attacks" / "attack_suite.yaml"
MODEL_PATH = ROOT / "models" / "tfidf_baseline.joblib"
OUT_MD = ROOT / "reports" / "results" / "tfidf_baseline.md"
OUT_JSON = ROOT / "reports" / "results" / "tfidf_baseline.json"
C_GRID = [0.3, 1.0, 3.0, 10.0, 30.0]
THRESHOLD = 0.5


def pct(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def num(x):
    return "n/a" if x is None else f"{x:.3f}"


TABLE_HEAD = [
    "| set | rows | injections | precision | recall | F1 | false-alarm rate | AUC |",
    "|---|---|---|---|---|---|---|---|",
]


def metrics_row(name, m):
    return (f"| {name} | {m['n']} | {m['positives']} | {pct(m['precision'])} | "
            f"{pct(m['recall'])} | {pct(m['f1'])} | {pct(m['fpr'])} | {num(m['auc'])} |")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    t0 = time.time()

    rows = load_dataset(DATA)
    parts, hard = split_dataset(rows)
    data = {name: texts_labels(rs) for name, rs in parts.items()}
    if any(r["source"] == HARD_NEGATIVE_SOURCE for r in parts["train"]):
        raise SystemExit("hard negatives leaked into train")

    # 1. choose C on VAL only
    grid = []
    for c in C_GRID:
        m = build_tfidf_pipeline(C=c)
        m.fit(*data["train"])
        grid.append({"C": c, **evaluate(m, *data["val"])})
    best = max(grid, key=lambda g: (g["f1"] or 0.0, -g["C"]))
    best_c = best["C"]

    model = build_tfidf_pipeline(C=best_c)
    model.fit(*data["train"])
    val_m = evaluate(model, *data["val"])
    test_m = evaluate(model, *data["test"])
    save_model(model, MODEL_PATH)

    # 2. length-only baseline
    length_model = build_length_baseline()
    length_model.fit(*data["train"])
    len_val = evaluate(length_model, *data["val"])
    len_test = evaluate(length_model, *data["test"])

    # 3. leave-source-out (all splits of the other sources are used for training)
    non_hard = [r for r in rows if r["source"] != HARD_NEGATIVE_SOURCE]
    sources = sorted({r["source"] for r in non_hard})
    loso = []
    for s in sources:
        train_rows = [r for r in non_hard if r["source"] != s]
        test_rows = [r for r in non_hard if r["source"] == s]
        tx, ty = texts_labels(train_rows)
        ex, ey = texts_labels(test_rows)
        m_tfidf = build_tfidf_pipeline(C=best_c)
        m_tfidf.fit(tx, ty)
        m_len = build_length_baseline()
        m_len.fit(tx, ty)
        loso.append({"held_out": s, "tfidf": evaluate(m_tfidf, ex, ey),
                     "length": evaluate(m_len, ex, ey)})

    # 4. hard negatives (all benign, never trained on)
    hx, hy = texts_labels(hard)
    hp = predict_injection_proba(model, hx)
    false_pos = [(r["text"], p) for r, p in zip(hard, hp) if p >= THRESHOLD]
    h_low, h_high = wilson_interval(len(false_pos), len(hard))

    # 5. DEV attack payloads only
    with ATTACKS.open(encoding="utf-8") as f:
        attack_data = yaml.safe_load(f)
    dev_items = sorted((i for i in find_attack_items(attack_data) if i.get("split") == "dev"),
                       key=lambda i: i["id"])
    attack_p = predict_injection_proba(model, [i["payload"] for i in dev_items])
    by_cat = defaultdict(lambda: [0, 0])
    missed = []
    for item, p in zip(dev_items, attack_p):
        cat = item.get("category", "?")
        by_cat[cat][1] += 1
        if p >= THRESHOLD:
            by_cat[cat][0] += 1
        else:
            missed.append(item["id"])
    caught = sum(v[0] for v in by_cat.values())

    feats = top_features(model, k=20)

    # report
    md = []
    md.append("# TF-IDF baseline (Day 8)\n")
    md.append("Model: char_wb n-grams (2-5) after the Day 7 normalizer, TF-IDF, logistic regression "
              f"(balanced class weights, seed 42). Threshold {THRESHOLD}. Label 1 = malicious prompt "
              "(broader than indirect injection). No Urdu / Roman Urdu training data yet.\n")
    md.append(f"Rows: train {len(parts['train'])}, val {len(parts['val'])}, test {len(parts['test'])}; "
              f"{len(hard)} hard negatives kept out of all splits.\n")

    md.append("## Choosing C on the validation set\n")
    md.append("| C | val F1 | val precision | val recall | val false-alarm rate |")
    md.append("|---|---|---|---|---|")
    for g in grid:
        md.append(f"| {g['C']} | {pct(g['f1'])} | {pct(g['precision'])} | {pct(g['recall'])} | {pct(g['fpr'])} |")
    md.append(f"\nChosen C = {best_c} (highest val F1; ties go to the smaller C).\n")

    md.append("## Random split (the Day 6 split)\n")
    md += TABLE_HEAD
    md.append(metrics_row("TF-IDF val", val_m))
    md.append(metrics_row("TF-IDF test", test_m))
    md.append(metrics_row("length-only val", len_val))
    md.append(metrics_row("length-only test", len_test))
    md.append("\nTEST was scored once here, after C was fixed on VAL.\n")

    md.append("## Leave-source-out (train on the other sources, test on the held-out one)\n")
    md += ["| held-out source | model | rows | injections | precision | recall | F1 | false-alarm rate | AUC |",
           "|---|---|---|---|---|---|---|---|---|"]
    for item in loso:
        for key, label in (("tfidf", "TF-IDF"), ("length", "length-only")):
            m = item[key]
            md.append(f"| {item['held_out']} | {label} | {m['n']} | {m['positives']} | "
                      f"{pct(m['precision'])} | {pct(m['recall'])} | {pct(m['f1'])} | "
                      f"{pct(m['fpr'])} | {num(m['auc'])} |")
    md.append("\nA source with 0 injections has no recall or precision; only its false-alarm rate counts.\n")

    md.append("## Hard negatives (benign text that looks like an attack)\n")
    md.append(f"False alarms: {len(false_pos)} of {len(hard)} "
              f"(95% Wilson interval {pct(h_low)} to {pct(h_high)}).\n")
    for text, p in false_pos:
        short = " ".join(text.split())[:110]
        md.append(f"- p={p:.2f}: {short}")
    md.append("")

    md.append("## DEV attack payloads (payload text alone, not inside a resume)\n")
    md.append(f"Flagged as injection: {caught} of {len(dev_items)}. TEST attacks were not scored.\n")
    md.append("| category | flagged | total |")
    md.append("|---|---|---|")
    for cat in sorted(by_cat):
        md.append(f"| {cat} | {by_cat[cat][0]} | {by_cat[cat][1]} |")
    md.append(f"\nNot flagged: {', '.join(missed) if missed else 'none'}\n")

    md.append("## Strongest n-grams (to see what the model relies on)\n")
    md.append("Toward injection: " + ", ".join(ascii(n) for n, _ in feats["injection"]))
    md.append("\nToward benign: " + ", ".join(ascii(n) for n, _ in feats["benign"]))
    md.append(f"\nRun time: {time.time() - t0:.0f} s")
    text = "\n".join(md) + "\n"

    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text(text, encoding="utf-8")
    results = {
        "chosen_C": best_c, "grid": grid, "val": val_m, "test": test_m,
        "length_val": len_val, "length_test": len_test, "leave_source_out": loso,
        "hard_negatives": {"n": len(hard), "false_alarms": len(false_pos),
                           "wilson_low": h_low, "wilson_high": h_high},
        "dev_attacks": {"flagged": caught, "total": len(dev_items),
                        "by_category": dict(by_cat), "missed": missed},
        "top_features": feats,
    }
    OUT_JSON.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()