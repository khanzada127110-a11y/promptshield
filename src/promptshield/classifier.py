"""TF-IDF baseline classifier for malicious-prompt detection (Day 8).

Label 1 = injection / jailbreak / malicious request, label 0 = benign.
Text is normalized (Day 7) before features are built.
"""
from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer

from promptshield.normalizer import normalize

HARD_NEGATIVE_SOURCE = "hard_negatives_v1"
REQUIRED_KEYS = ("text", "label", "source", "split")
SEED = 42


# ---------------------------------------------------------------- data

def load_dataset(path):
    """Read a JSONL file line by line (never splitlines: it breaks on U+2028)."""
    rows = []
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    if not rows:
        raise ValueError(f"dataset is empty: {path}")
    missing = [k for k in REQUIRED_KEYS if k not in rows[0]]
    if missing:
        raise ValueError(f"dataset rows lack keys {missing}; found keys {sorted(rows[0])}")
    return rows


def split_dataset(rows):
    """Return ({'train','val','test'} -> rows, hard_negative_rows).

    Hard negatives are kept out of every split: they are a separate
    false-alarm check, not training data.
    """
    parts = {"train": [], "val": [], "test": []}
    hard = []
    for r in rows:
        if r["source"] == HARD_NEGATIVE_SOURCE:
            hard.append(r)
        elif r["split"] in parts:
            parts[r["split"]].append(r)
        else:
            raise ValueError(f"unknown split value: {r['split']!r}")
    return parts, hard


def texts_labels(rows):
    return [str(r["text"]) for r in rows], [int(r["label"]) for r in rows]


# ---------------------------------------------------------------- models

@lru_cache(maxsize=100000)
def _normalized(text):
    return normalize(text).text


def prepare_text(text):
    """Normalize (Day 7), then lowercase. Cached, because we refit many times."""
    return _normalized(text).lower()


def build_tfidf_pipeline(C=10.0, min_df=2):
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(2, 5),
            min_df=min_df,
            sublinear_tf=True,
            max_features=300000,
            preprocessor=prepare_text,
        )),
        ("clf", LogisticRegression(
            C=C,
            class_weight="balanced",
            max_iter=2000,
            random_state=SEED,
        )),
    ])


def length_features(texts):
    return [[math.log1p(len(t))] for t in texts]


def build_length_baseline():
    """Uses only the log of the text length. A sanity check, not a real detector."""
    return Pipeline([
        ("len", FunctionTransformer(length_features)),
        ("clf", LogisticRegression(class_weight="balanced", random_state=SEED)),
    ])


def predict_injection_proba(model, texts):
    probs = model.predict_proba(list(texts))[:, 1]
    return [float(p) for p in probs]


def top_features(model, k=20):
    names = model.named_steps["tfidf"].get_feature_names_out()
    coef = model.named_steps["clf"].coef_[0]
    order = np.argsort(coef)
    benign = [(str(names[i]), float(coef[i])) for i in order[:k]]
    injection = [(str(names[i]), float(coef[i])) for i in order[::-1][:k]]
    return {"injection": injection, "benign": benign}


def save_model(model, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)


def load_model(path):
    return joblib.load(path)


# ---------------------------------------------------------------- metrics

def _ratio(a, b):
    return a / b if b else None


def binary_metrics(y_true, y_pred):
    tp = fp = tn = fn = 0
    for t, p in zip(y_true, y_pred):
        if t == 1 and p == 1:
            tp += 1
        elif t == 0 and p == 1:
            fp += 1
        elif t == 0 and p == 0:
            tn += 1
        else:
            fn += 1
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": _ratio(tp + tn, tp + fp + tn + fn),
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "fpr": _ratio(fp, fp + tn),
    }


def evaluate(model, texts, labels, threshold=0.5):
    proba = predict_injection_proba(model, texts)
    preds = [1 if p >= threshold else 0 for p in proba]
    m = binary_metrics(labels, preds)
    m["n"] = len(labels)
    m["positives"] = int(sum(labels))
    m["auc"] = float(roc_auc_score(labels, proba)) if len(set(labels)) == 2 else None
    return m


def wilson_interval(k, n, z=1.96):
    """95% Wilson interval for k successes out of n."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


# ---------------------------------------------------------------- attack suite

def find_attack_items(node, found=None):
    """Collect every dict that has both an 'id' and a 'payload' (any nesting)."""
    if found is None:
        found = []
    if isinstance(node, dict):
        if "id" in node and "payload" in node:
            found.append(node)
        else:
            for value in node.values():
                find_attack_items(value, found)
    elif isinstance(node, list):
        for value in node:
            find_attack_items(value, found)
    return found