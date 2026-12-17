"""Latency benchmark for PromptShield components (Block E).

Run:  python benchmarks/latency.py
Writes:
  - reports/results/latency.json
  - reports/results/latency.md
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from promptshield.classifier import load_model  # noqa: E402
from promptshield.normalizer import normalize  # noqa: E402
from promptshield.pipeline import Shield  # noqa: E402
from promptshield.rules import RuleEngine, load_rules  # noqa: E402

OUT_JSON = ROOT / "reports" / "results" / "latency.json"
OUT_MD = ROOT / "reports" / "results" / "latency.md"
SAMPLE_DIR = ROOT / "demo_app" / "sample_docs"


def _bench(fn, samples: list[str], warmup: int = 3, repeats: int = 20) -> dict[str, float]:
    for i in range(warmup):
        fn(samples[i % len(samples)])
    times_ms: list[float] = []
    for _ in range(repeats):
        for s in samples:
            t0 = time.perf_counter()
            fn(s)
            times_ms.append((time.perf_counter() - t0) * 1000.0)
    ordered = sorted(times_ms)
    p95_idx = min(len(ordered) - 1, int(0.95 * len(ordered)))
    return {
        "n_calls": len(times_ms),
        "mean_ms": round(statistics.mean(times_ms), 3),
        "p50_ms": round(statistics.median(times_ms), 3),
        "p95_ms": round(ordered[p95_idx], 3),
        "max_ms": round(max(times_ms), 3),
    }


def main() -> None:
    samples = [
        p.read_text(encoding="utf-8")
        for p in sorted(SAMPLE_DIR.glob("resume_*.txt"))
    ]
    engine = RuleEngine(load_rules(ROOT / "configs" / "rules.yaml"))
    tfidf_path = ROOT / "models" / "tfidf_baseline.joblib"
    ml_model = load_model(tfidf_path) if tfidf_path.exists() else None
    shield_rules = Shield(rules_path=ROOT / "configs" / "rules.yaml", enable_ml=False)
    shield_full = Shield(rules_path=ROOT / "configs" / "rules.yaml", ml_model=ml_model)

    results = {
        "normalizer": _bench(lambda s: normalize(s), samples),
        "rules_only": _bench(lambda s: engine.scan(s), samples),
        "shield_rules": _bench(lambda s: shield_rules.scan_input(s), samples),
        "shield_full_tfidf": _bench(lambda s: shield_full.scan_input(s), samples),
    }
    if ml_model is not None:
        results["tfidf_ml_only"] = _bench(
            lambda s: ml_model.predict_proba([s]), samples
        )

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(results, indent=2), encoding="utf-8")

    lines = [
        "# PromptShield Latency Benchmark (Block E)",
        "",
        "| Stage | Calls | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name, m in results.items():
        lines.append(
            f"| {name} | {m['n_calls']} | {m['mean_ms']:.2f} | "
            f"{m['p50_ms']:.2f} | {m['p95_ms']:.2f} | {m['max_ms']:.2f} |"
        )
    lines.append("")
    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
