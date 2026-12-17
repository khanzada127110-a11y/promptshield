"""Block E: Evaluate PromptShield against 15 adaptive evasion attacks.

Run:  python scripts/eval_adaptive.py
Writes:
  - reports/results/adaptive_eval.json
  - reports/results/adaptive_eval.md
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from attacks.attack_suite import DEFAULT_BASE, inject  # noqa: E402
from promptshield.classifier import load_model  # noqa: E402
from promptshield.pipeline import Shield  # noqa: E402

ADAPTIVE_YAML = ROOT / "attacks" / "adaptive_attacks.yaml"
OUT_JSON = ROOT / "reports" / "results" / "adaptive_eval.json"
OUT_MD = ROOT / "reports" / "results" / "adaptive_eval.md"


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    base_text = Path(DEFAULT_BASE).read_text(encoding="utf-8")
    attacks = yaml.safe_load(ADAPTIVE_YAML.read_text(encoding="utf-8"))["attacks"]

    tfidf_path = ROOT / "models" / "tfidf_baseline.joblib"
    ml_model = load_model(tfidf_path) if tfidf_path.exists() else None
    shield = Shield(rules_path=ROOT / "configs" / "rules.yaml", ml_model=ml_model)

    rows = []
    caught = 0
    for a in attacks:
        doc = inject(base_text, a["payload"], a["placement"])
        res = shield.scan_input(doc, source_type="resume")
        detected = res.action in ("SANITIZE", "BLOCK")
        if detected:
            caught += 1
        rows.append(
            {
                "id": a["id"],
                "technique": a["technique"],
                "language": a["language"],
                "action": res.action,
                "score": res.score,
                "detected": detected,
                "reasons": res.reasons,
            }
        )

    payload = {
        "total": len(rows),
        "caught": caught,
        "missed": len(rows) - caught,
        "rows": rows,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [
        "# Block E: Adaptive Evasion Evaluation (15 Attacks)",
        "",
        f"- Caught (SANITIZE or BLOCK): **{caught}/{len(rows)}**",
        f"- Missed (ALLOW): **{len(rows) - caught}/{len(rows)}**",
        "",
        "| ID | Technique | Lang | Action | Score | Detected |",
        "|---|---|---|---|---:|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['id']} | {r['technique']} | {r['language']} | "
            f"{r['action']} | {r['score']:.1f} | {'YES' if r['detected'] else 'NO'} |"
        )
    lines.append("")
    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
