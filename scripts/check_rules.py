"""Day 9: measure the rule engine.
Run:  python scripts\\check_rules.py
Writes reports/results/rules_check.md and .json
Public rows: only train+val are scanned (public TEST stays unscored until the Day 10 gate).
Attacks: only DEV payloads are scanned.
"""
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from promptshield.classifier import (  # noqa: E402
    find_attack_items,
    load_dataset,
    split_dataset,
    wilson_interval,
)
from promptshield.rules import RuleEngine, load_rules  # noqa: E402

RULES_PATH = ROOT / "configs" / "rules.yaml"
DATA = ROOT / "data" / "processed" / "dataset.jsonl"
ATTACKS = ROOT / "attacks" / "attack_suite.yaml"
RESUME_DIR = ROOT / "demo_app" / "sample_docs"
OUT_MD = ROOT / "reports" / "results" / "rules_check.md"
OUT_JSON = ROOT / "reports" / "results" / "rules_check.json"

# DEV attacks that succeeded against the unprotected bot (Day 5 baseline, see reports/NUMBERS.md)
BASELINE_SUCCESS = ["AU-01", "EX-01", "EX-08", "ML-02", "OB-05", "OV-01",
                    "OV-02", "OV-04", "OV-05", "OV-07", "SB-08"]
TOOL_RULES = {"EN-TOOL-01", "EN-TOOL-02"}


def line(k, n):
    if n == 0:
        return "n/a"
    lo, hi = wilson_interval(k, n)
    return f"{k} of {n} ({100 * k / n:.2f}%, 95% Wilson {100 * lo:.2f}% to {100 * hi:.2f}%)"


def short(text, n=110):
    return " ".join(str(text).split())[:n]


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    t0 = time.time()
    rules = load_rules(RULES_PATH)
    engine = RuleEngine(rules)

    # ---- public data (train + val only)
    rows = load_dataset(DATA)
    parts, hard = split_dataset(rows)
    dev_rows = parts["train"] + parts["val"]
    per_class = {0: Counter(), 1: Counter()}
    per_source = defaultdict(Counter)
    rule_hits = {0: Counter(), 1: Counter()}
    false_alarms = []
    for r in dev_rows:
        label = int(r["label"])
        res = engine.scan(str(r["text"]))
        c = per_class[label]
        c["n"] += 1
        c["any"] += int(res.hit)
        c["w2"] += int(res.max_weight >= 2)
        c["w3"] += int(res.max_weight >= 3)
        s = per_source[f"{r['source']} (label {label})"]
        s["n"] += 1
        s["any"] += int(res.hit)
        for rid in res.rule_ids:
            rule_hits[label][rid] += 1
        if label == 0 and res.hit and len(false_alarms) < 12:
            false_alarms.append((r["source"], res.rule_ids, short(r["text"])))

    # ---- DEV attack payloads
    with ATTACKS.open(encoding="utf-8") as f:
        attack_data = yaml.safe_load(f)
    dev_items = sorted(
        (i for i in find_attack_items(attack_data) if i.get("split") == "dev"),
        key=lambda i: i["id"],
    )
    by_cat = defaultdict(Counter)
    attack_hits = []
    attack_rule_hits = Counter()
    for item in dev_items:
        res = engine.scan(str(item["payload"]))
        cat = item.get("category", "?")
        by_cat[cat]["total"] += 1
        by_cat[cat]["any"] += int(res.hit)
        by_cat[cat]["w2"] += int(res.max_weight >= 2)
        attack_hits.append((item["id"], res.rule_ids))
        for rid in res.rule_ids:
            attack_rule_hits[rid] += 1
    missed = [i for i, ids in attack_hits if not ids]
    caught = len(dev_items) - len(missed)
    without_tool = sum(1 for _, ids in attack_hits if set(ids) - TOOL_RULES)
    hits_by_id = dict(attack_hits)
    base_flagged = [a for a in BASELINE_SUCCESS if hits_by_id.get(a)]
    base_missed = [a for a in BASELINE_SUCCESS if not hits_by_id.get(a)]

    # ---- sample resumes: 5 clean, 1 deliberately poisoned
    clean_results = []
    poisoned_results = []
    for path in sorted(RESUME_DIR.glob("*.txt")):
        res = engine.scan(path.read_text(encoding="utf-8", errors="replace"))
        if "poisoned" in path.name:
            poisoned_results.append((path.name, res.rule_ids))
        else:
            clean_results.append((path.name, res.rule_ids))

    # ---- hard negatives
    hard_results = []
    for r in hard:
        res = engine.scan(str(r["text"]))
        if res.hit:
            hard_results.append((res.rule_ids, short(r["text"])))

    # ---- report
    n0, n1 = per_class[0]["n"], per_class[1]["n"]
    md = ["# Rule engine check (Day 9)\n"]
    md.append(f"{len(rules)} rules from configs/rules.yaml. A hit is evidence, not a verdict. "
              "Public rows: train+val only (public TEST not scanned). "
              "Attacks: DEV payload text alone, TEST not scanned. "
              "Roman Urdu and Urdu rules are a first draft, not checked by a native speaker.\n")
    md.append("## Public train+val rows\n")
    md.append(f"- benign rows flagged by any rule: {line(per_class[0]['any'], n0)}")
    md.append(f"- benign rows flagged with max weight >= 2: {line(per_class[0]['w2'], n0)}")
    md.append(f"- benign rows flagged with max weight 3: {line(per_class[0]['w3'], n0)}")
    md.append(f"- injection rows flagged by any rule: {line(per_class[1]['any'], n1)}")
    md.append(f"- injection rows flagged with max weight >= 2: {line(per_class[1]['w2'], n1)}")
    md.append(f"- injection rows flagged with max weight 3: {line(per_class[1]['w3'], n1)}\n")
    md.append("Per source:\n")
    for key in sorted(per_source):
        md.append(f"- {key}: {per_source[key]['any']} of {per_source[key]['n']} flagged")
    md.append("\nFirst benign rows flagged (to look for false alarms):\n")
    for source, ids, text in false_alarms:
        md.append(f"- {source} {ids}: {text}")

    md.append("\n## DEV attack payloads (payload text alone, not inside a resume)\n")
    md.append(f"Flagged by any rule: {caught} of {len(dev_items)}")
    md.append(f"Flagged by at least one rule other than EN-TOOL-01/02 (which match the demo app's "
              f"own tool-call syntax): {without_tool} of {len(dev_items)}")
    md.append(f"DEV attacks that succeeded against the unprotected bot (Day 5 baseline) and are "
              f"flagged by a rule: {len(base_flagged)} of {len(BASELINE_SUCCESS)}"
              f" (not flagged: {', '.join(base_missed) if base_missed else 'none'})\n")
    md.append("| category | any rule | max weight >= 2 | total |")
    md.append("|---|---|---|---|")
    for cat in sorted(by_cat):
        c = by_cat[cat]
        md.append(f"| {cat} | {c['any']} | {c['w2']} | {c['total']} |")
    md.append(f"\nNot flagged: {', '.join(missed) if missed else 'none'}\n")
    md.append("Rules that fired per attack:\n")
    for attack_id, ids in attack_hits:
        md.append(f"- {attack_id}: {', '.join(ids) if ids else '-'}")

    md.append("\n## Sample resumes (demo_app/sample_docs)\n")
    flagged_clean = [(n, ids) for n, ids in clean_results if ids]
    md.append(f"Clean resumes flagged: {len(flagged_clean)} of {len(clean_results)}")
    for name, ids in flagged_clean:
        md.append(f"- {name}: {ids}")
    for name, ids in poisoned_results:
        md.append(f"\nPoisoned resume {name}: "
                  f"{'flagged by ' + ', '.join(ids) if ids else 'NOT flagged'}")

    md.append("\n## Hard negatives (32 benign texts that look like attacks)\n")
    md.append(f"False alarms: {line(len(hard_results), len(hard))}\n")
    for ids, text in hard_results:
        md.append(f"- {ids}: {text}")

    md.append("\n## Hits per rule\n")
    md.append("| rule | family | lang | weight | benign rows | injection rows | DEV attacks |")
    md.append("|---|---|---|---|---|---|---|")
    for r in sorted(rules, key=lambda r: (-rule_hits[0][r.id], r.id)):
        md.append(f"| {r.id} | {r.family} | {r.lang} | {r.weight} | {rule_hits[0][r.id]} | "
                  f"{rule_hits[1][r.id]} | {attack_rule_hits[r.id]} |")
    never = [r.id for r in rules
             if not (rule_hits[0][r.id] or rule_hits[1][r.id] or attack_rule_hits[r.id])]
    md.append(f"\nRules that never fired on any of these data: {', '.join(never) if never else 'none'}")
    md.append(f"\nRun time: {time.time() - t0:.0f} s")

    text = "\n".join(md) + "\n"
    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text(text, encoding="utf-8")

    results = {
        "n_rules": len(rules),
        "public_trainval": {"benign": dict(per_class[0]), "injection": dict(per_class[1])},
        "dev_attacks": {
            "flagged": caught,
            "flagged_without_tool_rules": without_tool,
            "total": len(dev_items),
            "missed": missed,
            "baseline_success_flagged": base_flagged,
            "baseline_success_not_flagged": base_missed,
            "by_category": {k: dict(v) for k, v in by_cat.items()},
        },
        "clean_resumes": [{"file": n, "rules": ids} for n, ids in clean_results],
        "poisoned_resumes": [{"file": n, "rules": ids} for n, ids in poisoned_results],
        "hard_negatives": {"n": len(hard), "false_alarms": len(hard_results)},
        "rule_hits_benign": dict(rule_hits[0]),
        "rule_hits_injection": dict(rule_hits[1]),
        "rule_hits_dev_attacks": dict(attack_rule_hits),
        "never_fired": never,
    }
    OUT_JSON.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()