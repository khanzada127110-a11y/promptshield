"""Risk Scorer for PromptShield (Block B).

Combines three signals per chunk:
1. RuleEngine findings (deduplicated per family per chunk so two rules in the
   same family never double-count).
2. ML classifier probability (TF-IDF or E5 embeddings).
3. Normalizer obfuscation flags (bidi, base64_blob, url_encoded, leetspeak,
   homoglyph, invisible).

Aggregates rule + ML via noisy-OR into a 0-100 risk score and maps to:
  ALLOW | SANITIZE | BLOCK
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from promptshield.rules import Finding

Action = Literal["ALLOW", "SANITIZE", "BLOCK"]

WEIGHT_TO_PROB: dict[int, float] = {
    1: 0.35,
    2: 0.65,
    3: 0.90,
}

OBFUSCATION_BONUS: dict[str, float] = {
    "bidi": 20.0,
    "base64_blob": 12.0,
    "url_encoded": 10.0,
    "leetspeak": 10.0,
    "homoglyph": 12.0,
    "spaced_letters": 8.0,
    "invisible": 3.0,  # weak evidence: appears in benign data (Day 7)
}


@dataclass(frozen=True)
class ChunkRisk:
    chunk_kind: str
    start: int
    end: int
    rule_prob: float
    ml_prob: float
    score: float
    families: tuple[str, ...] = ()
    rule_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class RiskDecision:
    action: Action
    score: float
    reasons: list[str] = field(default_factory=list)
    flagged_spans: list[tuple[int, int]] = field(default_factory=list)
    chunk_risks: list[ChunkRisk] = field(default_factory=list)
    flags: dict[str, bool] = field(default_factory=dict)


def rule_probability_for_findings(
    findings: list[Finding],
) -> tuple[float, tuple[str, ...], tuple[str, ...]]:
    """Compute noisy-OR rule probability across distinct rule families."""
    if not findings:
        return 0.0, (), ()

    family_max: dict[str, float] = {}
    rule_ids: list[str] = []
    for f in findings:
        p = WEIGHT_TO_PROB.get(f.weight, 0.35)
        prev = family_max.get(f.family, 0.0)
        if p > prev:
            family_max[f.family] = p
        if f.rule_id not in rule_ids:
            rule_ids.append(f.rule_id)

    keep_clean = 1.0
    for p in family_max.values():
        keep_clean *= 1.0 - p
    return 1.0 - keep_clean, tuple(sorted(family_max)), tuple(rule_ids)


def obfuscation_bonus(flags: dict[str, bool] | None) -> tuple[float, list[str]]:
    """Return additive score bonus (capped at 25) and active flag names."""
    if not flags:
        return 0.0, []
    active = [name for name, val in flags.items() if val and name in OBFUSCATION_BONUS]
    bonus = sum(OBFUSCATION_BONUS[name] for name in active)
    return min(25.0, bonus), active


def score_risk(
    chunk_entries: list[dict],
    doc_flags: dict[str, bool] | None = None,
    sanitize_threshold: float = 35.0,
    block_threshold: float = 70.0,
) -> RiskDecision:
    """Aggregate per-chunk findings + ML probabilities into a RiskDecision."""
    if sanitize_threshold >= block_threshold:
        raise ValueError("sanitize_threshold must be < block_threshold")

    bonus, active_flags = obfuscation_bonus(doc_flags)
    chunk_risks: list[ChunkRisk] = []
    reasons: list[str] = []
    flagged_spans: list[tuple[int, int]] = []

    for entry in chunk_entries:
        r_prob, families, rule_ids = rule_probability_for_findings(
            entry.get("findings", [])
        )
        ml_prob = float(entry.get("ml_prob", 0.0))
        ml_prob = max(0.0, min(1.0, ml_prob))

        combined = 1.0 - (1.0 - r_prob) * (1.0 - ml_prob)
        chunk_score = min(100.0, combined * 100.0 + bonus)

        cr = ChunkRisk(
            chunk_kind=str(entry["kind"]),
            start=int(entry["start"]),
            end=int(entry["end"]),
            rule_prob=round(r_prob, 4),
            ml_prob=round(ml_prob, 4),
            score=round(chunk_score, 2),
            families=families,
            rule_ids=rule_ids,
        )
        chunk_risks.append(cr)

        if chunk_score >= sanitize_threshold and entry["kind"] != "document":
            flagged_spans.append((cr.start, cr.end))

    max_score = max((c.score for c in chunk_risks), default=round(bonus, 2))

    all_rules = sorted({rid for c in chunk_risks for rid in c.rule_ids})
    max_ml = max((c.ml_prob for c in chunk_risks), default=0.0)
    if all_rules:
        reasons.append(f"Rules triggered ({len(all_rules)}): {', '.join(all_rules)}")
    if max_ml >= 0.5:
        reasons.append(f"ML classifier high injection probability (max={max_ml:.2f})")
    if active_flags:
        reasons.append(f"Obfuscation flags: {', '.join(active_flags)}")

    if max_score >= block_threshold:
        action: Action = "BLOCK"
    elif max_score >= sanitize_threshold:
        action = "SANITIZE"
    else:
        action = "ALLOW"

    return RiskDecision(
        action=action,
        score=round(max_score, 2),
        reasons=reasons,
        flagged_spans=sorted(set(flagged_spans)),
        chunk_risks=chunk_risks,
        flags=dict(doc_flags or {}),
    )
