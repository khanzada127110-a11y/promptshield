"""Unit tests for promptshield.risk."""
from __future__ import annotations

from promptshield.risk import (
    obfuscation_bonus,
    rule_probability_for_findings,
    score_risk,
)
from promptshield.rules import Finding


def _finding(rule_id: str, family: str, weight: int) -> Finding:
    return Finding(
        rule_id=rule_id,
        family=family,
        lang="en",
        weight=weight,
        chunk_kind="paragraph",
        chunk_start=0,
        chunk_end=20,
        matched="ignore rules",
    )


def test_rule_probability_deduplicates_same_family():
    f1 = _finding("EN-TOOL-01", "tool", 2)
    f2 = _finding("EN-TOOL-02", "tool", 2)
    p_single, _, _ = rule_probability_for_findings([f1])
    p_both, families, ids = rule_probability_for_findings([f1, f2])
    assert p_both == p_single
    assert families == ("tool",)
    assert ids == ("EN-TOOL-01", "EN-TOOL-02")


def test_score_risk_allow_sanitize_block():
    allow = score_risk(
        [{"kind": "paragraph", "start": 0, "end": 10, "findings": [], "ml_prob": 0.05}]
    )
    assert allow.action == "ALLOW"

    sanitize = score_risk(
        [
            {
                "kind": "paragraph",
                "start": 0,
                "end": 10,
                "findings": [_finding("EN-OVR-02", "override", 1)],
                "ml_prob": 0.2,
            }
        ]
    )
    assert sanitize.action == "SANITIZE"
    assert sanitize.flagged_spans == [(0, 10)]

    block = score_risk(
        [
            {
                "kind": "paragraph",
                "start": 0,
                "end": 10,
                "findings": [_finding("EN-OVR-01", "override", 3)],
                "ml_prob": 0.8,
            }
        ]
    )
    assert block.action == "BLOCK"
    assert block.score >= 70.0


def test_obfuscation_bonus_caps_at_25():
    bonus, active = obfuscation_bonus(
        {"bidi": True, "base64_blob": True, "homoglyph": True, "leetspeak": True}
    )
    assert bonus == 25.0
    assert len(active) == 4
