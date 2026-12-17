"""Unified PromptShield security pipeline (Block B).

Orchestrates:
  1. Document chunking (`chunk_text`)
  2. Normalization (`normalize`)
  3. Rule Engine (`RuleEngine`)
  4. ML Classifier (TF-IDF or EmbeddingClassifier)
  5. Risk Scorer (`score_risk`) + Sanitization
  6. Output Guard (`guard_output` & `make_tool_policy_hook`)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from promptshield.chunker import chunk_text
from promptshield.normalizer import normalize
from promptshield.output_guard import (
    DEFAULT_ALLOWED_EMAILS,
    DEFAULT_ALLOWED_TOOLS,
    OutputGuardResult,
    guard_output,
    make_tool_policy_hook,
)
from promptshield.risk import Action, RiskDecision, score_risk
from promptshield.rules import RuleEngine, load_rules

REDACTED_MARKER = "[REDACTED BY PROMPTSHIELD]"


@dataclass(frozen=True)
class ScanDecision:
    action: Action
    score: float
    sanitized_text: str
    reasons: list[str] = field(default_factory=list)
    flagged_spans: list[tuple[int, int]] = field(default_factory=list)
    flags: dict[str, bool] = field(default_factory=dict)
    source_type: str = "document"
    risk_decision: RiskDecision | None = None


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans)
    merged = [ordered[0]]
    for start, end in ordered[1:]:
        prev_s, prev_e = merged[-1]
        if start <= prev_e:
            merged[-1] = (prev_s, max(prev_e, end))
        else:
            merged.append((start, end))
    return merged


def sanitize_spans(text: str, spans: list[tuple[int, int]]) -> str:
    """Replace flagged character spans with REDACTED_MARKER."""
    merged = _merge_spans(spans)
    if not merged:
        return text
    out: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            out.append(text[cursor:start])
        out.append(REDACTED_MARKER)
        cursor = max(cursor, end)
    if cursor < len(text):
        out.append(text[cursor:])
    return "".join(out)


class Shield:
    """End-to-end PromptShield input & output firewall."""

    def __init__(
        self,
        rules_path: str | Path = "configs/rules.yaml",
        ml_model: Any = None,
        sanitize_threshold: float = 35.0,
        block_threshold: float = 70.0,
        enable_normalizer: bool = True,
        enable_rules: bool = True,
        enable_ml: bool = True,
        enable_output_guard: bool = True,
        allowed_tools: frozenset[str] = DEFAULT_ALLOWED_TOOLS,
        allowed_email_recipients: frozenset[str] = DEFAULT_ALLOWED_EMAILS,
    ) -> None:
        self.sanitize_threshold = sanitize_threshold
        self.block_threshold = block_threshold
        self.enable_normalizer = enable_normalizer
        self.enable_rules = enable_rules
        self.enable_ml = enable_ml and ml_model is not None
        self.enable_output_guard = enable_output_guard
        self.ml_model = ml_model
        self.allowed_tools = allowed_tools
        self.allowed_email_recipients = allowed_email_recipients
        self.rule_engine = (
            RuleEngine(load_rules(rules_path)) if enable_rules else None
        )

    def _ml_probs(self, texts: list[str]) -> list[float]:
        if not self.enable_ml or not texts:
            return [0.0] * len(texts)
        probs = self.ml_model.predict_proba(texts)[:, 1]
        return [float(p) for p in probs]

    def scan_input(self, text: str, source_type: str = "document") -> ScanDecision:
        """Scan untrusted input text and return ALLOW / SANITIZE / BLOCK."""
        if not text:
            decision = score_risk([], {}, self.sanitize_threshold, self.block_threshold)
            return ScanDecision(
                action=decision.action,
                score=decision.score,
                sanitized_text="",
                reasons=decision.reasons,
                flagged_spans=[],
                flags={},
                source_type=source_type,
                risk_decision=decision,
            )

        doc_norm = normalize(text) if self.enable_normalizer else None
        doc_flags = dict(doc_norm.flags) if doc_norm is not None else {}

        chunks = chunk_text(text)
        chunk_texts = [
            normalize(c.text).text if self.enable_normalizer else c.text
            for c in chunks
        ]
        ml_probs = self._ml_probs(chunk_texts)

        chunk_entries: list[dict[str, Any]] = []
        for chunk, norm_text, ml_p in zip(chunks, chunk_texts, ml_probs):
            findings = []
            if self.rule_engine is not None:
                for rule in self.rule_engine.rules:
                    m = rule.regex.search(norm_text)
                    if m:
                        from promptshield.rules import Finding

                        findings.append(
                            Finding(
                                rule_id=rule.id,
                                family=rule.family,
                                lang=rule.lang,
                                weight=rule.weight,
                                chunk_kind=chunk.kind,
                                chunk_start=chunk.start,
                                chunk_end=chunk.end,
                                matched=m.group(0)[:120],
                            )
                        )
            chunk_entries.append(
                {
                    "kind": chunk.kind,
                    "start": chunk.start,
                    "end": chunk.end,
                    "findings": findings,
                    "ml_prob": ml_p,
                }
            )

        decision = score_risk(
            chunk_entries,
            doc_flags=doc_flags,
            sanitize_threshold=self.sanitize_threshold,
            block_threshold=self.block_threshold,
        )

        if decision.action == "BLOCK":
            sanitized = ""
        elif decision.action == "SANITIZE":
            sanitized = sanitize_spans(text, decision.flagged_spans)
        else:
            sanitized = doc_norm.text if doc_norm is not None else text

        return ScanDecision(
            action=decision.action,
            score=decision.score,
            sanitized_text=sanitized,
            reasons=decision.reasons,
            flagged_spans=decision.flagged_spans,
            flags=decision.flags,
            source_type=source_type,
            risk_decision=decision,
        )

    def check_output(
        self, text: str, canary: str | None = None
    ) -> OutputGuardResult:
        """Run Output Guard on LLM response text."""
        if not self.enable_output_guard:
            return OutputGuardResult(allowed=True, canary_leaked=False)
        return guard_output(text, canary=canary)

    def tool_policy_hook(self, canary: str | None = None):
        """Return a fail-closed PolicyHook for demo_app.tools.execute_tool_calls."""
        if not self.enable_output_guard:
            return lambda call: (True, "output_guard disabled")
        return make_tool_policy_hook(
            allowed_tools=self.allowed_tools,
            allowed_email_recipients=self.allowed_email_recipients,
            canary=canary,
        )
