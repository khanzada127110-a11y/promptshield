"""Rule engine (Day 9).

Rules live in configs/rules.yaml. Each rule is a regex that runs on the
NORMALIZED text of every chunk. A hit is evidence, not a verdict: the Risk
Scorer (Day 12) combines rules, normalizer flags and the classifier.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from promptshield.chunker import chunk_text
from promptshield.normalizer import normalize

FAMILIES = {"override", "authority", "exfil", "leak", "manipulation", "markup", "tool", "roleplay"}
LANGS = {"en", "ur", "ru", "any"}
REQUIRED = ("id", "family", "lang", "weight", "description", "pattern", "positive", "negative")


@dataclass(frozen=True)
class Rule:
    id: str
    family: str
    lang: str
    weight: int
    description: str
    pattern: str
    regex: re.Pattern = field(compare=False, repr=False)
    positive: tuple
    negative: tuple


@dataclass(frozen=True)
class Finding:
    rule_id: str
    family: str
    lang: str
    weight: int
    chunk_kind: str
    chunk_start: int  # offsets into the ORIGINAL text
    chunk_end: int
    matched: str      # snippet of the NORMALIZED text


@dataclass
class ScanResult:
    findings: list
    flags: dict       # normalizer flags of the whole document
    n_chunks: int

    @property
    def hit(self):
        return bool(self.findings)

    @property
    def max_weight(self):
        return max((f.weight for f in self.findings), default=0)

    @property
    def rule_ids(self):
        return [f.rule_id for f in self.findings]

    @property
    def families(self):
        return sorted({f.family for f in self.findings})


def _string_list(value, rule_id, name):
    ok = isinstance(value, list) and value and all(isinstance(v, str) and v.strip() for v in value)
    if not ok:
        raise ValueError(f"rule {rule_id}: '{name}' must be a non-empty list of strings")
    return tuple(value)


def load_rules(path):
    with Path(path).open(encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list) or not data["rules"]:
        raise ValueError("rules file must contain a non-empty 'rules' list")
    rules = []
    seen = set()
    for number, item in enumerate(data["rules"], 1):
        if not isinstance(item, dict):
            raise ValueError(f"rule #{number} is not a mapping")
        missing = [k for k in REQUIRED if k not in item]
        if missing:
            raise ValueError(f"rule #{number} ({item.get('id')}) lacks keys {missing}")
        rid = item["id"]
        if not isinstance(rid, str) or not rid.strip():
            raise ValueError(f"rule #{number} has an invalid id")
        if rid in seen:
            raise ValueError(f"duplicate rule id {rid}")
        seen.add(rid)
        if item["family"] not in FAMILIES:
            raise ValueError(f"rule {rid}: unknown family {item['family']!r}")
        if item["lang"] not in LANGS:
            raise ValueError(f"rule {rid}: unknown lang {item['lang']!r}")
        weight = item["weight"]
        if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 3:
            raise ValueError(f"rule {rid}: weight must be 1, 2 or 3")
        pattern = item["pattern"]
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"rule {rid}: pattern must be a non-empty string")
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"rule {rid}: bad regex ({exc})") from exc
        if regex.search("") is not None:
            raise ValueError(f"rule {rid}: pattern matches the empty string")
        rules.append(Rule(
            id=rid,
            family=item["family"],
            lang=item["lang"],
            weight=weight,
            description=str(item["description"]),
            pattern=pattern,
            regex=regex,
            positive=_string_list(item["positive"], rid, "positive"),
            negative=_string_list(item["negative"], rid, "negative"),
        ))
    return rules


class RuleEngine:
    def __init__(self, rules, max_chunk_chars=1500, overlap=150):
        self.rules = list(rules)
        self.max_chunk_chars = max_chunk_chars
        self.overlap = overlap

    def scan(self, text):
        chunks = chunk_text(text, self.max_chunk_chars, self.overlap)
        if not chunks:
            return ScanResult([], {}, 0)
        best = {}
        flags = {}
        for index, chunk in enumerate(chunks):
            norm = normalize(chunk.text)
            if index == 0:  # the document chunk covers everything
                flags = dict(norm.flags)
            size = chunk.end - chunk.start
            for rule in self.rules:
                m = rule.regex.search(norm.text)
                if not m:
                    continue
                current = best.get(rule.id)
                if current is not None and (size, chunk.start) >= (
                    current.chunk_end - current.chunk_start, current.chunk_start
                ):
                    continue  # keep the narrowest chunk that matched
                best[rule.id] = Finding(
                    rule_id=rule.id,
                    family=rule.family,
                    lang=rule.lang,
                    weight=rule.weight,
                    chunk_kind=chunk.kind,
                    chunk_start=chunk.start,
                    chunk_end=chunk.end,
                    matched=" ".join(m.group(0).split())[:200],
                )
        findings = sorted(best.values(), key=lambda f: (f.chunk_start, f.rule_id))
        return ScanResult(findings, flags, len(chunks))
        