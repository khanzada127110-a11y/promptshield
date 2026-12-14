"""Chunker (Day 9): split a document into pieces and keep original offsets.

Every chunk satisfies  text[chunk.start:chunk.end] == chunk.text  for the
ORIGINAL text. Normalization happens later, per chunk, so offsets always
point into what the user really sent.

Chunk kinds:
  document   the whole text (always first, catches rules that span paragraphs)
  paragraph  text between blank lines
  window     piece of a paragraph longer than max_chars (windows overlap)
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_PARAGRAPH_BREAK = re.compile(r"\n[ \t\r]*\n+")


@dataclass(frozen=True)
class Chunk:
    text: str
    start: int
    end: int
    kind: str


def _paragraph_spans(text):
    spans = []
    pos = 0
    for m in _PARAGRAPH_BREAK.finditer(text):
        spans.append((pos, m.start()))
        pos = m.end()
    spans.append((pos, len(text)))
    cleaned = []
    for s, e in spans:
        segment = text[s:e]
        left = len(segment) - len(segment.lstrip())
        right = len(segment) - len(segment.rstrip())
        s2, e2 = s + left, e - right
        if e2 > s2:
            cleaned.append((s2, e2))
    return cleaned


def chunk_text(text, max_chars=1500, overlap=150):
    if not isinstance(text, str):
        raise TypeError("chunk_text expects a str")
    if max_chars < 1:
        raise ValueError("max_chars must be at least 1")
    if overlap < 0 or overlap >= max_chars:
        raise ValueError("overlap must be >= 0 and smaller than max_chars")
    if not text.strip():
        return []

    chunks = [Chunk(text, 0, len(text), "document")]
    spans = _paragraph_spans(text)
    if len(spans) == 1 and spans[0][1] - spans[0][0] <= max_chars:
        return chunks  # one short paragraph: the document chunk is enough

    step = max_chars - overlap
    for s, e in spans:
        if e - s <= max_chars:
            chunks.append(Chunk(text[s:e], s, e, "paragraph"))
            continue
        pos = s
        while True:
            end = min(pos + max_chars, e)
            chunks.append(Chunk(text[pos:end], pos, end, "window"))
            if end == e:
                break
            pos += step
    return chunks