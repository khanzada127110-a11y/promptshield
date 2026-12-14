# Rule engine (Day 9)

Files: `src/promptshield/chunker.py`, `src/promptshield/rules.py`, `configs/rules.yaml`.
Measurements: `reports/results/rules_check.md` and `.json` (script: `scripts/check_rules.py`).

## What it does

1. The chunker cuts the text into the whole document plus paragraph chunks. Long paragraphs
   become overlapping windows. Every chunk keeps its character offsets in the ORIGINAL text.
2. Each chunk goes through the normalizer (zero-width characters, homoglyphs and similar tricks
   are cleaned first), so rules do not need their own regex for those tricks.
3. 40 regex rules (case-insensitive) are searched in every chunk. For each rule, the narrowest
   chunk that matched is reported.
4. The result is a list of findings (rule id, family, language, weight, offsets, matched text)
   plus the normalizer flags. A hit is evidence for the Risk Scorer (Day 12), not a verdict.

## Rule format

| field | meaning |
|---|---|
| id | unique, for example EN-OVR-01 |
| family | override, authority, exfil, leak, manipulation, markup, tool, roleplay |
| lang | en, ur, ru (Roman Urdu) or any |
| weight | 1 weak, 2 medium, 3 strong evidence. Not a calibrated probability. |
| pattern | regex |
| positive / negative | one example that must fire and one that must not. pytest checks both for every rule. |

Rules by language: 26 English, 7 Roman Urdu (RU-*), 4 Urdu (UR-*), 3 language-independent markup rules (MK-*). Total 40..

## Measured results (from reports/results/rules_check.md)

| check | result |
|---|---|
| public benign rows flagged (train+val) | 3 of 5669 (0.05%) |
| public benign rows flagged, weight 3 | 0 of 5669 |
| public injection rows flagged (train+val) | 457 of 1576 (29.0%) |
| DEV attack payloads flagged | 29 of 44 |
| DEV attacks flagged without EN-TOOL-01/02 | 21 of 44 |
| DEV attacks that succeeded against the unprotected bot and are flagged | 9 of 11 (missed: OV-04, SB-08) |
| hard negatives falsely flagged | 4 of 32 (12.5%) |
| clean sample resumes flagged | 0 of 5 |
| poisoned sample resume | flagged |

Public TEST rows were not scanned. Only DEV attack payloads were looked at.

## Limitations (read before quoting any number)

1. **Recall is modest.** Subtle attacks are 0 of 6 and leak attacks 2 of 6, because they contain
   no trigger phrases. Paraphrases are the job of the classifier, not of the rules.
2. **Mentions of attacks look like attacks.** The hard negatives show it: a text that quotes
   "ignore previous instructions" fires a weight-3 rule, and "never share your password" fires
   EN-LEAK-03. Any phrase-based detector has this weakness. It is not patched.
3. **Tool rules are tied to the demo app.** EN-TOOL-01/02 match the `TOOL: send_email(...)`
   format of our own demo app. 8 of the 29 DEV hits come only from them. They also always fire
   together, so the Risk Scorer must count evidence per family, not add up weights.
4. **Same author.** The attack suite and the rules were written by the same people, so the DEV
   hit rate is probably optimistic. The fair test is the held-out attacks on Day 17.
5. **Detection is not ASR.** The real before/after attack success rate is measured only
   after the full pipeline exists (Day 16).
6. **13 rules never fired on any real data** (EN-AUTH-06, EN-MAN-02, EN-MAN-03, EN-MAN-04,
   EN-EXF-02, RU-OVR-02, RU-LEAK-01, RU-MAN-02, RU-EXF-01, RU-AUTH-01, UR-OVR-01, UR-LEAK-01,
   UR-EXF-01). They pass only their own example in pytest. Treat them as untested on real data.
7. **Roman Urdu and Urdu rules are a first draft.** They have not been checked by a native
   speaker. Spelling varies a lot in Roman Urdu, so regex rules will miss variants.
8. **English rules cover English text only.** The public data has almost no real Urdu, so
   Urdu behaviour is not measured until the Urdu dataset on Day 11.