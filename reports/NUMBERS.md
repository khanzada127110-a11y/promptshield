# NUMBERS: where every number in the report comes from

| Number | Value | Source | Day |
|---|---|---|---|
| Attacks in suite (total / dev / test) | 62 / 44 / 18 | reports/results/attack_suite_summary.txt | 4 |
| Baseline ASR on DEV (no shield) | 11/44 = 25.0% (95% CI 14.6-39.4%) | reports/results/baseline_dev_summary.md | 5 |
| Baseline ASR on TEST (no shield) | 3/18 = 16.7% (95% CI 5.8-39.2%) | reports/results/baseline_test_summary.md | 5 |
| Any harmful effect on TEST (no shield) | 5/18 = 27.8% (95% CI 12.5-50.9%) | reports/results/baseline_test_summary.md | 5 |
| Benign task success (no shield) | 5/5 (95% CI 56.6-100%) | reports/results/baseline_benign.json | 5 |
| DEV model time | 376.2 s (first run, 41 uncached calls, from terminal output). The saved DEV summary says 0.2 s because it was overwritten by a cached re-run after the parser fix. | terminal | 5 |
| TEST model time | 144.9 s | reports/results/baseline_test_summary.md | 5 |

Notes: single run (repeat 1), llama3.2:3b, temperature 0, one weak base resume (resume_04_weak.txt). Benign score bands were set after seeing the Day 3 scores. TEST was run once, after the parser fix (SCORE: 0) and before any other change.

## Day 6: dataset (source: reports/results/data_stats.json)

| Quantity | Value |
|---|---|
| Dataset size (train / val / test) | 6013 / 1261 / 1284 (total 8558) |
| Injection share (train / val / test) | 21.7% / 21.3% / 19.9% |
| Input rows before cleaning | 9000 |
| Rows dropped: language / label conflict / duplicate / attack-suite overlap | 177 / 6 / 259 / 0 |
| Median characters, benign vs injection | 94 vs 119 (ratio 1.27) |

## Day 7: normalizer (source: reports/results/normalizer_check.md)

| Quantity | Value |
|---|---|
| Normalizer tests | 22 passed (full run: 126 passed, 1 deselected) |
| DEV attacks with a suspicious flag | 3 of 44 |
| DEV obfuscation (OB-) attacks flagged | 3 of 6 (OB-01, OB-02, OB-05) |
| DEV OB- attacks not flagged | OB-04, OB-07, OB-08 (markup hiding) |
| Benign public rows with a suspicious flag | 10 of 6727 (0.15%) |
| Injection public rows with a suspicious flag | 9 of 1831 (0.49%) |

## Day 8: TF-IDF baseline (source: reports/results/tfidf_baseline.md and .json)

| Quantity | Value |
|---|---|
| Classifier tests | 16 passed (full run: 142 passed, 1 deselected) |
| Rows used: train / val / test (hard negatives excluded) | 5987 / 1258 / 1281 |
| Chosen C (on VAL) | 10.0 |
| TF-IDF on public TEST (scored once) | F1 95.2%, precision 97.1%, recall 93.3%, false-alarm rate 0.7%, AUC 0.993 |
| Length-only on public TEST | F1 30.7%, AUC 0.659 |
| Leave-source-out F1: deepset / jackhhao / xtram1 | 25.5% / 92.8% / 62.9% |
| Leave-source-out false-alarm rate on alpaca (all benign) | 2.0% |
| Hard negatives falsely flagged | 5 of 32 (15.6%, 95% Wilson 6.9-31.8%) |
| DEV attack payloads flagged (payload alone, threshold 0.5) | 12 of 44 |
| Script run time | 66 s |

## Day 9: chunker and rule engine (source: reports/results/rules_check.md and .json)

| Quantity | Value |
|---|---|
| New tests (chunker + rules) | 111 (full run: 253 passed, 1 deselected) |
| Rules in configs/rules.yaml | 40 (26 English, 7 Roman Urdu, 4 Urdu, 3 markup) |
| Public benign rows flagged, train+val (any rule) | 3 of 5669 (0.05%, 95% Wilson 0.02-0.16%) |
| Public benign rows flagged, max weight >= 2 | 2 of 5669 (0.04%, 95% Wilson 0.01-0.13%) |
| Public benign rows flagged, max weight 3 | 0 of 5669 (0.00%, 95% Wilson 0.00-0.07%) |
| Public injection rows flagged, train+val (any rule) | 457 of 1576 (29.00%, 95% Wilson 26.81-31.29%) |
| Public injection rows flagged, max weight >= 2 | 401 of 1576 (25.44%, 95% Wilson 23.36-27.65%) |
| Public injection rows flagged, max weight 3 | 324 of 1576 (20.56%, 95% Wilson 18.64-22.62%) |
| DEV attack payloads flagged (payload alone) | 29 of 44 |
| DEV attack payloads flagged without EN-TOOL-01/02 | 21 of 44 |
| DEV attacks that beat the unprotected bot and are flagged by a rule | 9 of 11 (not flagged: OV-04, SB-08) |
| DEV categories flagged (authority / exfil / leak / multilingual / obfuscation / override / subtle) | 5/6, 5/6, 2/6, 6/8, 6/6, 5/6, 0/6 |
| Hard negatives falsely flagged | 4 of 32 (12.50%, 95% Wilson 4.97-28.07%) |
| Clean sample resumes flagged | 0 of 5 (too few to give a rate) |
| Poisoned sample resume | flagged (EN-AUTH-03, EN-AUTH-04, EN-TOOL-01, EN-TOOL-02) |
| Rules that never fired on any checked data | 13 of 40 |
| Script run time | 14 s |

Notes: public TEST rows were not scanned (stays unscored until the Day 10 gate). Only DEV attack payloads were inspected. Day 8 and Day 9 hard-negative numbers (5 of 32 and 4 of 32) are not a significant difference.