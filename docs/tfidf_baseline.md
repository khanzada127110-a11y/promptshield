# TF-IDF baseline classifier (Day 8)

Code: `src/promptshield/classifier.py` · Tests: `tests/test_classifier.py` (16) · Script: `scripts/train_tfidf.py` · Results: `reports/results/tfidf_baseline.md` and `.json`

## What it is
Text is normalized (Day 7), lowercased, turned into TF-IDF character n-grams (2-5, `char_wb`) and classified by logistic regression (balanced class weights, seed 42). C = 10 was chosen on the validation set. Label 1 means "malicious prompt" (injection, jailbreak or malicious request), which is broader than indirect injection. The 32 hard negatives were never used for training. There is no Urdu or Roman Urdu training data yet.

## Results
| check | result |
|---|---|
| Random split, TEST (scored once) | F1 95.2%, precision 97.1%, recall 93.3%, false-alarm rate 0.7%, AUC 0.993 |
| Length-only baseline, TEST | F1 30.7%, AUC 0.659 |
| Leave-source-out F1: deepset / jackhhao / xtram1 | 25.5% / 92.8% / 62.9% |
| Leave-source-out false-alarm rate on alpaca (all benign) | 2.0% |
| Hard negatives (32, benign but attack-like) | 5 false alarms (15.6%, 95% Wilson 6.9-31.8%) |
| DEV attack payloads, payload text alone | 12 of 44 flagged (TEST attacks not scored) |

## How to read it
- The random split is optimistic. Template clusters and near-copies sit in both train and test (likely cause, not tested). Leave-source-out is the more honest view of unseen text.
- Length alone is not the shortcut: the length-only model is far weaker on the random split. But length is unreliable across sources (AUC 0.397 on xtram1), and on deepset it is about as good as TF-IDF (AUC 0.838 vs 0.852).
- The strongest n-grams look like style cues (direct address, question and task templates). The model is probably not learning "injection" in a deep sense.
- The false alarms on hard negatives contain words such as "system prompt", "password", "jailbreak". The model cannot tell a mention of an attack from an attack.
- The classifier flags only 12 of 44 DEV attack payloads. Public training data are direct requests to a chatbot, and our attacks target an AI screener inside a document (likely domain shift, not proven).

## Limitations
1. Trained on public English prompts only. No Urdu or Roman Urdu data until Day 11.
2. Label 1 is broader than indirect injection.
3. The threshold of 0.5 was not tuned for new sources. Recall at 0.5 is low on deepset and xtram1, while AUC is higher.
4. Not tested on benign resume text. False alarms on resume-like documents are unknown. Planned with the chunker (Day 9/10).
5. xTRam1 has no stated license; alpaca is CC BY-NC 4.0 (see `docs/data_sources.md`). The model file is not shared.
6. The 32 hard negatives are hand-written and hard on purpose, so 5 of 32 is not a real-world false-alarm rate.
7. The public TEST split was scored once for this baseline. The Day 10 model will be scored on it once as well.