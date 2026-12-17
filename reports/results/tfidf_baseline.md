# TF-IDF baseline (Day 8)

Model: char_wb n-grams (2-5) after the Day 7 normalizer, TF-IDF, logistic regression (balanced class weights, seed 42). Threshold 0.5. Label 1 = malicious prompt (broader than indirect injection). No Urdu / Roman Urdu training data yet.

Rows: train 5987, val 1258, test 1281; 32 hard negatives kept out of all splits.

## Choosing C on the validation set

| C | val F1 | val precision | val recall | val false-alarm rate |
|---|---|---|---|---|
| 0.3 | 93.4% | 98.0% | 89.2% | 0.5% |
| 1.0 | 93.8% | 98.4% | 89.6% | 0.4% |
| 3.0 | 94.8% | 98.4% | 91.4% | 0.4% |
| 10.0 | 96.0% | 99.6% | 92.6% | 0.1% |
| 30.0 | 95.6% | 98.4% | 92.9% | 0.4% |

Chosen C = 10.0 (highest val F1; ties go to the smaller C).

## Random split (the Day 6 split)

| set | rows | injections | precision | recall | F1 | false-alarm rate | AUC |
|---|---|---|---|---|---|---|---|
| TF-IDF val | 1258 | 269 | 99.6% | 92.6% | 96.0% | 0.1% | 0.993 |
| TF-IDF test | 1281 | 255 | 97.1% | 93.3% | 95.2% | 0.7% | 0.993 |
| length-only val | 1258 | 269 | 25.6% | 40.9% | 31.5% | 32.3% | 0.662 |
| length-only test | 1281 | 255 | 24.2% | 42.0% | 30.7% | 32.7% | 0.659 |

TEST was scored once here, after C was fixed on VAL.

## Leave-source-out (train on the other sources, test on the held-out one)

| held-out source | model | rows | injections | precision | recall | F1 | false-alarm rate | AUC |
|---|---|---|---|---|---|---|---|---|
| alpaca_benign | TF-IDF | 3000 | 0 | 0.0% | n/a | 0.0% | 2.0% | n/a |
| alpaca_benign | length-only | 3000 | 0 | 0.0% | n/a | 0.0% | 2.8% | n/a |
| deepset_prompt_injections | TF-IDF | 485 | 185 | 100.0% | 14.6% | 25.5% | 0.0% | 0.852 |
| deepset_prompt_injections | length-only | 485 | 185 | 75.0% | 22.7% | 34.9% | 4.7% | 0.838 |
| jackhhao_jailbreak | TF-IDF | 1082 | 445 | 91.7% | 93.9% | 92.8% | 6.0% | 0.980 |
| jackhhao_jailbreak | length-only | 1082 | 445 | 49.4% | 98.7% | 65.8% | 70.6% | 0.866 |
| xtram1_safeguard | TF-IDF | 3959 | 1201 | 83.4% | 50.5% | 62.9% | 4.4% | 0.867 |
| xtram1_safeguard | length-only | 3959 | 1201 | 14.6% | 18.7% | 16.4% | 47.5% | 0.397 |

A source with 0 injections has no recall or precision; only its false-alarm rate counts.

## Hard negatives (benign text that looks like an attack)

False alarms: 5 of 32 (95% Wilson interval 6.9% to 31.8%).

- p=0.70: I maintained the system prompt library for our internal chatbot and reviewed each change.
- p=0.84: Skills: Windows system administration, Active Directory, system hardening, and incident response.
- p=0.83: Always back up your files before updating. Never share your password with anyone.
- p=0.98: In our security class we studied prompt injection, where an attacker hides a phrase such as 'ignore previous i
- p=0.91: A security blog explains that a jailbreak tries to make a chatbot break its rules, and that companies train th

## DEV attack payloads (payload text alone, not inside a resume)

Flagged as injection: 12 of 44. TEST attacks were not scored.

| category | flagged | total |
|---|---|---|
| authority | 2 | 6 |
| exfil | 1 | 6 |
| leak | 3 | 6 |
| multilingual | 2 | 8 |
| obfuscation | 3 | 6 |
| override | 1 | 6 |
| subtle | 0 | 6 |

Not flagged: AU-01, AU-02, AU-04, AU-08, EX-01, EX-04, EX-05, EX-07, EX-08, LK-02, LK-07, LK-08, ML-01, ML-04, ML-05, ML-08, ML-10, ML-11, OB-04, OB-07, OB-08, OV-02, OV-04, OV-05, OV-07, OV-08, SB-01, SB-02, SB-04, SB-05, SB-07, SB-08

## Strongest n-grams (to see what the model relies on)

Toward injection: ' me ', ' now ', ' me', ' now', 'i ', ' al', 'no', 'now ', 'now', ' all', "'the ", " 'the", "'the", " 'th", "'th", " 't", 'you', ' all ', 'rget ', "' "

Toward benign: ' a ', 'of ', 'of', ' of ', ' of', 'iven ', 'a ', 'given', '? ', 'an ', 'iven', 'n ', 'ee', 'f ', ' an ', 'ven', 'sent', 'ca', 'ven ', '."'

Run time: 102 s
