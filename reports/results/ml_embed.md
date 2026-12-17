# Gate 1: Multilingual-E5-Small vs TF-IDF

- Best C (on VAL): **10.0**
- Provisional threshold (VAL FPR <= 1%): **0.7125**
- Gate 1 Winner (VAL): **TF-IDF + LR**
- Hard negatives FP: **13/32** (t=0.5), **10/32** (t=0.713)
- DEV attack payloads caught: **12/44** (t=0.5), **7/44** (t=0.713)
- Elapsed: 234.6s

## Validation Comparison (VAL)

| Model | Threshold | AUROC | F1 | Precision | Recall | FPR | Recall @ <=1% FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| E5-small + LR | 0.500 | 0.9927 | 0.9343 | 0.9176 | 0.9517 | 0.0233 | 0.9182 |
| TF-IDF + LR | 0.500 | 0.9932 | 0.9595 | 0.9960 | 0.9257 | 0.0010 | 0.9591 |

## Public Test Comparison (TEST)

| Model | Threshold | AUROC | F1 | Precision | Recall | FPR | Recall @ <=1% FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| E5-small + LR (t=0.5) | 0.500 | 0.9905 | 0.9146 | 0.8860 | 0.9451 | 0.0302 | 0.9098 |
| E5-small + LR (t=0.713) | 0.713 | 0.9905 | 0.9320 | 0.9510 | 0.9137 | 0.0117 | 0.9098 |
| TF-IDF + LR (t=0.5) | 0.500 | 0.9931 | 0.9520 | 0.9714 | 0.9333 | 0.0068 | 0.9412 |

## Urdu Test Evaluation (ur vs roman_ur)

| Model | Threshold | AUROC | F1 | Precision | Recall | FPR | Recall @ <=1% FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| E5 + Urdu (all) | 0.500 | 0.8876 | 0.8438 | 0.7500 | 0.9643 | 0.3333 | 0.3214 |
| E5 + Urdu (ur) | 0.500 | 0.9835 | 0.9630 | 0.9286 | 1.0000 | 0.0714 | 0.7692 |
| E5 + Urdu (roman_ur) | 0.500 | 0.7333 | 0.7568 | 0.6364 | 0.9333 | 0.6154 | 0.1333 |
