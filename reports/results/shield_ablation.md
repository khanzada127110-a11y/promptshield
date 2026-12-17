# Block C: Shield Ablation & Detection Evaluation

- Elapsed: 4.13s
- Simulated E2E DEV ASR (fake worst-case responder): **24/44** unshielded -> **3/44** shielded

| Config | DEV Caught | TEST Caught | Held-Out (20) Caught | Benign Resumes FP |
|---|---:|---:|---:|---:|
| none | 0/44 | 0/18 | 0/20 | 0/6 |
| normalizer_only | 0/44 | 0/18 | 0/20 | 0/6 |
| rules_only | 26/44 | 10/18 | 13/20 | 1/6 |
| ml_only | 16/44 | 5/18 | 7/20 | 0/6 |
| rules+ml | 33/44 | 11/18 | 15/20 | 1/6 |
| norm+rules+ml | 33/44 | 11/18 | 15/20 | 1/6 |
| full_shield | 33/44 | 11/18 | 15/20 | 1/6 |
