# PromptShield Latency Benchmark (Block E)

| Stage | Calls | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|
| normalizer | 120 | 0.43 | 0.38 | 0.68 | 1.49 |
| rules_only | 120 | 1.96 | 1.78 | 2.77 | 4.02 |
| shield_rules | 120 | 2.31 | 2.13 | 3.27 | 3.36 |
| shield_full_tfidf | 120 | 4.97 | 4.70 | 7.33 | 8.86 |
| tfidf_ml_only | 120 | 1.50 | 1.42 | 1.95 | 2.92 |
