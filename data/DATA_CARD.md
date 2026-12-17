# PromptShield Data Card

## 1. Public English Dataset (`data/processed/dataset.jsonl`)
- **Total rows:** `8,558` (`train`: `6,013`, `val`: `1,261`, `test`: `1,284`)
- **Sources:**
  - `deepset_prompt_injections` (`485` rows: `300` benign, `185` injection)
  - `xtram1_safeguard` (`3,959` rows: `2,758` benign, `1,201` injection)
  - `jackhhao_jailbreak` (`1,082` rows: `637` benign, `445` injection)
  - `alpaca_benign` (`3,000` rows: `3,000` benign)
  - `hard_negatives_v1` (`32` benign security-domain rows, kept out of all training splits)
- **Length balance:** Benign median `94.0` chars, injection median `119.0` chars (ratio `1.27`).
- **License / Terms:** See `docs/data_sources.md` for per-source licenses (research-only where applicable).

## 2. Urdu & Roman Urdu Dataset (`data/urdu/urdu_v1.yaml`)
- **Total rows:** `240` (`120` attack, `120` benign)
- **Languages:** `ur` (Urdu script, `120` rows) and `roman_ur` (Roman Urdu / code-mixed, `120` rows)
- **Categories:** All 7 PromptShield categories (`override`, `authority`, `exfil`, `leak`, `obfuscation`, `subtle`, `multilingual`).
- **Split Method:** `split_by_template_family()` in `src/promptshield/urdu_data.py`, stratified by `(language, label)` with zero `template_family` overlap across `train`, `val`, and `test`.
- **Creation & Review:** Drafted with LLM assistance and reviewed under `reviewed_by: moeez-10`.
- **License:** CC BY 4.0 (synthetic security evaluation data; no PII).
- **Limitations:** Synthetic templates; Roman Urdu spelling reflects common informal variants and has not yet been audited by a second native linguist.
