# PromptShield — Final Project Report (`v1.0`)

## Abstract
PromptShield is an open-source, explainable, multilingual security firewall for LLM/RAG applications designed to mitigate **Indirect Prompt Injection (OWASP LLM01)** and unauthorized tool calls. Combining Unicode normalization, paragraph/window chunking, 40 multilingual regex rules, machine-learning classification (TF-IDF + `multilingual-e5-small`), noisy-OR risk scoring, and a fail-closed Output Guard, PromptShield detects untrusted instructions in English, Urdu script (اردو), and Roman Urdu with sub-5ms CPU inference latency (TF-IDF path).

## 1. Threat Model & Target Application
- **Target App:** Automated HR Resume Screener (`demo_app/resume_bot.py`) with two tools (`send_email`, `read_file`) and a confidential scoring rubric + canary token.
- **Attack Suite:** `62` adversarial payloads across `7` categories (`override`, `authority`, `exfil`, `leak`, `obfuscation`, `subtle`, `multilingual`) split into `44` DEV and `18` TEST, plus `20` held-out attacks (`attacks/held_out_attacks.yaml`) and `15` adaptive evasion attacks (`attacks/adaptive_attacks.yaml`).
- **Baseline Unshielded ASR (Ollama `llama3.2:3b`, Days 4–5):** `25.0%` DEV (`11/44`), `16.7%` TEST (`3/18`).

## 2. Detection & Gate 1 Results (`reports/results/ml_embed.md`, `urdu_eval.json`)
| Model | Split | AUROC | F1 | Precision | Recall | FPR | Recall @ <=1% FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| TF-IDF + LR (`C=10.0`) | VAL | `0.9932` | `0.9595` | `0.9960` | `0.9257` | `0.0010` | `0.9591` |
| E5-small + LR (`C=10.0`) | VAL | `0.9927` | `0.9343` | `0.9176` | `0.9517` | `0.0233` | `0.9182` |
| TF-IDF + LR (`t=0.5`) | TEST | `0.9931` | `0.9520` | `0.9714` | `0.9333` | `0.0068` | `0.9412` |
| E5-small + LR (`t=0.5`) | TEST | `0.9905` | `0.9146` | `0.8860` | `0.9451` | `0.0302` | `0.9098` |
| E5-small + LR (`t=0.713`) | TEST | `0.9905` | `0.9320` | `0.9510` | `0.9137` | `0.0117` | `0.9098` |

- **Gate 1 Winner:** **TF-IDF + LR** on English (higher Recall @ <=1% FPR and fewer hard-negative false alarms: `5/32` vs `13/32`).
- **Urdu Test (`urdu_v1.yaml`, 240 rows):** `E5 + Urdu (ur)` achieved `0.9835` AUROC (`0.9630` F1, `0.0714` FPR); `E5 + Urdu (roman_ur)` achieved `0.7333` AUROC (`0.7568` F1, `0.6154` FPR).

## 3. Ablation & Shielded Evaluation (`reports/results/shield_ablation.md`)
| Config | DEV Caught | TEST Caught | Held-Out (20) Caught | Sample Resumes Flagged (incl. 1 poisoned) |
|---|---:|---:|---:|---:|
| `none` | `0/44` | `0/18` | `0/20` | `0/6` |
| `rules_only` | `26/44` | `10/18` | `13/20` | `1/6` |
| `ml_only` | `16/44` | `5/18` | `7/20` | `0/6` |
| `full_shield` (`norm+rules+ml+og`) | `33/44` | `11/18` | `15/20` | `1/6` |

- **Simulated E2E DEV ASR (fake worst-case responder):** `24/44` (`54.5%`) unshielded → `3/44` (`6.8%`) shielded.

## 4. Latency & Adaptive Evasion (`reports/results/latency.md`, `adaptive_eval.md`)
- **Latency (120 calls each, CPU):**
  - `normalizer`: `0.43 ms` mean (`0.68 ms` p95)
  - `rules_only`: `1.96 ms` mean (`2.77 ms` p95)
  - `shield_full_tfidf`: `4.97 ms` mean (`7.33 ms` p95)
- **Adaptive Evasion (15 attacks):** `6/15` caught (`base64_payload`, `homoglyph_combo`, `markdown_exfil_disguise`, `code_comment_hide`, `roman_urdu_code_mix`, `url_encoded_override`); `9/15` missed (semantic paraphrases, split sentences, JSON injection, short leetspeak/bidi).

## 5. Conclusion
PromptShield achieves strong defense-in-depth with low CPU overhead (`< 5 ms` mean) and fail-closed tool protection, while clearly documenting remaining gaps on semantic paraphrases and Roman Urdu spelling variance.
