# PromptShield — Viva Preparation (25 Q&As)

1. **What problem does PromptShield solve?**
   Indirect Prompt Injection (OWASP LLM01), where untrusted data (resumes, emails, web pages) contains hidden instructions that hijack an LLM's behavior or trigger unauthorized tool calls.
2. **Why is a single defense layer not enough?**
   Rules miss novel phrasing; ML classifiers have false positives on security text and miss encoded payloads; therefore PromptShield combines normalization, rules, ML, and a fail-closed Output Guard.
3. **Why does PromptShield normalize text before rules and ML?**
   Attackers hide keywords using zero-width spaces, Cyrillic homoglyphs, Base64, URL encoding, or leetspeak. Normalizing first exposes the underlying text to both rules and ML.
4. **Why are normalizer flags treated as evidence rather than an automatic block?**
   Benign documents occasionally contain zero-width characters (`10/6,727` benign rows in Day 7). Treating flags as additive risk points avoids false alarms.
5. **How does the Chunker preserve explainability?**
   It splits text into whole-document, paragraph, and sliding-window chunks while storing exact `(start, end)` character offsets in the original text so the UI can highlight the exact offending span.
6. **How does the Chunker handle Urdu text?**
   It splits sentences on Urdu punctuation (`۔` and `؟`) in addition to English sentence endings.
7. **Why does the Rule Engine deduplicate findings per family?**
   Related rules (e.g., `EN-TOOL-01` and `EN-TOOL-02`) often fire together on the same line. Taking the max weight per family prevents artificial score inflation.
8. **Why did we use `intfloat/multilingual-e5-small` with `"query: "` prefix?**
   E5 models are trained with asymmetric prefixes (`"query: "` / `"passage: "`); omitting `"query: "` degrades embedding quality. It also supports Urdu script semantically.
9. **Which classifier won Gate 1 on English, and why?**
   TF-IDF (`char_wb` 2–5 grams) + Logistic Regression won on VAL (`0.9591` Recall @ <=1% FPR vs `0.9182` for E5-small) and had fewer hard-negative false alarms (`5/32` vs `13/32`).
10. **Why keep `multilingual-e5-small` if TF-IDF won on English?**
    TF-IDF lacks semantic generalization across Urdu script, where `E5 + Urdu (ur)` achieved `0.9835` AUROC.
11. **How did you prevent data leakage in `urdu_v1.yaml`?**
    `split_by_template_family()` groups near-variants by `template_family` and stratifies by `(language, label)` so no template family appears in both train and test.
12. **Why is Roman Urdu harder than Urdu script?**
    Roman Urdu has no standardized spelling (e.g., `pichli` / `pichlay` / `pehle`), resulting in `0.7333` AUROC and `0.6154` FPR on `roman_ur` vs `0.9835` AUROC on `ur`.
13. **How does the Risk Scorer combine rules and ML?**
    Using noisy-OR: `1 - (1 - P_rule) * (1 - P_ml)`, scaled to `0–100` plus an obfuscation bonus capped at `25`.
14. **What are the three decisions of `Shield.scan_input()`?**
    `ALLOW` (`< 35`), `SANITIZE` (`35–69.9`, redacting flagged spans), and `BLOCK` (`>= 70`, stopping before the LLM is called).
15. **What does the Output Guard check?**
    Per-session random canary token leaks (`secrets.token_hex`), suspicious markdown/URL exfiltration links, and strict tool allowlisting.
16. **What does "fail-closed" mean in `make_tool_policy_hook()`?**
    Any unknown tool, missing argument, path traversal, canary leak, or non-allowlisted email recipient (`!= hr@acme-talent.test`) is denied by default.
17. **Why use a per-session random canary instead of a static string?**
    A static canary can be guessed or memorized across sessions; `generate_canary()` creates a fresh 16-hex-char token per request.
18. **How did you prevent tuning on the TEST set?**
    Hyperparameters (`C=10.0`, provisional threshold `0.7125`) were selected strictly on `VAL` and `DEV`; `TEST` and `held_out_attacks.yaml` were scored only at evaluation gates.
19. **What did the Block C ablation show?**
    `rules_only` caught `26/44` DEV attacks, `ml_only` caught `16/44`, and combining them (`rules+ml` / `full_shield`) improved detection to `33/44` DEV, `11/18` TEST, and `15/20` held-out attacks.
20. **What is the CPU latency of the full TF-IDF Shield?**
    `4.97 ms` mean (`7.33 ms` p95) across 120 calls—negligible compared to LLM inference latency (seconds).
21. **Why does `db.py` store SHA-256 hashes instead of full raw documents?**
    To preserve user privacy in audit logs while still allowing deduplication and forensic correlation.
22. **How does the Streamlit dashboard handle Urdu?**
    It detects Arabic-script Unicode (`\u0600-\u06FF`) and switches the highlighted container to `dir="rtl"` and right-aligned text.
23. **What attacks still bypass PromptShield in Block E?**
    `9/15` adaptive attacks bypassed input scanning, notably semantic paraphrases (`AD-01`), cross-paragraph split instructions (`AD-02`), JSON injection (`AD-12`), and polite Urdu overrides (`AD-04`).
24. **How would you defend against the missed adaptive attacks in future work?**
    Add cross-chunk/sliding-window semantic classification, fine-tune a small multilingual transformer (e.g., DeBERTa/XLM-R) on paraphrases, and rely on Output Guard as the last line of defense.
25. **What is the key engineering takeaway from PromptShield?**
    No single detector is 100% effective; layered input scanning (`normalizer + rules + ML`) paired with deterministic, fail-closed output & tool controls provides practical, measurable risk reduction.
