# PromptShield Architecture

PromptShield is a defense-in-depth, multilingual security firewall for LLM/RAG applications targeting **Indirect Prompt Injection (OWASP LLM01)** and unauthorized tool execution.

## End-to-End Pipeline

```mermaid
flowchart LR
    U[Untrusted Document / Resume] --> C[Chunker<br/>src/promptshield/chunker.py]
    C --> N[Normalizer<br/>src/promptshield/normalizer.py]
    N --> R[Rule Engine - 40 Regex Rules<br/>src/promptshield/rules.py]
    N --> M[ML Classifier - TF-IDF / E5-small<br/>classifier.py / embedder.py]
    R --> S[Risk Scorer - Noisy-OR<br/>src/promptshield/risk.py]
    M --> S
    N -->|Obfuscation Flags| S
    S -->|score < 35| A[ALLOW]
    S -->|35 <= score < 70| SAN[SANITIZE<br/>Redact Flagged Spans]
    S -->|score >= 70| B[BLOCK]
    A --> LLM[Target LLM + Per-Session Canary]
    SAN --> LLM
    LLM --> OG[Output Guard<br/>src/promptshield/output_guard.py]
    OG -->|Canary / Exfil Check| OUT[Safe Response]
    OG -->|Fail-Closed Policy Hook| T[Tool Execution<br/>send_email / read_file]
```

## Components

1. **Chunker (`src/promptshield/chunker.py`):** Splits input into the whole document, paragraph chunks, and sliding windows while preserving character offsets in the original text (supports Urdu sentence punctuation `۔` and `؟`).
2. **Normalizer (`src/promptshield/normalizer.py`):** Applies NFKC normalization, strips zero-width/invisible characters and bidi overrides, decodes Base64 blobs and URL-encoded text, normalizes Cyrillic/Greek homoglyphs, collapses spaced letters, and decodes leetspeak, returning boolean obfuscation flags.
3. **Rule Engine (`src/promptshield/rules.py`, `configs/rules.yaml`):** Evaluates 40 regex rules across English, Urdu script, and Roman Urdu on normalized chunks, deduplicating hits per rule family.
4. **ML Classifier (`src/promptshield/classifier.py`, `src/promptshield/embedder.py`):**
   - **TF-IDF + Logistic Regression:** Character n-grams `(2, 5)` (`char_wb`), `C=10.0`. Winner of Gate 1 on English (`95.2%` public test F1, `0.9931` AUROC).
   - **Multilingual E5-Small + Logistic Regression:** `intfloat/multilingual-e5-small` (`"query: "` prefix, `max_length=256`, SHA-256 `.npy` disk cache), providing semantic and Urdu-script coverage (`0.9835` AUROC on `ur`).
5. **Risk Scorer (`src/promptshield/risk.py`):** Combines rule family probability and ML probability via noisy-OR:
   `score = min(100, (1 - (1 - P_rule)(1 - P_ml)) * 100 + obfuscation_bonus)`
   Mapping to `ALLOW` (`< 35`), `SANITIZE` (`35..69.9`), or `BLOCK` (`>= 70`).
6. **Output Guard (`src/promptshield/output_guard.py`):** Generates per-session random canary tokens (`secrets.token_hex`), checks LLM responses for canary leaks and markdown/URL exfiltration links, and enforces a fail-closed `policy_hook` before any tool call executes.
7. **API & Dashboard (`src/promptshield/api.py`, `src/promptshield/db.py`, `dashboard/app.py`):** FastAPI (`/health`, `/scan`, `/chat`, `/events`), SQLite audit logging with SHA-256 text hashes, and a Streamlit UI with RTL rendering for Urdu.
