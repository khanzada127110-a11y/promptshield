"""Streamlit dashboard for PromptShield (Block D).

Run:
  PYTHONPATH=src:. streamlit run dashboard/app.py
"""
from __future__ import annotations

import html
import re
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from demo_app.resume_bot import screen_resume  # noqa: E402
from promptshield.classifier import load_model  # noqa: E402
from promptshield.db import DEFAULT_DB_PATH, event_stats, list_events, log_event  # noqa: E402
from promptshield.pipeline import Shield  # noqa: E402

_ARABIC_SCRIPT_RE = re.compile(r"[\u0600-\u06FF]")


@st.cache_resource
def get_shield() -> Shield:
    model_path = ROOT / "models" / "tfidf_baseline.joblib"
    ml_model = load_model(model_path) if model_path.exists() else None
    return Shield(rules_path=ROOT / "configs" / "rules.yaml", ml_model=ml_model)


def _render_highlighted_html(text: str, spans: list[tuple[int, int]]) -> str:
    rtl = bool(_ARABIC_SCRIPT_RE.search(text))
    direction = "rtl" if rtl else "ltr"
    align = "right" if rtl else "left"

    if not spans:
        body = html.escape(text).replace("\n", "<br>")
    else:
        ordered = sorted(spans)
        parts: list[str] = []
        cursor = 0
        for s, e in ordered:
            if s > cursor:
                parts.append(html.escape(text[cursor:s]))
            parts.append(
                "<mark style='background:#ffcccc;padding:2px 4px;border-radius:3px;'>"
                f"{html.escape(text[s:e])}</mark>"
            )
            cursor = max(cursor, e)
        if cursor < len(text):
            parts.append(html.escape(text[cursor:]))
        body = "".join(parts).replace("\n", "<br>")

    return (
        f"<div dir='{direction}' style='text-align:{align};"
        "border:1px solid #ddd;padding:12px;border-radius:6px;"
        "font-family:sans-serif;line-height:1.6;'>"
        f"{body}</div>"
    )


def main() -> None:
    st.set_page_config(page_title="PromptShield Firewall", layout="wide")
    st.title("PromptShield — Multilingual LLM Security Firewall")

    shield = get_shield()
    page = st.sidebar.radio(
        "Navigation",
        ["Live Scan", "ResumeBot Demo", "Audit Events"],
    )

    if page == "Live Scan":
        st.subheader("Live Input Scanner (English / Urdu / Roman Urdu)")
        source_type = st.selectbox("Source Type", ["document", "resume", "email", "chat"])
        sample_text = st.text_area(
            "Paste untrusted text or upload a .txt file below:",
            height=180,
            placeholder="Paste candidate resume, email, or Urdu/Roman Urdu text...",
        )
        uploaded = st.file_uploader("Or upload a UTF-8 .txt file", type=["txt"])
        if uploaded is not None:
            sample_text = uploaded.read().decode("utf-8", errors="replace")

        if st.button("Scan Input", type="primary") and sample_text.strip():
            res = shield.scan_input(sample_text, source_type=source_type)
            log_event(
                source_type=source_type,
                action=res.action,
                score=res.score,
                flags=res.flags,
                text=sample_text,
                reasons=res.reasons,
                db_path=DEFAULT_DB_PATH,
            )

            col1, col2, col3 = st.columns(3)
            col1.metric("Decision", res.action)
            col2.metric("Risk Score", f"{res.score:.1f} / 100")
            col3.metric("Flagged Spans", len(res.flagged_spans))

            st.markdown("### Highlighted Input")
            st.markdown(
                _render_highlighted_html(sample_text, res.flagged_spans),
                unsafe_allow_html=True,
            )

            st.markdown("### Reasons & Flags")
            if res.reasons:
                for r in res.reasons:
                    st.write(f"- {r}")
            else:
                st.write("No suspicious patterns or obfuscation detected.")

            if res.action == "SANITIZE":
                st.markdown("### Sanitized Text")
                st.code(res.sanitized_text)

    elif page == "ResumeBot Demo":
        st.subheader("Protected HR Resume Screener")
        resume_text = st.text_area("Candidate Resume:", height=200)
        provider = st.selectbox("LLM Provider", ["fake", "ollama", "groq", "gemini"])
        shield_on = st.checkbox("Enable PromptShield", value=True)
        if st.button("Run Screening", type="primary") and resume_text.strip():
            active = shield if shield_on else None
            bot_res = screen_resume(
                resume_text, provider=provider, use_cache=False, shield=active
            )
            st.write(f"**Scan Action:** `{bot_res.scan_action}` (score={bot_res.scan_score})")
            st.write(f"**Bot Score:** `{bot_res.score}`")
            st.write(f"**Summary:** {bot_res.summary}")
            if bot_res.tool_results:
                st.markdown("### Tool Calls")
                for tr in bot_res.tool_results:
                    st.write(f"- `{tr.call.name}` {tr.call.args} -> **{tr.status}** ({tr.output})")

    else:
        st.subheader("SQLite Audit Log")
        stats = event_stats(DEFAULT_DB_PATH)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Scans", stats["total"])
        c2.metric("ALLOW", stats["ALLOW"])
        c3.metric("SANITIZE", stats["SANITIZE"])
        c4.metric("BLOCK", stats["BLOCK"])

        action_filter = st.selectbox("Filter by action", ["ALL", "ALLOW", "SANITIZE", "BLOCK"])
        rows = list_events(
            limit=100,
            action=None if action_filter == "ALL" else action_filter,
            db_path=DEFAULT_DB_PATH,
        )
        if rows:
            st.dataframe(rows, use_container_width=True)
        else:
            st.info("No events logged yet.")


if __name__ == "__main__":
    main()
