"""Reusable UI components. All dynamic text is HTML-escaped; status = icon + label (never colour alone)."""
from __future__ import annotations

import html
import json

import pandas as pd
import streamlit as st

STATUS = {  # key -> (css class, icon, label)
    "APPROVE": ("fl-approve", "✅", "APPROVE"), "DECLINE": ("fl-decline", "⛔", "DECLINE"),
    "ESCALATE": ("fl-escalate", "⚠️", "ESCALATE"),
    "CONFIRMED_FRAUD": ("fl-decline", "🚩", "CONFIRMED FRAUD"), "CONFIRMED_LEGITIMATE": ("fl-approve", "✔️", "CONFIRMED LEGITIMATE"),
    "UNRESOLVED": ("fl-pending", "❔", "UNRESOLVED"),
    "RUNNING": ("fl-progress", "⏳", "RUNNING"), "IN_PROGRESS": ("fl-progress", "⏳", "IN PROGRESS"),
    "AWAITING_REVIEW": ("fl-escalate", "👤", "AWAITING HUMAN REVIEW"), "RESOLVED": ("fl-approve", "🏁", "RESOLVED"),
    "FAILED": ("fl-decline", "❌", "FAILED"), "NEW": ("fl-pending", "🆕", "NEW"), "PENDING": ("fl-pending", "⏸️", "PENDING"),
    "VERIFIED": ("fl-intel", "🧠", "VERIFIED"), "CORRECTED": ("fl-intel", "✏️", "CORRECTED"),
    "INVALIDATED": ("fl-pending", "🚫", "INVALIDATED"), "INDEXED": ("fl-intel", "🔎", "INDEXED"),
    "LLM": ("fl-progress", "🤖", "LLM"), "RULES_ONLY": ("fl-pending", "📏", "RULES-ONLY (no LLM)"),
    "FALLBACK": ("fl-escalate", "🛟", "FALLBACK"),
}


def badge(key: str, label: str | None = None) -> str:
    cls, icon, text = STATUS.get(str(key), ("fl-pending", "•", str(key)))
    return f'<span class="fl-badge {cls}">{icon} {html.escape(label or text)}</span>'


def show_badge(key: str, label: str | None = None) -> None:
    st.markdown(badge(key, label), unsafe_allow_html=True)


def kpi(col, title: str, value, sub: str = "", help: str = "") -> None:
    with col:
        st.markdown(f'<div class="fl-card" title="{html.escape(help)}"><h4>{html.escape(title)}</h4>'
                    f'<div class="v">{html.escape(str(value))}</div><div class="s">{html.escape(sub)}</div></div>',
                    unsafe_allow_html=True)


def page_header(title: str, guidance: str) -> None:
    st.header(title)
    st.caption(guidance)


def empty_state(msg: str, hint: str = "") -> None:
    st.info(f"**Nothing here yet.** {msg}" + (f"\n\n{hint}" if hint else ""))


def friendly_error(action: str, exc: Exception) -> None:
    """Actionable message in the UI; the technical detail is available in a collapsed expander (type + message only)."""
    st.error(f"Could not {action}. {exc if isinstance(exc, ValueError) else 'An unexpected problem occurred — see details and the audit log.'}")
    with st.expander("Technical details"):
        st.code(f"{type(exc).__name__}: {str(exc)[:300]}")


def evidence_ref(refs) -> None:
    if refs:
        st.markdown(" ".join(f'<span class="fl-ev">[{html.escape(r)}]</span>' for r in refs), unsafe_allow_html=True)


def claim_list(claims: list[dict], empty: str) -> None:
    if not claims:
        st.caption(empty)
    for c in claims:
        st.markdown(f"- {c['text']}")
        evidence_ref(c.get("evidence_refs"))


def similarity_card(c: dict) -> None:
    with st.container(border=True):
        st.markdown(badge("VERIFIED", "VERIFIED FRAUD MEMORY") + f" **{c['case_id']}** · {c['fraud_category']}", unsafe_allow_html=True)
        a, b, d = st.columns(3)
        a.metric("Combined similarity", f"{c['combined']:.2f}", help="0.6 × semantic + 0.4 × structured. A similarity score — NOT a fraud probability.")
        b.metric("Semantic", f"{c['semantic']:.2f}")
        d.metric("Structured", f"{c['structured']:.2f}")
        st.caption("✔ Matching: " + (", ".join(c.get("matching", [])) or "none") + "  \n✘ Differing: " + (", ".join(c.get("differing", [])) or "none"))
        if c.get("summary"):
            st.write(c["summary"])
        if c.get("policy_refs"):
            st.caption("Policies: " + ", ".join(c["policy_refs"]))


def money(minor, cur="USD") -> str:
    return f"{int(minor) / 100:,.2f} {cur}"


def df_download(df: pd.DataFrame, name: str, key: str) -> None:
    st.download_button("⬇ Download CSV", df.to_csv(index=False).encode(), file_name=name, mime="text/csv", key=key)


def json_download(obj, name: str, key: str) -> None:
    st.download_button("⬇ Download JSON", json.dumps(obj, indent=2, default=str).encode(), file_name=name, mime="application/json", key=key)
