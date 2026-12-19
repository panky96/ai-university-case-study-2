"""Minimal, class-based CSS (no reliance on Streamlit-internal DOM selectors) + theme-aware Plotly templates."""
from __future__ import annotations

import streamlit as st

PALETTE = dict(approve="#16A34A", decline="#DC2626", escalate="#D97706", progress="#2563EB",
               pending="#64748B", intel="#7C3AED")

CSS = """
<style>
.fl-badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid currentColor;margin-right:6px;white-space:nowrap}
.fl-approve{color:#16A34A}.fl-decline{color:#DC2626}.fl-escalate{color:#D97706}.fl-progress{color:#2563EB}
.fl-pending{color:#64748B}.fl-intel{color:#7C3AED}
.fl-demo{background:#D97706;color:#fff;border-color:#D97706}
.fl-card{border:1px solid rgba(100,116,139,.35);border-radius:10px;padding:12px 14px;margin-bottom:8px}
.fl-card h4{margin:0 0 4px 0;font-size:.85rem;font-weight:500;opacity:.75}
.fl-card .v{font-size:1.6rem;font-weight:700;line-height:1.2}
.fl-card .s{font-size:.75rem;opacity:.7}
.fl-header{display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:4px 0 8px 0;border-bottom:1px solid rgba(100,116,139,.3);margin-bottom:12px}
.fl-brand{font-weight:800;font-size:1.15rem;margin-right:8px}
.fl-ev{font-family:monospace;font-size:.78rem;opacity:.8}
</style>
"""


def inject() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def is_dark() -> bool:
    try:
        return st.context.theme.type == "dark"
    except Exception:
        return False


def plotly_template() -> str:
    return "plotly_dark" if is_dark() else "plotly_white"
