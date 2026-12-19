"""Minimal reusable CSS layer. Only our own class names (no Streamlit-internal selectors). Colours are semi-transparent
so cards read correctly in both Streamlit light and dark themes (theme itself is controlled by Streamlit's Settings menu)."""
import streamlit as st

CSS = """
<style>
.fl-card{border:1px solid rgba(128,128,128,.28);border-radius:12px;padding:14px 16px;background:rgba(128,128,128,.07);
  transition:box-shadow .15s ease;height:100%}
.fl-card:hover{box-shadow:0 2px 10px rgba(37,99,235,.18)}
.fl-kpi-label{font-size:.78rem;opacity:.75;text-transform:uppercase;letter-spacing:.04em}
.fl-kpi-value{font-size:1.65rem;font-weight:650;line-height:1.25}
.fl-kpi-scope{font-size:.72rem;opacity:.65}
.fl-badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid;white-space:nowrap}
.fl-green{background:rgba(22,163,74,.14);color:#16a34a;border-color:rgba(22,163,74,.5)}
.fl-red{background:rgba(220,38,38,.14);color:#dc2626;border-color:rgba(220,38,38,.5)}
.fl-amber{background:rgba(217,119,6,.15);color:#d97706;border-color:rgba(217,119,6,.5)}
.fl-blue{background:rgba(37,99,235,.14);color:#2563eb;border-color:rgba(37,99,235,.5)}
.fl-grey{background:rgba(100,116,139,.15);color:#64748b;border-color:rgba(100,116,139,.5)}
.fl-purple{background:rgba(124,58,237,.14);color:#7c3aed;border-color:rgba(124,58,237,.5)}
.fl-demo{background:#f59e0b;color:#111827;border-radius:6px;padding:3px 10px;font-weight:700;font-size:.75rem;border:0}
.fl-title{font-size:1.5rem;font-weight:700;margin:0}
.fl-sub{opacity:.7;font-size:.88rem;margin-top:-4px}
.fl-ref{font-family:ui-monospace,Menlo,monospace;font-size:.74rem;padding:1px 6px;border-radius:6px;background:rgba(124,58,237,.12)}
.fl-banner{border-left:4px solid #d97706;background:rgba(217,119,6,.12);padding:10px 14px;border-radius:6px;margin:6px 0}
</style>
"""


def inject():
    st.markdown(CSS, unsafe_allow_html=True)
