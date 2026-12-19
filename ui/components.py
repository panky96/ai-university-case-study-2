"""Reusable UI components + shared helpers (DB access, status vocab, Plotly theming)."""
from __future__ import annotations

import html
import json

import pandas as pd
import streamlit as st

from data.database import ROOT, active_version, connect, load_settings

PAGES: dict = {}          # filled by app.py so pages can switch_page without importing app

STATUS = {   # label -> (css class, icon)
    "NEW": ("grey", "⚪"), "IN_PROGRESS": ("blue", "🔵"), "RUNNING": ("blue", "🔵"), "AWAITING_REVIEW": ("amber", "🟠"),
    "RESOLVED": ("green", "🟢"), "ESCALATED": ("amber", "🔶"), "FAILED": ("red", "🔴"),
    "APPROVE": ("green", "✅"), "DECLINE": ("red", "⛔"), "ESCALATE": ("amber", "⚠️"),
    "CONFIRMED_FRAUD": ("red", "🚩"), "CONFIRMED_LEGITIMATE": ("green", "✔️"), "UNRESOLVED": ("grey", "❔"),
    "HIGH": ("red", "▲"), "MEDIUM": ("amber", "◆"), "LOW": ("green", "▽"), "UNKNOWN": ("grey", "?"),
    "VERIFIED": ("purple", "🧠"), "CORRECTED": ("purple", "🧠"), "INVALIDATED": ("grey", "🚫"),
    "OK": ("green", "✅"), "DEGRADED": ("amber", "🟡"), "DISABLED": ("grey", "⏸"), "SIMULATED_FAILURE": ("amber", "🧪"),
    "INDEXED": ("green", "✔"), "PENDING": ("amber", "⏳"), "FALLBACK": ("amber", "🛟"), "RULES_ONLY": ("grey", "⚙️"), "LLM": ("blue", "🤖"),
}
LABEL = {"AWAITING_REVIEW": "Awaiting human review", "IN_PROGRESS": "Investigation in progress", "NEW": "New", "RESOLVED": "Resolved",
         "ESCALATED": "Escalated", "FAILED": "Failed investigation"}


_SCHEMA_OK = False


def conn():
    """Connection helper; ensures additive tables (e.g. live_events) exist on pre-existing databases (idempotent, once per process)."""
    global _SCHEMA_OK
    c = connect()
    if not _SCHEMA_OK:
        from data.database import init_schema
        init_schema(c)
        _SCHEMA_OK = True
    return c


def analyst() -> str:
    return load_settings()["analyst_reference"]


def badge(value: str, text: str | None = None) -> str:
    cls, icon = STATUS.get(str(value), ("grey", "•"))
    return f'<span class="fl-badge fl-{cls}">{icon} {html.escape(text or LABEL.get(value, str(value).replace("_", " ").title()))}</span>'


def show_badge(value: str, text: str | None = None):
    st.markdown(badge(value, text), unsafe_allow_html=True)


def page_header(title: str, guidance: str):
    st.markdown(f'<p class="fl-title">{html.escape(title)}</p><p class="fl-sub">{html.escape(guidance)}</p>', unsafe_allow_html=True)


def kpi(col, label: str, value, scope: str, help: str | None = None):
    v = "N/A" if value is None else value
    with col:
        st.markdown(f'<div class="fl-card"><div class="fl-kpi-label">{html.escape(label)}</div><div class="fl-kpi-value">{html.escape(str(v))}</div>'
                    f'<div class="fl-kpi-scope">{html.escape(scope)}</div></div>', unsafe_allow_html=True)
        if help:
            st.caption(help)


def empty(msg: str, hint: str = ""):
    st.info(f"**{msg}**" + (f"  \n{hint}" if hint else ""), icon="ℹ️")


def warn(msg: str):
    st.markdown(f'<div class="fl-banner">⚠️ {html.escape(msg)}</div>', unsafe_allow_html=True)


def evidence_ref(ref: str) -> str:
    return f'<span class="fl-ref">{html.escape(ref)}</span>'


def similarity_card(c: dict):
    with st.container(border=True):
        a, b = st.columns([3, 2])
        a.markdown(f"**{c['case_id']}** · {c['fraud_category'].replace('_', ' ')}  " + badge("CONFIRMED_FRAUD", "Verified fraud"), unsafe_allow_html=True)
        b.progress(min(1.0, c["combined"]), text=f"Combined similarity {c['combined']:.2f}")
        st.caption(f"Semantic {c['semantic']:.2f} · Structured {c['structured']:.2f} (resemblance score — not a fraud probability)")
        m, d = st.columns(2)
        m.markdown("**Matching indicators**  \n" + ("  \n".join(f"✅ {x}" for x in c["matching"]) or "—"))
        d.markdown("**Differing indicators**  \n" + ("  \n".join(f"↔️ {x}" for x in c["differing"]) or "—"))
        if c.get("summary") or c.get("case_summary_untrusted"):
            st.caption("Sanitized summary: " + (c.get("summary") or c.get("case_summary_untrusted")))
        if c.get("policy_refs"):
            st.caption("Policies: " + ", ".join(c["policy_refs"]))


def plotly_template() -> str:
    try:
        return "plotly_dark" if st.context.theme.type == "dark" else "plotly_white"
    except Exception:
        return "plotly_white"


def style_fig(fig, title: str, xt: str | None = None, yt: str | None = None):
    fig.update_layout(title=title, template=plotly_template(), margin=dict(l=10, r=10, t=50, b=10), height=320,
                      xaxis_title=xt, yaxis_title=yt, legend_title_text="")
    return fig


def df(sql: str, params: tuple = ()) -> pd.DataFrame:
    c = conn()
    try:
        return pd.read_sql_query(sql, c, params=params)
    finally:
        c.close()


def read_json(path) -> dict | None:
    p = ROOT / path
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def pct(m: dict | None) -> str:
    if not m or m.get("value") is None:
        return "N/A"
    return f"{m['value'] * 100:.1f}%  ({m['num']}/{m['den']})"


def current_version() -> str:
    c = conn()
    try:
        return active_version(c)
    finally:
        c.close()
