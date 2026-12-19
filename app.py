"""FraudLens AI — Streamlit entry point.  Run:  streamlit run app.py"""
import os
from pathlib import Path

import streamlit as st

from data.database import ROOT, db_path, load_settings

st.set_page_config(page_title="FraudLens AI", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

from ui import components as C  # noqa: E402
from ui import styles  # noqa: E402


@st.cache_resource(show_spinner="Loading embedding model and retrieval indexes (first run only)…")
def _warm():
    """Cache the embedding model + immutable policy index. Live operational evidence is never cached."""
    from agent import retrieval
    retrieval.warm_up()
    return True


def _bootstrap() -> list[str]:
    """Create the synthetic DB on first run; return setup messages (shown, never a stack trace)."""
    msgs = []
    if not Path(db_path()).exists():
        from data import generate_data
        with st.spinner("Generating synthetic dataset (seed 42)…"):
            generate_data.build()
        msgs.append("Synthetic database generated.")
    from agent.graph import reap_stale
    reap_stale()
    from agent import ingest
    ingest.start_poller()          # singleton daemon thread; safe across Streamlit reruns
    return msgs


def _status() -> dict:
    from agent.router import llm_configured
    from agent import retrieval
    try:
        c = C.conn(); n = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]; c.close(); dbs = f"OK · {n} alerts"
    except Exception:
        dbs = "unavailable"
    kb = "ready" if (ROOT / "data" / "policies.json").exists() else "missing"
    return dict(db=dbs, kb=kb, llm="configured (not verified)" if llm_configured() else "not configured → rules-only", model=retrieval.model_name())


def main():
    styles.inject()
    notes = _bootstrap()
    _warm()
    from ui import alert_queue, control_center, evaluation, fraud_intelligence, investigation, live_feed, overview
    pages = {
        "overview": st.Page(overview.render, title="Overview", icon="📊", url_path="overview", default=True),
        "live_feed": st.Page(live_feed.render, title="Live Feed", icon="📡", url_path="live-feed"),
        "alert_queue": st.Page(alert_queue.render, title="Alert Queue", icon="🚨", url_path="alert-queue"),
        "investigation": st.Page(investigation.render, title="Investigation", icon="🔎", url_path="investigation"),
        "fraud_intelligence": st.Page(fraud_intelligence.render, title="Fraud Intelligence", icon="🧠", url_path="fraud-intelligence"),
        "evaluation": st.Page(evaluation.render, title="Evaluation & Security", icon="🧪", url_path="evaluation-security"),
        "control_center": st.Page(control_center.render, title="Control Center", icon="🎛️", url_path="control-center"),
    }
    C.PAGES.update(pages)
    nav = st.navigation(list(pages.values()))
    stt, ver, s = _status(), C.current_version(), load_settings()
    with st.sidebar:
        st.markdown("### 🛡️ FraudLens AI")
        st.caption("Investigate. Understand. Remember. Protect.")
        st.markdown(f"**Agent version:** {C.badge('LLM', ver)}", unsafe_allow_html=True)
        st.markdown(f"**Database:** {stt['db']}  \n**Knowledge base:** {stt['kb']}  \n**Model connectivity:** {stt['llm']}  \n**Embeddings:** {stt['model']}")
        st.markdown(f"**Analyst:** {s['analyst_reference']}")
        st.caption("Theme: use the ⋮ menu → Settings → Theme (light/dark). Charts follow the active theme.")
        st.caption(f"App v{s['app_version']}")
        st.warning("Synthetic environment. No real financial actions.", icon="🧪")
    # header
    h1, h2, h3 = st.columns([3, 3, 3])
    h1.markdown(f"**🛡️ FraudLens AI** · {nav.title}")
    h2.markdown(f"Agent {C.badge('LLM', ver)} · System {C.badge('RESOLVED', 'Operational')}", unsafe_allow_html=True)
    h3.markdown('<span class="fl-demo">DEMO / SYNTHETIC DATA</span>', unsafe_allow_html=True)
    flags = _active_sims()
    if flags:
        C.warn("Failure simulation ACTIVE: " + ", ".join(flags) + " — investigations will exercise real fallback branches.")
    if not os.environ.get("LLM_API_KEY"):
        st.info("Model credentials are not configured: investigations run in labeled **RULES_ONLY** mode (not LLM results). Copy `.env.example` to `.env` to enable the LLM.", icon="🔑")
    for n in notes:
        st.toast(n)
    nav.run()


def _active_sims() -> list[str]:
    from agent.security import sim_flags
    return sorted(sim_flags())


main()
