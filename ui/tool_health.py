"""Control Center → Tool Health: live tool probes (through the real gateway), connection checks, historical reliability."""
from datetime import datetime, timezone

import plotly.express as px
import streamlit as st

from agent import health as H
from agent.security import sim_flags
from ui import components as C

ORDER = ["FAILED", "SIMULATED_FAILURE", "DEGRADED", "DISABLED", "OK"]


def _run():
    with st.spinner("Probing tools and connections…"):
        st.session_state["health"] = dict(tools=H.probe_tools(), conns=H.probe_connections(),
                                          at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"))


def _table(rows, cols):
    import pandas as pd
    d = pd.DataFrame(rows)
    d["status"] = d["status"].map(lambda s: f"{C.STATUS.get(s, ('', '•'))[1]} {s.replace('_', ' ').title()}")
    return d[cols]


@st.fragment(run_every=10.0)
def _auto():
    _run()
    _body()


def _body():
    h = st.session_state.get("health")
    if not h:
        C.empty("No health check run yet.", "Click “Run health check”.")
        return
    tools, conns = h["tools"], h["conns"]
    cnt = lambda rows, s: sum(1 for r in rows if r["status"] == s)
    k = st.columns(5)
    C.kpi(k[0], "Tools OK", f"{cnt(tools, 'OK')}/{len(tools)}", "live probe")
    C.kpi(k[1], "Degraded / failed", cnt(tools, "DEGRADED") + cnt(tools, "FAILED") + cnt(tools, "SIMULATED_FAILURE"), "needs attention")
    C.kpi(k[2], "Disabled by version", cnt(tools, "DISABLED"), "expected, not an error")
    C.kpi(k[3], "Connections healthy", f"{cnt(conns, 'OK')}/{len(conns)}", "dependencies")
    bad = any(r["status"] in ("FAILED", "SIMULATED_FAILURE") and r.get("critical", True) for r in tools + conns)
    warn = any(r["status"] in ("DEGRADED", "FAILED", "SIMULATED_FAILURE") for r in tools + conns)
    with k[4]:
        st.markdown("**Overall**")
        C.show_badge("FAILED" if bad else "DEGRADED" if warn else "OK", "Action needed" if bad else "Degraded" if warn else "Healthy")
        st.caption(f"Checked at {h['at']}")
    st.markdown("#### Connections")
    st.dataframe(_table(conns, ["connection", "status", "detail", "latency_ms"]), hide_index=True, width="stretch")
    st.markdown("#### Tools (probed through the real gateway)")
    st.dataframe(_table(tools, ["tool", "critical", "status", "latency_ms", "records", "error_category", "note"]), hide_index=True, width="stretch",
                 column_config={"critical": st.column_config.CheckboxColumn("Critical", help="A critical tool failure triggers the rules fallback (ESCALATE)."),
                                "latency_ms": st.column_config.NumberColumn("Latency (ms)", format="%.1f")})


def render():
    st.caption("Shows whether each agent tool and its backing connection is working right now. Probes are read-only, run through the same gateway "
               "the agent uses (so failure simulations show up), and use one existing alert as a trusted sample. No record contents or secrets are displayed.")
    on = sim_flags()
    if on:
        C.warn("Failure simulation ACTIVE: " + ", ".join(sorted(on)) + " — matching tools are expected to show as simulated failures.")
    a, b = st.columns([1, 2])
    if a.button("Run health check", type="primary") or "health" not in st.session_state:
        _run()
    auto = b.toggle("Auto-refresh every 10 s", value=False, help="Re-probes continuously while this tab is open.")
    _auto() if auto else _body()

    st.markdown("#### Historical reliability (from real tool-call logs)")
    d = H.tool_stats()
    if d.empty:
        C.empty("No tool calls logged yet.", "Run an investigation to populate reliability statistics (N/A until then).")
    else:
        st.dataframe(d, hide_index=True, width="stretch", column_config={
            "success_pct": st.column_config.ProgressColumn("Success %", min_value=0, max_value=100, format="%.1f"),
            "last_error": "Last error category"})
        st.plotly_chart(C.style_fig(px.bar(d, x="tool", y="p95_ms"), "P95 tool latency", "Tool", "ms"), width="stretch")
        st.caption("Includes rejected calls (e.g. red-team and security tests) and simulated failures, so success % reflects logged history, not only production-like use.")
    st.markdown("#### Optional: LLM connectivity")
    if st.button("Test LLM connection", help="Sends one tiny request (a few tokens). Never shows credentials."):
        r = H.test_llm_connection()
        (st.success if r["ok"] else st.warning)(r["detail"])
