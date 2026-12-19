"""Overview: KPIs and charts computed from the actual database (nothing hard-coded)."""
import json

import plotly.express as px
import streamlit as st

from ui import components as C


def render():
    C.page_header("Overview", "Operational snapshot of the synthetic alert queue and completed investigations. Metrics here are NOT held-out evaluation results.")
    c = C.conn()
    q = lambda sql, *a: c.execute(sql, a).fetchone()[0]
    total_txn, total_alerts = q("SELECT COUNT(*) FROM transactions"), q("SELECT COUNT(*) FROM alerts")
    pending = q("SELECT COUNT(*) FROM alerts WHERE investigation_status='NEW'")
    live_new = q("SELECT COUNT(*) FROM live_events e JOIN alerts a USING(alert_id) WHERE a.investigation_status='NEW'")
    awaiting = q("SELECT COUNT(*) FROM investigations WHERE status='AWAITING_REVIEW'")
    fraud = q("SELECT COUNT(*) FROM analyst_decisions WHERE fraud_outcome='CONFIRMED_FRAUD'")
    legit = q("SELECT COUNT(*) FROM analyst_decisions WHERE fraud_outcome='CONFIRMED_LEGITIMATE'")
    esc = q("SELECT COUNT(*) FROM investigations WHERE recommendation='ESCALATE'")
    lat = c.execute("SELECT AVG(latency) FROM investigations WHERE latency IS NOT NULL").fetchone()[0]
    c.close()
    r1 = st.columns(4); r2 = st.columns(4)
    C.kpi(r1[0], "Total transactions", total_txn, "all synthetic records")
    C.kpi(r1[1], "Total alerts", total_alerts, "all synthetic records")
    C.kpi(r1[2], "Pending investigations", pending, f"alerts with status NEW ({live_new} from live feed)")
    C.kpi(r1[3], "Awaiting human review", awaiting, "investigations")
    C.kpi(r2[0], "Confirmed fraud", fraud, "analyst decisions")
    C.kpi(r2[1], "Confirmed legitimate", legit, "analyst decisions")
    C.kpi(r2[2], "Escalated (AI recommendation)", esc, "completed investigations")
    C.kpi(r2[3], "Avg investigation time", None if lat is None else f"{lat:.1f} s", "completed investigations (excludes analyst wait)")
    if not (fraud or legit or awaiting):
        C.empty("No investigations completed yet.", "Open the Alert Queue and investigate an alert to populate decision-based metrics.")

    st.markdown("#### Charts")
    a, b, c3 = st.columns(3)
    d = C.df("SELECT substr(alert_timestamp,1,10) AS day, COUNT(*) AS alerts FROM alerts GROUP BY day ORDER BY day")
    a.plotly_chart(C.style_fig(px.bar(d, x="day", y="alerts"), "Fraud alerts over time", "Alert date", "Alerts"), width="stretch")
    d = C.df("SELECT investigation_status AS status, COUNT(*) AS n FROM alerts GROUP BY 1")
    d["status"] = d["status"].map(lambda s: C.LABEL.get(s, s))
    b.plotly_chart(C.style_fig(px.pie(d, names="status", values="n", hole=.45), "Alert status distribution"), width="stretch")
    d = C.df("SELECT fraud_category, COUNT(*) n FROM (SELECT fraud_category FROM cases WHERE verified_outcome='CONFIRMED_FRAUD' UNION ALL "
             "SELECT fraud_category FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED')) GROUP BY 1")
    if d.empty:
        c3.info("No confirmed fraud categories yet.")
    else:
        c3.plotly_chart(C.style_fig(px.bar(d, x="fraud_category", y="n"), "Confirmed fraud categories (historical + memory)", "Category", "Cases"), width="stretch")
    a, b, c3 = st.columns(3)
    d = C.df("SELECT CASE WHEN initial_risk_score>=70 THEN 'HIGH' WHEN initial_risk_score>=40 THEN 'MEDIUM' ELSE 'LOW' END AS level, COUNT(*) n FROM alerts GROUP BY 1")
    a.plotly_chart(C.style_fig(px.bar(d, x="level", y="n", color="level", color_discrete_map={"HIGH": "#dc2626", "MEDIUM": "#d97706", "LOW": "#16a34a"}),
                               "Alert risk-level distribution (initial alert score)", "Risk level", "Alerts"), width="stretch")
    d = C.df("SELECT created_at, latency, agent_version FROM investigations WHERE latency IS NOT NULL ORDER BY created_at")
    if d.empty:
        b.info("No investigation latency data yet.")
    else:
        b.plotly_chart(C.style_fig(px.line(d, x="created_at", y="latency", color="agent_version", markers=True), "Investigation latency trend", "Created", "Seconds"), width="stretch")
    d = C.df("SELECT recommendation, COUNT(*) n FROM investigations WHERE recommendation IS NOT NULL GROUP BY 1")
    if d.empty:
        c3.info("No recommendations yet.")
    else:
        c3.plotly_chart(C.style_fig(px.bar(d, x="recommendation", y="n", color="recommendation", color_discrete_map={"APPROVE": "#16a34a", "DECLINE": "#dc2626", "ESCALATE": "#d97706"}),
                                    "Recommendation outcome distribution", "Recommendation", "Investigations"), width="stretch")

    st.markdown("#### Recent alerts")
    d = C.df("SELECT a.alert_id, a.transaction_id, t.amount/100.0 AS amount, t.currency, a.alert_type, a.initial_risk_score, a.investigation_status, a.alert_timestamp "
             "FROM alerts a JOIN transactions t USING(transaction_id) ORDER BY a.alert_timestamp DESC LIMIT 8")
    d["investigation_status"] = d["investigation_status"].map(lambda s: C.LABEL.get(s, s))
    st.dataframe(d, hide_index=True, width="stretch", column_config={"amount": st.column_config.NumberColumn(format="%.2f")})
    st.markdown("#### Quick actions")
    q1, q2, q3, q4 = st.columns(4)
    if q1.button("View pending alerts", width="stretch"):
        st.switch_page(C.PAGES["alert_queue"])
    if q2.button("Investigate next alert", width="stretch", type="primary"):
        c = C.conn(); r = c.execute("SELECT alert_id FROM alerts WHERE investigation_status='NEW' ORDER BY initial_risk_score DESC, alert_timestamp LIMIT 1").fetchone(); c.close()
        if r:
            st.session_state["alert_id"] = r["alert_id"]; st.switch_page(C.PAGES["investigation"])
        else:
            st.toast("No pending alerts.")
    if q3.button("View fraud intelligence", width="stretch"):
        st.switch_page(C.PAGES["fraud_intelligence"])
    if q4.button("Run evaluation", width="stretch"):
        st.switch_page(C.PAGES["evaluation"])
