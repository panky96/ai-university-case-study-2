"""Alert worklist: search/filter/sort, row selection, open investigation."""
import streamlit as st

from ui import components as C

PRIORITY = "CASE WHEN a.initial_risk_score>=70 THEN 'High' WHEN a.initial_risk_score>=40 THEN 'Medium' ELSE 'Low' END"


@st.fragment(run_every=3.0)
def render():
    C.page_header("Alert Queue", "Select an alert to collect evidence from the synthetic transaction, device and merchant systems.")
    d = C.df(f"""SELECT a.alert_id, a.transaction_id, t.amount/100.0 AS amount, t.currency, a.alert_type AS category, a.initial_risk_score AS risk,
                 {PRIORITY} AS priority, a.alert_timestamp, a.investigation_status AS status,
                 COALESCE((SELECT d.final_simulated_action FROM analyst_decisions d JOIN investigations i USING(investigation_id) WHERE i.alert_id=a.alert_id LIMIT 1),'Pending') AS analyst_review,
                 CASE WHEN EXISTS (SELECT 1 FROM live_events e WHERE e.alert_id=a.alert_id) THEN 'Live' ELSE 'Seed' END AS source
                 FROM alerts a JOIN transactions t USING(transaction_id)""")
    if d.empty:
        C.empty("No alerts found.", "Regenerate synthetic data from Control Center → Data and System Settings.")
        return
    f1, f2, f3, f4 = st.columns(4)
    sa = f1.text_input("Alert ID", placeholder="A0xx"); stx = f2.text_input("Transaction ID", placeholder="T0xxx")
    stat = f3.multiselect("Status", sorted(d.status.unique()), format_func=lambda s: C.LABEL.get(s, s))
    pri = f4.multiselect("Priority / risk level", ["High", "Medium", "Low"])
    g1, g2, g3, g4 = st.columns(4)
    cat = g1.multiselect("Alert category", sorted(d.category.unique()))
    lo, hi = float(d.amount.min()), float(d.amount.max())
    amt = g2.slider("Amount range", lo, hi, (lo, hi))
    dates = g3.date_input("Alert date range", value=(), help="Leave empty for all dates")
    sort = g4.selectbox("Sort by", ["Priority (risk) ↓", "Transaction value ↓", "Alert timestamp ↓", "Alert timestamp ↑"])
    if sa: d = d[d.alert_id.str.contains(sa, case=False)]
    if stx: d = d[d.transaction_id.str.contains(stx, case=False)]
    if stat: d = d[d.status.isin(stat)]
    if pri: d = d[d.priority.isin(pri)]
    if cat: d = d[d.category.isin(cat)]
    d = d[(d.amount >= amt[0]) & (d.amount <= amt[1])]
    if len(dates) == 2:
        d = d[(d.alert_timestamp.str[:10] >= str(dates[0])) & (d.alert_timestamp.str[:10] <= str(dates[1]))]
    d = {"Priority (risk) ↓": d.sort_values("risk", ascending=False), "Transaction value ↓": d.sort_values("amount", ascending=False),
         "Alert timestamp ↓": d.sort_values("alert_timestamp", ascending=False), "Alert timestamp ↑": d.sort_values("alert_timestamp")}[sort]
    view = d.copy(); view["status"] = view["status"].map(lambda s: f"{C.STATUS.get(s, ('', '•'))[1]} {C.LABEL.get(s, s)}")
    st.caption(f"{len(view)} alert(s). Risk = initial upstream alert score (not a fraud probability).")
    if view.empty:
        C.empty("No pending alerts match these filters.")
        return
    ev = st.dataframe(view, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row", key="aq_table",
                      column_config={"amount": st.column_config.NumberColumn("Amount", format="%.2f"), "risk": st.column_config.ProgressColumn("Initial risk", min_value=0, max_value=100, format="%d"),
                                     "alert_timestamp": "Alert time", "analyst_review": "Analyst review"})
    sel = ev.selection.rows
    chosen = view.iloc[sel[0]]["alert_id"] if sel else st.selectbox("…or choose an alert explicitly", view.alert_id.tolist())
    if st.button(f"Open investigation for {chosen}", type="primary"):
        st.session_state["alert_id"] = chosen
        st.switch_page(C.PAGES["investigation"])
