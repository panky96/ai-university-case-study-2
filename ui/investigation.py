"""Investigation workspace: run (background thread + live audit-event progress), 7 evidence tabs, mandatory human review."""
import json
import threading
import time
from datetime import datetime, timezone

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from agent import graph as G
from agent import retrieval
from data.database import ROOT
from ui import components as C

_JOBS: dict = {}        # alert_id -> dict(done, error)  (process-wide; survives Streamlit reruns)
STAGES = {"validate_alert": "Validating alert", "establish_scope": "Establishing authorized scope", "select_route": "Selecting model route",
          "collect_evidence": "Collecting transaction, device and merchant evidence", "retrieve_policies": "Searching fraud policies",
          "retrieve_precedents": "Reviewing historical case precedents", "retrieve_memory": "Reviewing similar verified fraud cases",
          "risk": "Computing deterministic risk indicators", "propose": "Drafting recommendation", "write_brief": "Generating investigation brief",
          "apply_constraints": "Applying mandatory escalation rules", "finalize_brief": "Validating evidence & saving brief", "fallback": "Fallback activated"}


def _launch(alert_id: str):
    if _JOBS.get(alert_id, {}).get("done") is False:
        return
    _JOBS[alert_id] = dict(done=False, error=None)

    def work():
        try:
            G.start_investigation(alert_id)
        except Exception as e:           # surfaced as a friendly message; details only in developer console
            _JOBS[alert_id]["error"] = f"{type(e).__name__}"
        finally:
            _JOBS[alert_id]["done"] = True
    threading.Thread(target=work, daemon=True).start()


def _latest(alert_id):
    c = C.conn()
    try:
        r = c.execute("SELECT * FROM investigations WHERE alert_id=? ORDER BY created_at DESC LIMIT 1", (alert_id,)).fetchone()
        return dict(r) if r else None
    finally:
        c.close()


@st.fragment(run_every=1.0)
def _progress(alert_id: str):
    inv = _latest(alert_id)
    job = _JOBS.get(alert_id, {})
    with st.status("Investigation in progress — showing real workflow events", expanded=True, state="running"):
        if inv:
            ev = C.df("SELECT event_type, sanitized_event_details d FROM audit_events WHERE investigation_id=? AND event_type IN ('NODE_START','NODE_END','FALLBACK_ACTIVATED') ORDER BY event_id", (inv["investigation_id"],))
            for _, r in ev.iterrows():
                d = json.loads(r["d"])
                if r["event_type"] == "NODE_END":
                    st.write(f"✅ {STAGES.get(d['node'], d['node'])} ({d.get('ms', 0)} ms)" + (" — failed" if d.get("failed") else ""))
                elif r["event_type"] == "FALLBACK_ACTIVATED":
                    st.write(f"🛟 Fallback: {d['category']}")
    if job.get("done"):
        st.rerun()


def _brief(inv):
    return json.loads(inv["investigation_brief"]) if inv and inv.get("investigation_brief") else None


def render():
    C.page_header("Investigation", "Collect evidence, review the AI-drafted brief, then record the mandatory human decision. Nothing executes a real payment action.")
    c = C.conn(); ids = [r[0] for r in c.execute("SELECT alert_id FROM alerts ORDER BY alert_id")]; c.close()
    sel = st.session_state.get("alert_id", ids[0])
    alert_id = st.selectbox("Alert", ids, index=ids.index(sel) if sel in ids else 0)
    st.session_state["alert_id"] = alert_id
    c = C.conn()
    a = c.execute("SELECT a.*, t.amount, t.currency, t.transaction_id AS tid FROM alerts a JOIN transactions t USING(transaction_id) WHERE alert_id=?", (alert_id,)).fetchone()
    c.close()
    inv = _latest(alert_id)
    job = _JOBS.get(alert_id, {})
    running = job.get("done") is False or (inv and inv["status"] == "RUNNING" and inv["investigation_id"] in G._RUNS)
    ver = C.current_version()

    # ---------------- top section
    b = _brief(inv)
    t = st.columns(6)
    t[0].metric("Alert", alert_id); t[1].metric("Transaction", a["tid"])
    t[2].metric("Amount", f"{a['amount'] / 100:,.2f} {a['currency']}"); t[3].metric("Alert time", a["alert_timestamp"][:16].replace("T", " "))
    t[4].markdown("**Status**<br>" + C.badge(inv["status"] if inv else a["investigation_status"]), unsafe_allow_html=True)
    t[5].markdown("**Risk level**<br>" + C.badge(b["risk_level"] if b else "UNKNOWN"), unsafe_allow_html=True)
    u = st.columns(3)
    u[0].markdown(f"**Agent version:** {inv['agent_version'] if inv else ver} " + ("(pinned to this investigation)" if inv else "(active — will be pinned at start)"))
    u[1].markdown(f"**Model route:** {b['model_route'] if b else '—'}")
    if inv:
        el = inv["latency"] if inv["latency"] is not None else (datetime.now(timezone.utc) - datetime.fromisoformat(inv["created_at"])).total_seconds()
        u[2].markdown(f"**Elapsed:** {el:.1f} s" + (" (brief ready; excludes analyst wait)" if inv["latency"] is not None else " (running)"))

    # ---------------- start / progress
    if running:
        _progress(alert_id)
        return
    if job.get("error"):
        st.error("The investigation could not be completed. You can retry; technical details are in Control Center → Developer Console.")
        _JOBS.pop(alert_id, None)
    if inv is None or inv["status"] in ("FAILED",):
        if inv:
            C.warn("The previous investigation failed or was interrupted. You can start a new one.")
        C.empty("This alert has not been investigated yet.", "Starting runs live tool calls against the synthetic systems under the active agent version.")
        if st.button(f"▶ Run investigation ({ver})", type="primary"):
            _launch(alert_id); st.rerun()
        return
    if b is None:
        st.warning("Investigation record has no brief yet."); return

    # ---------------- risk summary
    st.markdown("#### Risk summary")
    dev_ok = (b["device_info"] or {}).get("available") is True
    mer_ok = (b["merchant_info"] or {}).get("available") is True
    comp = sum([bool(b["transaction_summary"] and not b["transaction_summary"].startswith("Transaction details unavailable")), bool(b["transaction_history"].get("aggregates")), dev_ok, mer_ok]) / 4
    m = st.columns(6)
    m[0].metric("Initial alert risk", a["initial_risk_score"], help="Score from the upstream alert rule/model. Not a probability of fraud.")
    m[1].metric("Computed risk score", b["risk_score"], help="Deterministic ordinal 0–100: sum of indicator weights from live evidence. NOT a calibrated fraud probability.")
    m[2].metric("Evidence completeness", f"{comp:.0%}", help="Share of the 4 mandatory evidence sources (alert, history, device, merchant) that were retrieved.")
    m[3].markdown("**Recommendation**<br>" + C.badge(b["recommendation"]), unsafe_allow_html=True)
    cf = b["recommendation_confidence"]
    m[4].metric("Recommendation confidence", "N/A" if cf is None else f"{cf:.2f}", help="Deterministic: 0.4×completeness + 0.4×indicator agreement + 0.2×policy support. Uncalibrated; separate from risk score and similarity.")
    m[5].metric("Similar verified cases", len(b["similar_fraud_cases"]), help="Verified fraud-memory matches (V2). Similarity is resemblance, not fraud probability.")
    if b["generation_mode"] == "FALLBACK":
        C.warn(f"FALLBACK ACTIVE ({inv['fallback_status']}): the deterministic rules-based fallback produced this brief and recommends ESCALATE. Collected evidence is preserved; no data was substituted. Human review is still required.")
    elif b["generation_mode"] == "RULES_ONLY":
        st.info("RULES_ONLY mode: this brief was produced by the deterministic rules engine without an LLM (not an LLM investigation result).", icon="⚙️")

    tabs = st.tabs(["Investigation Summary", "Transaction History", "Device Intelligence", "Merchant Intelligence", "Policy References", "Similar Historical Cases", "Tool Execution Trace"])
    with tabs[0]:
        _summary(b)
    with tabs[1]:
        _history(b, a)
    with tabs[2]:
        _device(b)
    with tabs[3]:
        _merchant(b)
    with tabs[4]:
        _policies(b)
    with tabs[5]:
        _similar(b)
    with tabs[6]:
        _trace(inv)
    _review(inv, b)


def _claims(items, empty_msg):
    if not items:
        st.caption(empty_msg); return
    for x in items:
        st.markdown(f"- {x['text']} " + " ".join(C.evidence_ref(r) for r in x["evidence_refs"]), unsafe_allow_html=True)


def _summary(b):
    st.markdown(f"**Transaction:** {b['transaction_summary']}")
    st.markdown("**Recommended action:** " + C.badge(b["recommendation"]) + (f"  (model proposed {b['llm_proposed_recommendation']})" if b["llm_proposed_recommendation"] and b["llm_proposed_recommendation"] != b["recommendation"] else ""), unsafe_allow_html=True)
    st.markdown(f"**Justification:** {b['justification'] or '—'}")
    if b["escalation_reasons"]:
        st.markdown("**Escalation reasons**"); [st.markdown(f"- {r}") for r in b["escalation_reasons"]]
    l, r = st.columns(2)
    with l:
        st.markdown("**Suspicious indicators**"); _claims(b["key_indicators"], "No suspicious indicators identified.")
        st.markdown("**Supporting the recommendation**"); _claims(b["supporting_evidence"], "—")
    with r:
        st.markdown("**Evidence contradicting the recommendation / fraud**"); _claims(b["contradicting_evidence"], "None identified.")
        st.markdown("**Missing information**")
        [st.markdown(f"- {x}") for x in b["missing_information"]] or None
        if not b["missing_information"]:
            st.caption("None — all mandatory evidence was available.")
    if b["policies"]:
        st.markdown("**Applicable policies:** " + ", ".join(p["policy_id"] for p in b["policies"]))
    if b["unsupported_claims_removed"]:
        st.caption(f"{b['unsupported_claims_removed']} unsupported claim(s) were removed by evidence validation.")
    st.caption(f"{b['agent_version']} · route {b['model_route']} · mode {b['generation_mode']} · duration {b['investigation_duration_s']} s")


def _history(b, a):
    h = b["transaction_history"]; agg = h.get("aggregates") or {}
    if not agg:
        C.empty("Required tool data unavailable.", "The transaction-history tool did not return data."); return
    m = st.columns(4)
    m[0].metric("Prior transactions (all time)", agg.get("prior_txn_count_all_time")); m[1].metric("Txns in last hour", agg.get("txns_last_1h"))
    m[2].metric("Avg amount (window)", None if agg.get("window_avg_amount") is None else f"{agg['window_avg_amount'] / 100:,.2f}")
    m[3].metric("Auth failures in window", agg.get("auth_failures_in_window"))
    recs = pd.DataFrame(h.get("records", []))
    if recs.empty:
        C.empty("No prior transactions in the lookback window."); return
    recs["amount"] = recs["amount"] / 100
    fig = go.Figure(go.Scatter(x=recs["transaction_timestamp"], y=recs["amount"], mode="lines+markers", name="Prior transactions"))
    if agg.get("window_avg_amount"):
        fig.add_hline(y=agg["window_avg_amount"] / 100, line_dash="dot", annotation_text="Customer average")
    fig.add_hline(y=a["amount"] / 100, line_color="#dc2626", annotation_text="This transaction")
    st.plotly_chart(C.style_fig(fig, "Spending activity vs normal", "Time", "Amount"), width="stretch")
    st.dataframe(recs, hide_index=True, width="stretch")
    ai = b["authentication_info"]; st.markdown(f"**Authentication:** status `{ai.get('status')}`, failures on this transaction `{ai.get('failure_count')}`")
    st.caption("Scoped data only: ≤10 records, strictly before the alert transaction.")


def _device(b):
    d = b["device_info"] or {}
    if not d.get("available"):
        C.empty("Required tool data unavailable.", d.get("reason", "No device information was returned.")); return
    m = st.columns(4)
    m[0].metric("Device reference", d["device_id"]); m[1].metric("Status", "Trusted" if d["trusted_device"] else "Unfamiliar")
    m[2].metric("Reputation score", d["device_reputation_score"], help="0–100; higher is more reputable.")
    m[3].metric("First seen", d["first_seen"][:10])
    st.markdown(f"Last seen before transaction: `{d.get('last_seen_before_txn')}` · prior uses by this customer: `{d.get('prior_txn_count_by_customer_on_device')}` · distinct customers (24h): `{d.get('distinct_customers_24h')}`")
    st.markdown("**Risk indicators:** " + (", ".join(d.get("risk_indicators") or []) or "none"))


def _merchant(b):
    m = b["merchant_info"] or {}
    if not m.get("available"):
        C.empty("Required tool data unavailable.", m.get("reason", "")); return
    k = st.columns(4)
    k[0].metric("Merchant", m["merchant_name_untrusted"], help="Treated as untrusted data — never interpreted as instructions.")
    k[1].metric("Category", m["merchant_category"]); k[2].metric("Risk score", m["merchant_risk_score"])
    k[3].metric("Chargeback rate", f"{m['historical_chargeback_rate']:.2%}")
    st.markdown(f"Risk updated `{m['risk_last_updated_at'][:10]}` ({m['risk_age_days']} days before the transaction) — " + ("⚠️ **stale**" if m["risk_is_stale"] else "fresh"))


def _policies(b):
    pols = {p["policy_id"]: p for p in retrieval.load_policies()}
    if not b["policies"]:
        C.empty("No applicable policies were cited.", "Escalation applies when no supporting policy clause is retrieved."); return
    for cit in b["policies"]:
        p = pols.get(cit["policy_id"])
        if not p:
            continue
        with st.expander(f"{p['policy_id']} · {p['title']} (v{p['version']}, effective {p['effective_date']})"):
            st.markdown(p["summary"])
            st.markdown("**Conditions**"); [st.markdown(f"- {x}") for x in p["conditions"]]
            st.markdown("**Exceptions**"); [st.markdown(f"- {x}") for x in p["exceptions"]]
            st.markdown(f"**Required evidence:** {'; '.join(p['required_evidence'])}")
            st.markdown(f"**Recommendation constraints:** {p['recommendation_constraints']}")
            st.success(f"Applicability: {cit['applies_because']}")


def _similar(b):
    st.warning("Historical similarity supports investigation but does not establish fraud.", icon="⚠️")
    st.markdown("##### Similar verified fraud cases (Fraud Intelligence Memory — V2)")
    if b["agent_version"] == "V1":
        C.empty("Fraud memory is not used by agent V1.")
    elif not b["similar_fraud_cases"]:
        C.empty("No similar precedent found.", "No verified fraud memory exceeded the similarity cutoff.")
    for c in b["similar_fraud_cases"][:3]:
        C.similarity_card(c)
    st.markdown("##### Static historical precedents")
    prec = {p["case_id"]: p for p in retrieval.load_precedents()}
    if not b["precedents"]:
        C.empty("No static precedent cited.")
    for pc in b["precedents"]:
        p = prec.get(pc["case_id"])
        if p:
            with st.container(border=True):
                st.markdown(f"**{p['case_id']}** · {p['fraud_category'].replace('_', ' ')} · " + C.badge(p["verified_outcome"]) , unsafe_allow_html=True)
                st.caption(p["text"]); st.caption("Relevance: " + pc["relevance"] + " · Policies: " + ", ".join(p["policy_refs"]))


def _trace(inv):
    rows = []
    p = ROOT / "logs" / "tool_calls.jsonl"
    if p.exists():
        for ln in p.read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            if r["investigation_id"] == inv["investigation_id"]:
                rows.append(dict(time=r["timestamp"][11:23], tool=r["tool"], status="✅ ok" if r["success"] else ("⛔ rejected" if r["rejected"] else "❌ failed"),
                                 ms=r["duration_ms"], records=r["record_count"], evidence_ref=r["evidence_ref"], reason=r["error_category"] or "", params=json.dumps(r["params"])[:80]))
    if not rows:
        C.empty("No tool calls recorded.", "Tool calls appear here from the actual gateway log."); return
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    ev = C.df("SELECT event_timestamp, event_type, sanitized_event_details FROM audit_events WHERE investigation_id=? ORDER BY event_id", (inv["investigation_id"],))
    with st.expander(f"State transitions & audit events ({len(ev)})"):
        st.dataframe(ev, hide_index=True, width="stretch")


def _review(inv, b):
    st.divider()
    st.markdown("### 👤 Mandatory human review")
    c = C.conn(); dec = c.execute("SELECT * FROM analyst_decisions WHERE investigation_id=?", (inv["investigation_id"],)).fetchone(); c.close()
    st.markdown("**AI recommendation:** " + C.badge(b["recommendation"]) + "  — recorded separately from the human decision.", unsafe_allow_html=True)
    if dec or inv["status"] == "RESOLVED":
        st.success("Human decision saved. This simulated investigation is finalized.", icon="✅")
        st.markdown(f"**Final simulated action:** {C.badge(dec['final_simulated_action'])} · **Fraud outcome:** {C.badge(dec['fraud_outcome'])}", unsafe_allow_html=True)
        st.markdown(f"**Justification:** {dec['justification']}  \n**Reviewed:** {dec['reviewed_at']} by {dec['analyst_reference']}")
        c = C.conn(); mem = c.execute("SELECT memory_id, index_status, verification_status FROM fraud_memory WHERE source_investigation_id=?", (inv["investigation_id"],)).fetchone(); c.close()
        if dec["fraud_outcome"] == "CONFIRMED_FRAUD":
            st.markdown("**Memory update:** " + (f"`{mem['memory_id']}` saved — index status {C.badge(mem['index_status'])}" if mem else "not saved"), unsafe_allow_html=True)
        return
    if inv["status"] != "AWAITING_REVIEW":
        st.info("This investigation is not ready for review."); return
    key = f"submitted_{inv['investigation_id']}"
    action = st.radio("Simulated action", [f"Accept recommendation ({b['recommendation']})", "Approve", "Decline", "Escalate"], horizontal=True)
    final = b["recommendation"] if action.startswith("Accept") else action.upper().replace("APPROVE", "APPROVE")
    final = {"Approve": "APPROVE", "Decline": "DECLINE", "Escalate": "ESCALATE"}.get(action, final)
    outcome = st.selectbox("Verified fraud outcome (separate from the action)", ["UNRESOLVED", "CONFIRMED_LEGITIMATE", "CONFIRMED_FRAUD"],
                           format_func=lambda x: x.replace("_", " ").title(), help="A decline is NOT automatically confirmed fraud; an approval is NOT proof of no fraud.")
    just = st.text_area("Justification (required)", max_chars=500, placeholder="Why do you accept or override the recommendation?")
    override = final != b["recommendation"]
    st.markdown(f"**You are about to record:** simulated action **{final}**" + (" (**override** of AI recommendation)" if override else "") + f", outcome **{outcome.replace('_', ' ').title()}**. No real financial action will occur.")
    if outcome == "CONFIRMED_FRAUD":
        st.info("Confirmed fraud: a sanitized fraud pattern (no customer identifiers) will be saved to Fraud Intelligence Memory and indexed for future similar-case retrieval.", icon="🧠")
    ok = st.checkbox("I confirm this simulated decision.", key=f"cf_{inv['investigation_id']}")
    if st.button("Submit human decision", type="primary", disabled=not (just.strip() and ok) or st.session_state.get(key, False)):
        st.session_state[key] = True
        try:
            with st.spinner("Saving decision…"):
                G.submit_review(inv["investigation_id"], final, outcome, just, C.analyst())
            st.rerun()
        except ValueError as e:
            st.session_state[key] = False
            st.error(f"Decision not saved: {e}")
