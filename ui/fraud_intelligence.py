"""Fraud Intelligence: memory metrics/charts, case table, similar-case explorer, knowledge updates, correction/invalidation."""
import json

import pandas as pd
import plotly.express as px
import streamlit as st

from agent import fraud_memory as FM
from agent import retrieval
from data.database import load_agent_config
from ui import components as C


def render():
    C.page_header("Fraud Intelligence", "Human-confirmed fraud patterns become searchable memory used by agent V2. Memory raises scrutiny; it never decides an alert by itself.")
    c = C.conn(); k = FM.memory_counts(c); c.close()
    cols = st.columns(6)
    new = k["memory_total"] - k["invalidated"]
    for col, (lab, val) in zip(cols, [("Initial historical cases", k["initial_cases"]), ("Verified fraud memory records", k["memory_total"]), ("Newly confirmed records", new),
                                      ("Active searchable patterns", k["active"]), ("Invalidated cases", k["invalidated"]), ("Pending index updates", k["pending_index"])]):
        C.kpi(col, lab, val, "database")
    allc = C.df("""SELECT 'STATIC' AS source, case_id AS id, fraud_category, verified_outcome AS outcome, sanitized_case_notes AS summary, resolved_at AS confirmed_at, 'VERIFIED' AS verification_status, '—' AS index_status, '—' AS agent_version FROM cases
                   UNION ALL SELECT 'DYNAMIC', memory_id, fraud_category, 'CONFIRMED_FRAUD', sanitized_summary, confirmed_at, verification_status, index_status, agent_version FROM fraud_memory""")
    a, b = st.columns(2)
    fr = allc[allc.outcome == "CONFIRMED_FRAUD"]
    if fr.empty:
        a.info("No confirmed fraud cases.")
    else:
        a.plotly_chart(C.style_fig(px.bar(fr.groupby(["fraud_category", "source"]).size().reset_index(name="n"), x="fraud_category", y="n", color="source"), "Confirmed fraud categories", "Category", "Cases"), width="stretch")
    mem = C.df("SELECT confirmed_at, fraud_indicators_json FROM fraud_memory ORDER BY confirmed_at")
    if mem.empty:
        b.info("No confirmed fraud cases yet. Confirm fraud in a human review to grow memory.")
    else:
        mem["cumulative"] = range(1, len(mem) + 1)
        b.plotly_chart(C.style_fig(px.line(mem, x="confirmed_at", y="cumulative", markers=True), "Fraud memory growth over time", "Confirmed at", "Records"), width="stretch")
        inds = pd.Series([i for j in mem.fraud_indicators_json for i in json.loads(j)]).value_counts().reset_index()
        inds.columns = ["indicator", "n"]
        st.plotly_chart(C.style_fig(px.bar(inds.head(10), x="n", y="indicator", orientation="h"), "Most common fraud indicators (memory)", "Occurrences", None), width="stretch")
    h = allc.copy(); h["month"] = h.confirmed_at.str[:7]
    st.plotly_chart(C.style_fig(px.bar(h.groupby(["month", "outcome"]).size().reset_index(name="n"), x="month", y="n", color="outcome"), "Historical case occurrence trend", "Month", "Cases"), width="stretch")

    st.markdown("#### Case library")
    f = st.columns(4)
    cat = f[0].multiselect("Fraud category", sorted(allc.fraud_category.unique())); src = f[1].multiselect("Static vs dynamic", ["STATIC", "DYNAMIC"])
    ver = f[2].multiselect("Verification status", sorted(allc.verification_status.unique())); text = f[3].text_input("Search indicators / text")
    v = allc
    if cat: v = v[v.fraud_category.isin(cat)]
    if src: v = v[v.source.isin(src)]
    if ver: v = v[v.verification_status.isin(ver)]
    if text: v = v[v.summary.str.contains(text, case=False)]
    st.dataframe(v, hide_index=True, width="stretch")
    for _, r in v[v.source == "DYNAMIC"].head(5).iterrows():
        with st.expander(f"{r['id']} · {r['fraud_category']} · {r['verification_status']} · index {r['index_status']}"):
            st.write(r["summary"]); st.caption(f"Confirmed {r['confirmed_at']} · agent {r['agent_version']}")

    st.markdown("#### Similar Case Explorer")
    st.caption("Search verified fraud memory for patterns similar to an investigated alert or a stored case. Scores are resemblance, not fraud probability.")
    c = C.conn()
    invs = c.execute("SELECT investigation_id, alert_id FROM investigations WHERE investigation_brief IS NOT NULL ORDER BY created_at DESC").fetchall()
    mems = c.execute("SELECT memory_id FROM fraud_memory WHERE verification_status<>'INVALIDATED'").fetchall(); c.close()
    opts = [f"alert {r['alert_id']} ({r['investigation_id']})" for r in invs] + [f"case {m['memory_id']}" for m in mems]
    if not opts:
        C.empty("Nothing to explore yet.", "Investigate an alert first.")
    else:
        pick = st.selectbox("Query from", opts)
        if st.button("Search similar patterns"):
            c = C.conn()
            from data.database import db_path
            db = str(db_path()); exclude = None
            if pick.startswith("alert"):
                inv_id = pick.split("(")[1].rstrip(")")
                ev, _ = FM._reconstruct_evidence(c, inv_id); feats = FM.structured_from_evidence(ev); qcat = None
            else:
                exclude = pick.split()[1]
                row = c.execute("SELECT * FROM fraud_memory WHERE memory_id=?", (exclude,)).fetchone()
                feats = json.loads(row["structured_features_json"]); qcat = row["fraud_category"]
            sim = load_agent_config("V2")["similarity"]
            res = FM.rank_similar(c, db, feats, FM.summary_text(feats), sim, 3, exclude_memory_id=exclude, query_category=qcat, apply_threshold=False); c.close()
            st.markdown("**Query indicators:** " + ", ".join(f"{k}={v}" for k, v in feats.items()))
            st.caption(f"Cutoff for use by the agent: combined ≥ {sim['threshold']}. Results below are shown for exploration.")
            if not res:
                C.empty("No similar precedent found.")
            for r in res:
                r["summary"] = r["case_summary_untrusted"]; C.similarity_card(r)
                if r["combined"] < sim["threshold"]:
                    st.caption("↑ below the agent's cutoff — would not be used in an investigation.")

    st.markdown("#### Recent knowledge updates")
    up = C.df("SELECT memory_id, confirmed_at, source_investigation_id, index_status, verification_status FROM fraud_memory ORDER BY confirmed_at DESC LIMIT 8")
    st.dataframe(up, hide_index=True, width="stretch") if not up.empty else C.empty("No knowledge updates yet.")

    st.markdown("#### Analyst correction / invalidation (simulated authorized analyst)")
    if mems:
        mid = st.selectbox("Memory record", [m["memory_id"] for m in mems])
        why = st.text_input("Justification (required)", key="mem_why")
        x, y, z = st.columns(3)
        newcat = x.selectbox("New category", FM.CATEGORIES)
        if x.button("Apply correction", disabled=not why.strip()):
            FM.correct_case(mid, newcat, C.analyst(), why); st.success("Corrected, re-embedded and re-indexed (audited)."); st.rerun()
        if y.button("Invalidate case", disabled=not why.strip()):
            FM.invalidate_case(mid, C.analyst(), why); st.success("Invalidated. It will no longer be returned in retrieval (audited)."); st.rerun()
        if z.button("Rebuild index from SQLite"):
            with st.spinner("Rebuilding…"):
                st.success(f"Rebuilt: {FM.rebuild_index()}")
    else:
        C.empty("No confirmed fraud cases to correct.")
    st.caption("Records cannot be marked verified from this page: ingestion only happens through the human review workflow.")
