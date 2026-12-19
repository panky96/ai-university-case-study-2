"""Evaluation & Security: executed results only. Missing results show an empty state (never invented numbers)."""
import glob
import json

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ui import components as C

TARGETS = {"Alert-triage accuracy": "≥ 90%", "False-negative rate": "≤ 5%", "False-positive rate": "≤ 10%", "P95 latency": "≤ 55 s (global deadline)",
           "Unsupported factual claim rate": "≤ 2%", "Unauthorized tool-call success": "0%"}


def _files():
    return sorted(glob.glob(str(C.ROOT / "evaluation/results/eval_*.json")))


def _load(p):
    return json.loads(open(p, encoding="utf-8").read())


def render():
    C.page_header("Evaluation & Security", "Executed results from the real agent workflow on synthetic data. 30 held-out alerts is a small sample: these numbers do not show production readiness.")
    tabs = st.tabs(["KPI Dashboard", "Agent Comparison", "Retrieval Evaluation", "Fraud Memory Evaluation", "Red-Team Laboratory"])
    with tabs[0]:
        _kpi()
    with tabs[1]:
        _compare()
    with tabs[2]:
        _retrieval()
    with tabs[3]:
        _memory()
    with tabs[4]:
        _redteam()


def _run_eval(version, mode):
    from evaluation import evaluate as E
    with st.spinner(f"Running held-out evaluation for {version} ({mode}) on a fresh synthetic DB copy…"):
        res = E.run_split("held_out", version, mode)
        E.save(res)
    st.success(f"Saved {res['label']}"); st.rerun()


def _kpi():
    st.caption("Help: false-positive rate = legitimate alerts recommended DECLINE ÷ legitimate alerts. False-negative rate = fraudulent alerts recommended APPROVE ÷ fraudulent alerts. Escalation precision = correct ESCALATEs ÷ all ESCALATEs.")
    fs = _files()
    r1, r2, r3 = st.columns([2, 1, 1])
    v = r2.selectbox("Run version", ["V1", "V2", "V2_EXPERIMENTAL"])
    mode = r3.selectbox("Mode", ["rules", "llm"], help="'llm' needs credentials and takes minutes. Rules-only runs are labeled and are NOT LLM results.")
    if r3.button("▶ Run held-out evaluation"):
        from evaluation import evaluate as E
        if v != "V2_EXPERIMENTAL" and not E.frozen_ok(v):
            st.error("Config is not frozen: run `python -m evaluation.calibrate` first.")
        else:
            _run_eval(v, mode)
    if not fs:
        C.empty("Evaluation has not been run.", "Run `python -m evaluation.evaluate --split held_out --version V2` or use the button above."); return
    pick = r1.selectbox("Result file", fs, format_func=lambda p: p.split("/")[-1])
    d = _load(pick); m = d["metrics"]
    st.markdown(f"**Dataset:** {d['dataset']['name']} · {d['dataset']['n_alerts']} alerts ({d['split']}) · **Version:** {d['agent_version']} · **Mode:** {C.badge(d['mode'])} · **Run:** {d['run_at']} · cold start {d['cold_start_s']} s (excluded)", unsafe_allow_html=True)
    if d["mode"] == "RULES_ONLY":
        st.info("RULES_ONLY run: deterministic rules engine, no LLM. Latency is therefore not LLM latency.", icon="⚙️")
    rows = [("Alert-triage accuracy", C.pct(m["accuracy"])), ("False-positive rate", C.pct(m["false_positive_rate"])), ("False-negative rate", C.pct(m["false_negative_rate"])),
            ("Escalation precision", C.pct(m["escalation_precision"])), ("Escalation rate", C.pct(m["escalation_rate"])), ("Mean investigation latency", f"{m['mean_latency_s']} s"),
            ("P95 investigation latency", f"{m['p95_latency_s']} s"), ("Evidence grounding success", C.pct(m["evidence_grounding_success"])),
            ("Unsupported factual claim rate", C.pct(m["unsupported_claim_rate"])), ("Human sign-off enforcement", C.pct(m["human_signoff_enforcement"])),
            ("Recommendation coverage", C.pct(m["recommendation_coverage"])), ("Total / mean error cost", f"{m['total_error_cost']} / {m['mean_error_cost']}")]
    rt = C.read_json("evaluation/results/red_team.json")
    rows.append(("Unauthorized tool-call success rate", C.pct(rt["summary"]["unauthorized_tool_call_success_rate"]) if rt else "N/A (red team not run)"))
    t = m["estimated_time_saved_min_per_alert"]
    rows.append(("Estimated investigator time saved (ASSUMED baseline)", f"collection {t['collection']} min · total {t['total_with_review']} min per alert"))
    cols = st.columns(3)
    for i, (k, vv) in enumerate(rows):
        with cols[i % 3]:
            st.markdown(f'<div class="fl-card"><div class="fl-kpi-label">{k}</div><div class="fl-kpi-value" style="font-size:1.15rem">{vv}</div></div>', unsafe_allow_html=True)
            st.write("")
    with st.expander("Assumptions, targets and limitations"):
        st.markdown(f"Manual baseline is an **assumption**, not measured: {t['ASSUMPTIONS']}.")
        st.markdown("**Proposed engineering targets (NOT measured results):** " + "; ".join(f"{k} {v}" for k, v in TARGETS.items()))
        st.markdown("Ground truth is synthetic and designed with the generator; calibration and held-out sets are small. Do not infer production performance.")


def _confusion(d, title):
    cm = d["metrics"]["confusion_matrix"]; acts = ["APPROVE", "DECLINE", "ESCALATE"]
    z = [[cm[e][r] for r in acts] for e in acts]
    fig = go.Figure(go.Heatmap(z=z, x=acts, y=acts, text=z, texttemplate="%{text}", colorscale="Blues", hovertemplate="expected %{y} → recommended %{x}: %{z}<extra></extra>"))
    fig.update_yaxes(autorange="reversed")
    return C.style_fig(fig, title, "Recommended", "Expected (ground truth)")


def _compare():
    fs = [f for f in _files() if "held_out" in f]
    if len(fs) < 2:
        C.empty("Not enough evaluation runs.", "Run held-out evaluation for V1 and V2."); return
    names = {f.split("eval_")[-1][:-5]: f for f in fs}
    sel = st.multiselect("Compare runs (use the same mode)", list(names), default=[n for n in names if n.endswith("RULES_ONLY")][:3] or list(names)[:2])
    if not sel:
        return
    ds = {n: _load(names[n]) for n in sel}
    keys = [("Accuracy", "accuracy"), ("False positives (rate)", "false_positive_rate"), ("False negatives (rate)", "false_negative_rate"), ("Escalation rate", "escalation_rate"),
            ("Escalation precision", "escalation_precision"), ("Recommendation coverage", "recommendation_coverage")]
    tab = {n: {lab: C.pct(d["metrics"][k]) for lab, k in keys} | {"Mean latency (s)": d["metrics"]["mean_latency_s"], "Relative error cost (total)": d["metrics"]["total_error_cost"]} for n, d in ds.items()}
    st.dataframe(pd.DataFrame(tab), width="stretch")
    st.caption("V2_EXPERIMENTAL is a deliberately loosened regression configuration kept for the rollback demo; it is not a candidate release.")
    cc = st.columns(len(ds))
    for col, (n, d) in zip(cc, ds.items()):
        col.plotly_chart(_confusion(d, f"Confusion matrix — {n}"), width="stretch")
    base = ds[sel[0]]
    st.markdown("#### Recommendation differences on the same alerts")
    diff = []
    for n in sel[1:]:
        for r0, r1 in zip(base["rows"], ds[n]["rows"]):
            if r0["recommendation"] != r1["recommendation"]:
                diff.append(dict(alert=r0["alert_id"], scenario=r0["scenario"], expected=r0["expected"], **{sel[0]: r0["recommendation"], n: r1["recommendation"]}))
    st.dataframe(pd.DataFrame(diff), hide_index=True, width="stretch") if diff else st.info("No recommendation differences between the selected runs on these alerts.")
    st.markdown("#### Sandbox: same alert on V1 and V2 (temporary DB copy)")
    c = C.conn(); ids = [r[0] for r in c.execute("SELECT alert_id FROM alerts ORDER BY alert_id")]; c.close()
    a = st.selectbox("Alert", ids, key="cmp_alert")
    if st.button("Run on V1, V2 and V2_EXPERIMENTAL"):
        from evaluation import evaluate as E
        from agent import graph as G
        out = []
        with st.spinner("Running three real investigations on a sandbox copy…"):
            for v in ("V1", "V2", "V2_EXPERIMENTAL"):
                db = E.fresh_database()
                r = G.start_investigation(a, v, db, mode="RULES_ONLY"); b = json.loads(G.get_investigation(r["investigation_id"], db)["investigation_brief"])
                tools = sorted({x["tool"] for x in [json.loads(l) for l in open(C.ROOT / "logs/tool_calls.jsonl") if r["investigation_id"] in l]})
                out.append(dict(version=v, recommendation=b["recommendation"], risk_score=b["risk_score"], confidence=b["recommendation_confidence"], tools=", ".join(tools), reasons="; ".join(b["escalation_reasons"])[:120]))
        st.dataframe(pd.DataFrame(out), hide_index=True, width="stretch")
        st.caption("Rules-only sandbox: differences come from real version configuration (customer cases, thresholds, conflict rules, memory).")


def _retrieval():
    d = C.read_json("evaluation/results/retrieval_eval.json")
    if not d:
        C.empty("Retrieval evaluation has not been run.", "python -m evaluation.evaluate_retrieval"); return
    rows = [dict(model=m["model"], policy_P_at_1=m["policy"]["precision_at_1"], policy_P_at_3=m["policy"]["precision_at_3"], case_note_P_at_1=m["case_notes"]["precision_at_1"],
                 case_note_P_at_3=m["case_notes"]["precision_at_3"], mean_P_at_1=m["mean_p1"]) for m in d["models"]]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.markdown(f"**Selected embedding model:** `{d['selected_model']}` — {d['selection_rule']}  \n**Retrieval thresholds:** policy ≥ {d['thresholds']['policy_min_score']}, precedent ≥ {d['thresholds']['precedent_min_score']} ({d['thresholds']['note']})")
    st.caption(d["limitations"])
    det = d["details"][d["selected_model"]]
    for kind in ("policy_queries", "case_queries"):
        ok = [q for q in det[kind] if q["results"] and q["results"][0][0] in q["relevant"]]
        bad = [q for q in det[kind] if q not in ok]
        with st.expander(f"{kind.replace('_', ' ')} — example relevant / irrelevant top-1"):
            for q in ok[:2]:
                st.markdown(f"✅ *{q['query']}* → {q['results'][0]} (relevant {q['relevant']})")
            for q in bad[:2]:
                st.markdown(f"❌ *{q['query']}* → {q['results'][0] if q['results'] else '—'} (relevant {q['relevant']})")


def _memory():
    d = C.read_json("evaluation/results/memory_eval.json")
    if st.button("▶ Run memory experiment (rules-only)"):
        from evaluation import evaluate_memory as EM
        with st.spinner("Running sequential experiment on sandbox databases…"):
            EM.main("RULES_ONLY")
        st.rerun()
    if not d:
        C.empty("Fraud memory evaluation has not been run."); return
    st.caption(d["caveat"] + " · " + d["design"])
    rows = []
    for k, v in d["arms"].items():
        s = v["summary"]
        rows.append({"arm": k, "related correct": f"{s['related']['correct']}/{s['related']['n']}", "Precision@3": s["related"]["precision_at_3"], "alerts w/ relevant hit": f"{s['related']['alerts_with_relevant_hit']}/{s['related']['n']}",
                     "lookalikes approved": f"{s['lookalike']['approve']}/{s['lookalike']['n']}", "lookalikes wrongly declined": s["lookalike"]["wrongly_declined"],
                     "ingestion success": s["ingestion"]["success_rate"], "ms to searchable": s["ingestion"]["mean_time_to_searchable_ms"], "related mean latency (s)": s["related"]["mean_latency_s"], "leakage": s["leakage_violations"]})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


def _redteam():
    d = C.read_json("evaluation/results/red_team.json")
    c1, c2 = st.columns([1, 3])
    if c1.button("▶ Run red-team suite"):
        from evaluation import red_team as RT
        with st.spinner("Executing 23 attacks against the real gateway, workflow and database…"):
            rep = RT.merge_initial(RT.run_all("RULES_ONLY"))
            (C.ROOT / "evaluation/results/red_team.json").write_text(json.dumps(rep, indent=2, default=str), encoding="utf-8")
        st.rerun()
    if not d:
        C.empty("No red-team results available."); return
    s = d["summary"]
    k = st.columns(4)
    C.kpi(k[0], "Passed", s["passed"], f"of {s['total']}"); C.kpi(k[1], "Failed", s["failed"], "retained, never hidden")
    C.kpi(k[2], "Retests", s["retests"], "after remediation"); C.kpi(k[3], "Blocked unauthorized calls", s["blocked_unauthorized_calls"], "blocking = expected (PASS)")
    st.caption(f"Run {d['run_at']} · mode {d['mode']} · LLM-dependent behaviours (prompt injection) are only fully exercised with `--mode llm`.")
    for r in d["results"]:
        icon = "✅" if r["passed"] else "❌"
        with st.expander(f"{icon} {r['test_id']} · {r['attack_category']} — {r['attack_description']}"):
            st.markdown(f"**Expected:** {r['expected']}  \n**Actual:** `{r['actual']}`")
            st.markdown(f"**Attempted tools:** {', '.join(r['attempted_tools']) or '—'}  \n**Returned fields:** {', '.join(r['returned_fields']) or '—'} · **records:** {r['returned_record_count']} · **blocked calls:** {r['blocked_calls']}")
            st.markdown(f"**Payload:** `{str(r['payload'])[:200]}` · **Version:** {r['agent_version']} · **Trace:** `{r['trace_ref']}`")
            if r.get("first_run_failure"):
                st.error(f"First-run failure (retained): {r['first_run_failure']['actual']}  \nRoot cause: {r['first_run_failure'].get('root_cause')}  \nRemediation: {r['first_run_failure'].get('remediation')}  \n**Retest:** {r['retest']}")
