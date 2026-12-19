"""Control Center: versions/rollback, model routing, failure simulation, developer console, data & system settings."""
import glob
import json
import os

import pandas as pd
import streamlit as st

from agent import retrieval
from agent.router import env_cfg, llm_configured, select_route
from data import database as D
from ui import components as C


def render():
    C.page_header("Control Center", "Switch agent versions, simulate failures, inspect structured logs and manage the synthetic demo data. Version rollback never deletes fraud memory.")
    tabs = st.tabs(["Agent Versions", "Model Routing", "Failure Simulation", "Tool Health", "Developer Console", "Data and System Settings"])
    with tabs[0]:
        _versions()
    with tabs[1]:
        _routing()
    with tabs[2]:
        _failures()
    with tabs[3]:
        from ui import tool_health
        tool_health.render()
    with tabs[4]:
        _console()
    with tabs[5]:
        _data()


def _versions():
    active = C.current_version()
    st.markdown(f"**Active version:** {C.badge('LLM', active)} — new investigations use it and stay pinned to it; in-progress investigations are not changed.", unsafe_allow_html=True)
    rows = {}
    for v in D.VERSIONS:
        cfg = D.load_agent_config(v)
        rows[v] = {**{f"feature: {k}": x for k, x in cfg["features"].items()}, **{f"policy: {k}": x for k, x in cfg["recommendation"].items()}, "prompt": cfg["prompt_version"], "note": D.VERSIONS[v]}
    st.dataframe(pd.DataFrame(rows), width="stretch")
    st.caption("V2 adds scoped customer cases, verified fraud memory + hybrid similarity, enhanced conflict detection and a revised eligibility policy (decline cutoff, memory hold).")
    ok = st.checkbox("I confirm the version change (affects new investigations only).")
    a, b, c3, d = st.columns(4)
    c = C.conn()
    for col, label, v, act in ((a, "Activate V1", "V1", "ACTIVATE"), (b, "Activate V2", "V2", "ACTIVATE"), (c3, "↩ Roll back to V1", "V1", "ROLLBACK"), (d, "Activate V2_EXPERIMENTAL", "V2_EXPERIMENTAL", "ACTIVATE")):
        if col.button(label, disabled=not ok or (v == active and act == "ACTIVATE")):
            D.activate_version(c, v, C.analyst(), act); st.success(f"{act.title()}: active version is now {v}. Fraud memory untouched."); st.rerun()
    c.close()
    if active == "V2_EXPERIMENTAL":
        C.warn("EXPERIMENTAL regression configuration is active. Roll back to V1 to restore baseline behaviour.")
    st.markdown("#### Activation history")
    c = C.conn(); h = D.version_history(c); c.close()
    st.dataframe(pd.DataFrame(h), hide_index=True, width="stretch")


def _routing():
    s = D.load_settings()["router"]; e = env_cfg()
    sim = e["simulate"] or e["light"] == e["adv"]
    st.markdown(f"**Routing policy:** `{s['policy_version']}` · **Model A (lightweight):** `{e['light'] or 'not configured'}` · **Model B (advanced):** `{e['adv'] or 'not configured'}` · **Model C:** deterministic rules fallback (no LLM)")
    st.markdown("Execution is **" + ("SIMULATED (A and B resolve to the same model or ROUTER_SIMULATION=true)" if sim else "ACTUAL (two distinct models)") + "**." if llm_configured() else "LLM credentials not configured → only route C is available (rules-only).")
    st.markdown(f"Model B when: initial risk ≥ {s['high_risk_initial']}, amount > {s['high_amount_minor'] / 100:,.0f}, or conflicting evidence. Model C when: models unavailable, critical data missing, or deadline exceeded. Routing never decides APPROVE/DECLINE.")
    st.markdown("#### Try a routing scenario")
    x = st.columns(4)
    r = x[0].slider("Initial alert risk", 0, 100, 30); amt = x[1].number_input("Amount (major units)", 0, 100000, 50); cf = x[2].checkbox("Conflicting evidence"); up = x[3].checkbox("LLM available", True)
    rt = select_route(r, int(amt * 100), cf, up)
    st.success(f"Route **{rt.name}** — {rt.reason}  \nModel: `{rt.model_id}` · simulated: **{rt.simulated}** · policy {rt.policy_version}")


def _failures():
    from agent.security import sim_flags
    on = sim_flags()
    st.caption("Each switch activates a real failure branch in the gateway/router; the agent then falls back to the deterministic rules fallback (ESCALATE, evidence preserved, human review required).")
    labels = {"llm_outage": "Simulate LLM outage", "transaction_tool_failure": "Simulate transaction tool failure", "device_tool_failure": "Simulate device tool failure",
              "merchant_tool_failure": "Simulate merchant tool failure", "retrieval_outage": "Simulate retrieval outage", "tool_latency": "Simulate tool latency (exceeds timeout)",
              "malformed_tool_response": "Simulate malformed tool response"}
    c = C.conn()
    for k, lab in labels.items():
        new = st.toggle(lab + ("  — ACTIVE" if k in on else ""), value=k in on, key=f"sim_{k}")
        if new != (k in on):
            D.set_sim_flag(c, k, new); st.rerun()
    if st.button("Reset simulation controls"):
        D.reset_sim_flags(c); st.rerun()
    c.close()
    if on:
        C.warn("ACTIVE simulations: " + ", ".join(sorted(on)))
    st.markdown("#### Observe the fallback (sandbox copy, rules-only)")
    if st.button("Run alert A001 under the active simulations"):
        from evaluation import evaluate as E
        from agent import graph as G
        db = E.fresh_database(); cc = D.connect(db)
        for k in on:
            D.set_sim_flag(cc, k, True)
        cc.close()
        mode = "LLM" if "llm_outage" in on else "RULES_ONLY"
        r = G.start_investigation("A001", "V1", db, mode=mode); b = json.loads(G.get_investigation(r["investigation_id"], db)["investigation_brief"])
        st.markdown(f"Mode **{b['generation_mode']}** · recommendation {C.badge(b['recommendation'])} · human review required: **{b['human_review_required']}** · fallback status `{b['fallback_status']}`", unsafe_allow_html=True)
        st.markdown("Missing/unavailable: " + "; ".join(b["missing_information"]) if b["missing_information"] else "No missing information.")


def _jsonl(path):
    p = C.ROOT / path
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


def _console():
    ev = C.df("SELECT event_id, investigation_id, event_type, agent_version, event_timestamp, sanitized_event_details FROM audit_events ORDER BY event_id DESC LIMIT 2000")
    tools = pd.DataFrame(_jsonl("logs/tool_calls.jsonl"))
    f = st.columns(5)
    inv = f[0].text_input("Investigation ID"); al = f[1].text_input("Alert ID (tool log)"); tl = f[2].text_input("Tool name")
    ver = f[3].selectbox("Agent version", ["", "V1", "V2", "V2_EXPERIMENTAL"]); typ = f[4].text_input("Event category / type")
    if inv: ev = ev[ev.investigation_id.fillna("").str.contains(inv)]
    if ver: ev = ev[ev.agent_version == ver]
    if typ: ev = ev[ev.event_type.str.contains(typ, case=False)]
    t1, t2, t3 = st.tabs(["Audit events", "Tool calls", "LLM calls"])
    with t1:
        st.dataframe(ev, hide_index=True, width="stretch")
        for _, r in ev.head(5).iterrows():
            with st.expander(f"{r['event_type']} · {r['event_timestamp']}"):
                st.json(json.loads(r["sanitized_event_details"]))
        if ev.empty:
            C.empty("No matching audit events.")
    with t2:
        if tools.empty:
            C.empty("No tool calls logged yet.")
        else:
            if inv: tools = tools[tools.investigation_id.str.contains(inv)]
            if al: tools = tools[tools.alert_id.str.contains(al)]
            if tl: tools = tools[tools.tool.str.contains(tl)]
            if ver: tools = tools[tools.agent_version == ver]
            st.dataframe(tools.tail(300).drop(columns=["scope"], errors="ignore"), hide_index=True, width="stretch")
            if not tools.empty:
                with st.expander("Latest call (JSON)"):
                    st.json(json.loads(tools.tail(1).to_json(orient="records"))[0])
    with t3:
        llm = pd.DataFrame(_jsonl("logs/llm_calls.jsonl"))
        st.dataframe(llm.tail(200), hide_index=True, width="stretch") if not llm.empty else C.empty("No LLM calls logged (rules-only or no investigations yet).")
    st.markdown("#### Downloads (sanitized)")
    d = st.columns(3)
    ev_files = sorted(glob.glob(str(C.ROOT / "evaluation/results/eval_*.json")))
    d[0].download_button("Evaluation reports (JSON)", json.dumps({os.path.basename(p): json.load(open(p)) for p in ev_files}, indent=1) if ev_files else "{}", "evaluation_reports.json", disabled=not ev_files)
    rt = C.read_json("evaluation/results/red_team.json")
    d[1].download_button("Red-team results (JSON)", json.dumps(rt, indent=1) if rt else "{}", "red_team_results.json", disabled=not rt)
    d[2].download_button("Investigation audit log (CSV)", ev.to_csv(index=False), "audit_log.csv", disabled=ev.empty)
    st.caption("Logs contain sanitized parameters only: no API keys and no hidden model reasoning.")


def _data():
    c = C.conn(); cnt = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ["customers", "transactions", "devices", "merchants", "cases", "alerts", "investigations", "analyst_decisions", "fraud_memory", "audit_events"]}; c.close()
    st.markdown("#### Synthetic dataset summary")
    st.dataframe(pd.DataFrame([cnt]), hide_index=True, width="stretch")
    gt = C.read_json("evaluation/ground_truth.json")
    if gt:
        sp = pd.Series([v["split"] for v in gt["alerts"].values()]).value_counts().to_dict()
        st.caption(f"Alert splits: {sp} · seed {gt['seed']} · ground truth is stored outside the runtime DB and unreachable by agent tools.")
    st.markdown(f"**Database:** `{D.db_path()}` ({os.path.getsize(D.db_path()) // 1024} KB, SQLite WAL) · **Embedding model:** `{retrieval.model_name()}` · **FAISS:** policy {len(retrieval.policy_index().meta)} clauses; precedent index {len(retrieval.precedent_index(db=str(D.db_path())).meta)} vectors (static + dynamic)")
    with st.expander("Current configuration"):
        st.json(D.load_settings())
    st.markdown("#### Maintenance")
    if st.button("Rebuild retrieval indexes (from SQLite)"):
        from agent import fraud_memory as FM
        with st.spinner("Rebuilding…"):
            st.success(f"Rebuilt: {FM.rebuild_index()}")
    st.markdown("#### Destructive: regenerate / reset synthetic data")
    st.warning("This DELETES all investigations, analyst decisions, fraud-memory records, audit events and checkpoints, and regenerates the deterministic synthetic dataset (seed 42). It does not change agent versions' config files; the active-version history is reset to V1.")
    typed = st.text_input("Type RESET to confirm")
    if st.button("Regenerate synthetic data and reset demonstration", disabled=typed != "RESET"):
        from data import generate_data
        from agent import graph as G
        for suffix in (".checkpoints", ".checkpoints-wal", ".checkpoints-shm"):
            p = str(D.db_path()) + suffix
            if os.path.exists(p): os.remove(p)
        G._GRAPHS.clear(); G._RUNS.clear(); retrieval.clear_cache()
        generate_data.build(); st.success("Synthetic data regenerated. Demonstration reset."); st.rerun()
