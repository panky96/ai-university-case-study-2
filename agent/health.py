"""Tool + connection health. Read-only; no LLM call unless explicitly requested.

Tool probes run through the REAL gateway (validation, allowlists, timeouts, failure simulation all apply)
against a trusted sample alert, with a throw-away log file so probes never pollute logs/tool_calls.jsonl stats.
Only counts, latencies and error categories are reported - never record contents or secrets.
"""
from __future__ import annotations

import json
import tempfile
import time
import uuid
from pathlib import Path
from typing import Optional

import pandas as pd

from agent import retrieval
from agent.router import env_cfg, llm_configured
from agent.security import TOOLS, Gateway, build_scope, sim_flags
from data.database import ROOT, active_version, connect, db_path, load_agent_config, load_settings

PROBE_PARAMS = {"search_fraud_policy": {"query": "card testing velocity"}, "search_case_precedents": {"query": "card testing velocity"},
                "get_fraud_pattern_statistics": {"fraud_category": "account_takeover"}}
SIM_ANY_CRITICAL = {"tool_latency", "malformed_tool_response"}


def probe_tools(db: str | Path | None = None) -> list[dict]:
    db = str(db or db_path())
    c = connect(db)
    try:
        row = c.execute("SELECT alert_id FROM alerts ORDER BY alert_timestamp DESC LIMIT 1").fetchone()
        version = active_version(c)
        scope = build_scope(c, row["alert_id"], f"HEALTH-PROBE-{uuid.uuid4().hex[:6]}", version) if row else None
    finally:
        c.close()
    if scope is None:
        return []
    s = load_settings()
    flags = sim_flags(db)
    retrieval.warm_up(db)      # same as investigations: model/index cold start is excluded from tool timeouts
    degraded_ms = s["limits"]["tool_timeout_s"] * 1000 * 0.5
    with tempfile.TemporaryDirectory() as td:
        gw = Gateway(scope, settings=s, agent_cfg=load_agent_config(version), database=db, log_path=Path(td) / "probe.jsonl")
        out = []
        for name, spec in TOOLS.items():          # registry order: evidence tools first (memory search derives its query from them)
            r = gw.execute(name, dict(PROBE_PARAMS.get(name, {})))
            sim_on = (spec.get("sim") in flags) or (spec["critical"] and bool(flags & SIM_ANY_CRITICAL))
            if r.ok:
                status, note = ("DEGRADED", "slow response (> 50% of tool timeout)") if r.duration_ms > degraded_ms else ("OK", "")
            elif r.error_category == "TOOL_NOT_AVAILABLE":
                status, note = "DISABLED", f"not enabled for agent version {version}"
            elif sim_on:
                status, note = "SIMULATED_FAILURE", "failure simulation is active (Control Center → Failure Simulation)"
            else:
                status, note = "FAILED", (r.error or "")[:120]
            out.append(dict(tool=name, critical=spec["critical"], status=status, latency_ms=r.duration_ms, records=r.record_count,
                            error_category=r.error_category or "", note=note))
    return out


def _c(name, status, detail, ms=None):
    return dict(connection=name, status=status, detail=detail, latency_ms=ms)


def probe_connections(db: str | Path | None = None) -> list[dict]:
    db = str(db or db_path())
    out = []
    try:
        t0 = time.perf_counter()
        c = connect(db)
        try:
            c.execute("SELECT 1").fetchone()
            ms = round((time.perf_counter() - t0) * 1000, 2)
            n = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("customers", "transactions", "alerts", "investigations")}
            mode = c.execute("PRAGMA journal_mode").fetchone()[0]
            mem = {r[0]: r[1] for r in c.execute("SELECT index_status, COUNT(*) FROM fraud_memory GROUP BY 1")}
            verified = c.execute("SELECT COUNT(*) FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED')").fetchone()[0]
            pending = c.execute("SELECT COUNT(*) FROM live_events WHERE status='PENDING'").fetchone()[0] if \
                c.execute("SELECT 1 FROM sqlite_master WHERE name='live_events'").fetchone() else 0
        finally:
            c.close()
        out.append(_c("SQLite database", "OK", f"{n['customers']} customers · {n['transactions']} transactions · {n['alerts']} alerts · "
                      f"{n['investigations']} investigations · journal={mode}", ms))
    except Exception as e:
        return [_c("SQLite database", "FAILED", f"{type(e).__name__}: cannot open database")]
    try:
        out.append(_c("Embedding model", "OK" if retrieval._models else "DEGRADED",
                      retrieval.model_name() + ("" if retrieval._models else " (not loaded yet in this process)")))
    except Exception as e:
        out.append(_c("Embedding model", "FAILED", type(e).__name__))
    try:
        t0 = time.perf_counter()
        p = retrieval.policy_index()
        out.append(_c("Policy index (FAISS)", "OK" if p.meta else "FAILED", f"{len(p.meta)} whole-clause policies", round((time.perf_counter() - t0) * 1000, 2)))
    except Exception as e:
        out.append(_c("Policy index (FAISS)", "FAILED", type(e).__name__))
    try:
        idx = retrieval.precedent_index(db=db)
        static = sum(1 for m in idx.meta if m.get("source") == "static"); dyn = sum(1 for m in idx.meta if m.get("source") == "dynamic")
        bad = mem.get("FAILED", 0) + mem.get("PENDING", 0)
        drift = bad > 0 or dyn != mem.get("INDEXED", 0)
        out.append(_c("Precedent + fraud-memory index (FAISS)", "DEGRADED" if drift else "OK",
                      f"{static} static · {dyn} dynamic in index · SQLite: {verified} verified, {mem.get('INDEXED', 0)} indexed, {bad} pending/failed"
                      + (" → rebuild in Fraud Intelligence" if drift else "")))
    except Exception as e:
        out.append(_c("Precedent + fraud-memory index (FAISS)", "FAILED", type(e).__name__))
    e = env_cfg()
    if llm_configured():
        out.append(_c("LLM provider", "OK", f"configured (not verified) · provider={e['provider'] or 'n/a'} · Model A={e['light']} · Model B={e['adv']} · "
                      + ("routing simulated" if e["simulate"] or e["light"] == e["adv"] else "two distinct models")))
    else:
        out.append(_c("LLM provider", "DISABLED", "not configured → investigations run in labelled RULES_ONLY mode"))
    if "llm_outage" in sim_flags(db):
        out.append(_c("LLM outage simulation", "SIMULATED_FAILURE", "llm_outage flag is active"))
    from agent import ingest
    ps = ingest.poller_status()
    st = "FAILED" if (not ps["running"] or ps["last_error"]) else "DISABLED" if ps["paused"] else "OK"
    out.append(_c("Live-feed poller", st, f"{'running' if ps['running'] else 'stopped'}{' (paused)' if ps['paused'] else ''} · every {ps['interval_s']}s · "
                  f"last poll {ps['last_poll'] or '—'} · {pending} event(s) pending" + (f" · last error {ps['last_error']}" if ps["last_error"] else "")))
    miss = [f for f in ("policies.json", "precedents.json") if not (ROOT / "data" / f).exists()]
    out.append(_c("Knowledge files", "FAILED" if miss else "OK", ("missing: " + ", ".join(miss)) if miss else "policies.json, precedents.json present"))
    return out


def test_llm_connection() -> dict:
    """Opt-in: one tiny chat call (consumes a few tokens). Never returns the key."""
    if not llm_configured():
        return dict(ok=False, detail="LLM not configured")
    try:
        from agent.router import LLMClient, select_route
        r = select_route(0, 0, False, True)
        with tempfile.TemporaryDirectory() as td:
            client = LLMClient(r, "HEALTH-PROBE", log_path=Path(td) / "llm.jsonl")
            t0 = time.perf_counter()
            client.chat([{"role": "user", "content": "Reply with the single word: ok"}], purpose="health_check", temperature=0.0, max_tokens=5)
            return dict(ok=True, detail=f"responded in {round((time.perf_counter() - t0) * 1000)} ms")
    except Exception as e:
        return dict(ok=False, detail=f"{type(e).__name__}: call failed")


def tool_stats(log_path: str | Path | None = None) -> pd.DataFrame:
    """Historical reliability per tool from the real tool-call log. Empty log -> empty frame; no calls -> N/A in UI."""
    p = Path(log_path) if log_path else ROOT / load_settings()["paths"]["logs"] / "tool_calls.jsonl"
    rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()] if p.exists() else []
    if not rows:
        return pd.DataFrame(columns=["tool", "calls", "success_pct", "rejected", "avg_ms", "p95_ms", "last_call", "last_error"])
    d = pd.DataFrame(rows)
    out = []
    for tool, g in d.groupby("tool"):
        errs = g[~g["success"].astype(bool)]
        out.append(dict(tool=tool, calls=len(g), success_pct=round(100 * g["success"].astype(bool).mean(), 1),
                        rejected=int(g["rejected"].astype(bool).sum()), avg_ms=round(g["duration_ms"].mean(), 1),
                        p95_ms=round(g["duration_ms"].quantile(0.95), 1), last_call=str(g["timestamp"].max()),
                        last_error=(errs.sort_values("timestamp").iloc[-1]["error_category"] if len(errs) else "")))
    return pd.DataFrame(out)
