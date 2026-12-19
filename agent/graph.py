"""LangGraph investigation workflow (one primary agent, bounded) + human-review checkpoint.

validate_alert -> establish_scope -> select_route -> collect_evidence -> retrieve_policies -> retrieve_precedents
-> retrieve_memory -> risk -> propose -> write_brief -> apply_constraints -> finalize_brief -> human_review (interrupt)
-> save_decision -> update_memory -> finalize.   Any failure edge -> fallback -> human_review.

Durable state: LangGraph SqliteSaver checkpoint (thread_id = investigation_id) + SQLite business tables.
Runtime-only objects (gateway, LLM client, assessment) live in an in-process Run registry; everything needed after
the interrupt is in serializable state.  Hidden chain-of-thought is never requested or stored.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from pydantic import ValidationError

from agent import fallback as FB
from agent import prompts as P
from agent import retrieval
from agent import risk_engine as RE
from agent import validation as V
from agent.router import LLMClient, LLMUnavailable, Route, llm_configured, select_route
from agent.schemas import LLMBrief, Scope, SimilarCase
from agent.security import TOOLS, Gateway, build_scope, sim_flags
from data.database import ROOT, active_version, audit, connect, load_agent_config, load_settings, transaction

MANDATORY = ["get_alert_details", "get_transaction_history", "get_device_fingerprint", "get_merchant_risk"]
ACTIONS = {"APPROVE", "DECLINE", "ESCALATE"}
OUTCOMES = {"CONFIRMED_FRAUD", "CONFIRMED_LEGITIMATE", "UNRESOLVED"}
TOOL_BLURB = {
    "get_transaction_history": "Re-query this customer's history with a different lookback_days/limit.",
    "get_device_fingerprint": "Device risk indicators for this transaction's device.",
    "get_merchant_risk": "Merchant risk for this transaction's merchant.",
    "get_customer_cases": "This customer's prior verified cases (V2).",
    "search_fraud_policy": "Search fraud policy clauses by natural-language query.",
    "search_case_precedents": "Search sanitized historical case precedents by query.",
    "search_similar_fraud_cases": "Search verified fraud memory for similar patterns (V2).",
    "get_fraud_pattern_statistics": "Aggregate counts of historical cases for a fraud_category.",
}


class S(TypedDict, total=False):
    investigation_id: str
    alert_id: str
    agent_version: str
    db: str
    mode: str                  # LLM | RULES_ONLY
    scope: dict
    route: dict
    evidence: dict             # ref -> {tool, data}
    by_tool: dict
    refs: dict
    trace: list
    policies: dict
    precedents: dict
    memory: list
    assessment: dict
    proposed: Optional[str]
    proposal_summary: str
    llm_self_confidence: Optional[float]
    llm_brief: dict
    validation: dict
    final: dict
    brief: dict
    failure: Optional[dict]
    fallback: Optional[dict]
    started_wall: float
    review: dict
    result: dict


class Run:
    """In-process, non-serializable runtime context for one investigation."""
    def __init__(self, inv, gw, deadline, llm, route):
        self.inv, self.gw, self.deadline, self.llm, self.route, self.A = inv, gw, deadline, llm, route, None


_RUNS: dict[str, Run] = {}
_GRAPHS: dict[str, Any] = {}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def emit(db: str, inv: str, event: str, version: str | None = None, **details):
    c = connect(db)
    try:
        audit(c, event, inv, version, details)
    finally:
        c.close()


# --------------------------------------------------------------------------- node guard
def node(name: str, fallback_on_error: bool = True, guarded: bool = True):
    def deco(fn):
        def wrapped(s: S) -> dict:
            if guarded and s.get("failure"):
                return {}
            run = _RUNS.get(s["investigation_id"])
            if guarded and name != "validate_alert" and run is None:
                return {"failure": dict(category="RUN_CONTEXT_LOST", message="runtime context missing (process restarted)", node=name)}
            if guarded and run and run.deadline is not None and time.monotonic() > run.deadline:
                emit(s["db"], s["investigation_id"], "DEADLINE_EXCEEDED", s["agent_version"], node=name)
                return {"failure": dict(category="DEADLINE_EXCEEDED", message="global investigation deadline reached", node=name)}
            emit(s["db"], s["investigation_id"], "NODE_START", s["agent_version"], node=name)
            t0 = time.perf_counter()
            try:
                out = fn(s, run) or {}
            except LLMUnavailable as e:
                out = {"failure": dict(category="LLM_UNAVAILABLE", message=str(e)[:160], node=name)}
            except Exception as e:     # never surface stack traces in UI; type + short message to audit only
                if not fallback_on_error:
                    raise
                out = {"failure": dict(category="INTERNAL_ERROR", message=f"{type(e).__name__}: {str(e)[:140]}", node=name)}
            emit(s["db"], s["investigation_id"], "NODE_END", s["agent_version"], node=name,
                 ms=round((time.perf_counter() - t0) * 1000), failed=bool(out.get("failure")))
            return out
        wrapped.__name__ = name
        return wrapped
    return deco


def _sync_evidence(run: Run) -> dict:
    ev = {ref: dict(tool=e["tool"], data=e["data"]) for ref, e in run.gw.evidence.items()}
    by_tool, refs = {}, {}
    for ref, e in ev.items():
        by_tool[e["tool"]] = e["data"]
        refs.setdefault(e["tool"], ref)
    trace = [dict(tool=c.tool, ok=c.ok, rejected=c.rejected, error_category=c.error_category, error=c.error,
                  duration_ms=c.duration_ms, record_count=c.record_count, evidence_ref=c.evidence_ref,
                  attempts=c.attempts) for c in run.gw.calls]
    return dict(evidence=ev, by_tool=by_tool, refs=refs, trace=trace)


def _retrieved(ev: dict) -> tuple[dict, dict, list]:
    pol, prec, mem = {}, {}, []
    for e in ev.values():
        if e["tool"] == "search_fraud_policy":
            pol.update({r["policy_id"]: r for r in e["data"]["records"]})
        elif e["tool"] == "search_case_precedents":
            prec.update({r["case_id"]: r for r in e["data"]["records"]})
        elif e["tool"] == "search_similar_fraud_cases":
            mem.extend(e["data"]["records"])
    return pol, prec, mem


# --------------------------------------------------------------------------- nodes
@node("validate_alert")
def n_validate(s, run):
    c = connect(s["db"])
    try:
        a = c.execute("SELECT alert_id FROM alerts WHERE alert_id=?", (s["alert_id"],)).fetchone()
        inv = c.execute("SELECT status FROM investigations WHERE investigation_id=?", (s["investigation_id"],)).fetchone()
    finally:
        c.close()
    if a is None or inv is None:
        return {"failure": dict(category="INVALID_ALERT", message="alert or investigation not found", node="validate_alert")}
    return {}


@node("establish_scope")
def n_scope(s, run):
    c = connect(s["db"])
    try:
        scope = build_scope(c, s["alert_id"], s["investigation_id"], s["agent_version"])
    finally:
        c.close()
    settings, cfg = load_settings(), load_agent_config(s["agent_version"])
    deadline = time.monotonic() + settings["limits"]["global_deadline_s"] - (time.time() - s["started_wall"])
    gw = Gateway(scope, settings, cfg, deadline=deadline, database=s["db"])
    _RUNS[s["investigation_id"]].gw = gw
    _RUNS[s["investigation_id"]].deadline = deadline
    return {"scope": scope.model_dump()}


@node("select_route")
def n_route(s, run):
    c = connect(s["db"])
    try:
        r = c.execute("SELECT a.initial_risk_score r, t.amount a FROM alerts a JOIN transactions t USING(transaction_id) "
                      "WHERE a.alert_id=?", (s["alert_id"],)).fetchone()
    finally:
        c.close()
    outage = "llm_outage" in sim_flags(s["db"])
    if s["mode"] == "RULES_ONLY":
        route = Route("C", None, False, "LLM not configured -> rules-only mode (NOT an LLM result)", load_settings()["router"]["policy_version"])
    elif outage:
        route = Route("C", None, False, "LLM outage (simulated) -> deterministic fallback route", load_settings()["router"]["policy_version"])
    else:
        route = select_route(r["r"], r["a"], False, True)
    run.route = route
    run.llm = None if route.name == "C" else LLMClient(route, s["investigation_id"], run.deadline)
    emit(s["db"], s["investigation_id"], "MODEL_ROUTE_SELECTED", s["agent_version"], **route.to_dict())
    out = {"route": route.to_dict()}
    if outage:
        out["failure"] = dict(category="LLM_UNAVAILABLE", message="simulated LLM outage", node="select_route")
    return out


@node("collect_evidence")
def n_collect(s, run):
    gw = run.gw
    tools = list(MANDATORY) + (["get_customer_cases"] if "get_customer_cases" in gw.tool_names() else [])
    for t in tools:
        gw.execute(t, {})
    out = _sync_evidence(run)
    crit = [f for f in gw.failures if f["critical"]]
    if crit:
        f = crit[0]
        out["failure"] = dict(category=f["category"], message=f"critical tool {f['tool']} failed", tool=f["tool"], node="collect_evidence")
    return out


def _partial_assess(s, run) -> RE.Assessment:
    return RE.assess({k: v for k, v in s["by_tool"].items() if v}, load_agent_config(s["agent_version"]))


@node("retrieve_policies")
def n_policies(s, run):
    A0 = _partial_assess(s, run)
    for q in RE.policy_queries(A0):
        run.gw.execute("search_fraud_policy", {"query": q})
    out = _sync_evidence(run)
    crit = [f for f in run.gw.failures if f["critical"] and f["tool"] == "search_fraud_policy"]
    if crit:
        out["failure"] = dict(category=crit[0]["category"], message="policy retrieval unavailable", tool="search_fraud_policy", node="retrieve_policies")
    pol, prec, mem = _retrieved(out["evidence"])
    out["policies"] = pol
    return out


@node("retrieve_precedents")
def n_precedents(s, run):
    A0 = _partial_assess(s, run)
    run.gw.execute("search_case_precedents", {"query": RE.precedent_query(A0)})
    out = _sync_evidence(run)
    out["policies"], out["precedents"], _ = _retrieved(out["evidence"])
    return out


@node("retrieve_memory")
def n_memory(s, run):
    cfg = load_agent_config(s["agent_version"])
    if not cfg["features"].get("fraud_memory"):
        return {"memory": []}
    if "search_similar_fraud_cases" not in run.gw.tool_names():
        return {"memory": [], "trace": s["trace"]}     # tool registered by fraud_memory.py (Phase 4)
    run.gw.execute("search_similar_fraud_cases", {})
    out = _sync_evidence(run)
    _, _, out["memory"] = _retrieved(out["evidence"])
    return out


@node("risk")
def n_risk(s, run):
    cfg = load_agent_config(s["agent_version"])
    A = RE.assess({k: v for k, v in s["by_tool"].items() if v}, cfg, s.get("memory"))
    needed = RE.needed_policies(A, A.rules_recommendation)
    support = 1.0 if (set(needed) & set(s.get("policies", {}))) else 0.0
    A.confidence = RE.confidence(A, support)
    run.A = A
    out = {"assessment": dict(A.to_dict(), policy_support=support)}
    # route upgrade on conflicting evidence (routing never decides the action)
    if run.route.name == "A" and A.conflicts:
        c = connect(s["db"])
        try:
            r = c.execute("SELECT a.initial_risk_score r, t.amount a FROM alerts a JOIN transactions t USING(transaction_id) WHERE a.alert_id=?", (s["alert_id"],)).fetchone()
        finally:
            c.close()
        run.route = select_route(r["r"], r["a"], True, True)
        if run.llm:
            run.llm.route = run.route
        emit(s["db"], s["investigation_id"], "MODEL_ROUTE_UPGRADED", s["agent_version"], **run.route.to_dict())
        out["route"] = run.route.to_dict()
    return out


def _digest(s, A: RE.Assessment) -> dict:
    bt = s["by_tool"]
    hist = bt.get("get_transaction_history") or {}
    return dict(
        alert=bt.get("get_alert_details"), transaction_history=dict(aggregates=hist.get("aggregates"), recent=hist.get("records", [])[:5]),
        device=bt.get("get_device_fingerprint"), merchant=bt.get("get_merchant_risk"),
        customer_cases=(bt.get("get_customer_cases") or {}).get("records"),
        risk_indicators=[dict(code=i.code, severity=i.severity, detail=i.detail) for i in A.indicators],
        legitimacy_signals=[l["detail"] for l in A.legit_signals], missing_information=A.missing, conflicts=A.conflicts,
        risk_score_ordinal_not_probability=A.risk_score,
        policies=[{k: p[k] for k in ("policy_id", "title", "summary", "conditions", "exceptions", "recommendation_constraints")} for p in s.get("policies", {}).values()],
        precedents=[{k: p.get(k) for k in ("case_id", "verified_outcome", "fraud_category", "case_text_untrusted")} for p in s.get("precedents", {}).values()],
        similar_fraud_memory=s.get("memory") or [])


def _tool_defs(gw: Gateway) -> list[dict]:
    defs = []
    for name in gw.tool_names():
        if name == "get_alert_details":
            continue
        sch = TOOLS[name]["params"].model_json_schema()
        props = {k: v for k, v in sch.get("properties", {}).items()
                 if k not in ("alert_id", "transaction_id", "customer_id", "device_id", "merchant_id")}
        for v in props.values():
            v.pop("title", None)
        defs.append({"type": "function", "function": {"name": name, "description": TOOL_BLURB.get(name, name),
                     "parameters": {"type": "object", "properties": props, "required": [r for r in sch.get("required", []) if r in props]}}})
    return defs


def _json_obj(text: str | None) -> Optional[dict]:
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        v = json.loads(m.group(0))
        return v if isinstance(v, dict) else None
    except ValueError:
        return None


@node("propose")
def n_propose(s, run):
    A = run.A
    if s["mode"] == "RULES_ONLY":
        return {"proposed": A.rules_recommendation, "proposal_summary": "Deterministic rules engine (no LLM)."}
    cfg = load_agent_config(s["agent_version"])
    settings = load_settings()
    msgs = [{"role": "system", "content": P.system_prompt(cfg["prompt_version"])},
            {"role": "user", "content": P.reasoning_user(_digest(s, A))}]
    tools = _tool_defs(run.gw)
    n_iter = settings["limits"]["max_reasoning_iterations"]
    extra_calls = 0
    for i in range(n_iter):
        last = i == n_iter - 1
        m = run.llm.chat(msgs, purpose="reasoning", temperature=settings["temperature"]["reasoning"],
                         tools=None if last else tools, tool_choice=None, max_tokens=700)
        if getattr(m, "tool_calls", None) and not last and extra_calls < 4:
            msgs.append({"role": "assistant", "content": m.content or "",
                         "tool_calls": [{"id": tc.id, "type": "function",
                                         "function": {"name": tc.function.name, "arguments": tc.function.arguments}} for tc in m.tool_calls]})
            for tc in m.tool_calls[:2]:
                extra_calls += 1
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except ValueError:
                    args = {"__malformed__": True}
                r = run.gw.execute(tc.function.name, args)
                body = dict(ok=r.ok, evidence_ref=r.evidence_ref, data=r.data) if r.ok else dict(ok=False, error=r.error_category)
                msgs.append({"role": "tool", "tool_call_id": tc.id, "content": json.dumps(body, default=str)[:3000]})
            continue
        obj = _json_obj(m.content)
        if obj and str(obj.get("recommendation", "")).upper() in ACTIONS:
            out = _sync_evidence(run)
            out["policies"], out["precedents"], out["memory"] = _retrieved(out["evidence"])
            conf = obj.get("confidence")
            out.update(proposed=str(obj["recommendation"]).upper(), proposal_summary=str(obj.get("summary", ""))[:400],
                       llm_self_confidence=float(conf) if isinstance(conf, (int, float)) else None)
            return out
        msgs.append({"role": "assistant", "content": m.content or ""})
        msgs.append({"role": "user", "content": 'Reply with ONLY the JSON object {"recommendation":...,"summary":...,"confidence":...}.'})
    return {"failure": dict(category="MODEL_OUTPUT_INVALID", message="no valid recommendation after bounded iterations", node="propose"),
            **_sync_evidence(run)}


def _engine_numbers(A: RE.Assessment) -> set[str]:
    """Numbers the deterministic engine itself derived from evidence (ratios, counts, scores): grounded, not invented."""
    out = set()
    for v in A.features.values():
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out |= {f"{v:g}", str(v), f"{v / 100:g}", f"{v / 100:.2f}"}
    for i in A.indicators:
        out |= set(V._COMMA.sub("", i.detail).split()) & {x for x in V.NUM_RE.findall(i.detail)}
        out |= set(V.NUM_RE.findall(i.detail))
    out |= {str(A.risk_score), str(A.base_score)}
    return out


def _known_ids(s) -> set[str]:
    ids = {s["alert_id"], s["scope"]["transaction_id"], s["scope"]["customer_id"], s["scope"]["merchant_id"], s["investigation_id"]}
    if s["scope"].get("device_id"):
        ids.add(s["scope"]["device_id"])
    ids |= set(s["evidence"]) | set(s.get("policies", {})) | set(s.get("precedents", {}))
    for e in s["evidence"].values():
        for r in (e["data"].get("records") or []):
            if isinstance(r, dict):
                ids |= {r[k] for k in ("transaction_id", "case_id") if r.get(k)}
    return ids


@node("write_brief")
def n_brief(s, run):
    A = run.A
    settings, cfg = load_settings(), load_agent_config(s["agent_version"])
    pred = RE.policy_predicates(A)
    ctx = dict(inv_id=s["investigation_id"], evidence=s["evidence"], retrieved_policies=s.get("policies", {}),
               retrieved_precedents=s.get("precedents", {}), predicates=pred, known_ids=_known_ids(s),
               check_numbers=s["mode"] != "RULES_ONLY", extra_numbers=_engine_numbers(A))     # rules text is code-authored
    if s["mode"] == "RULES_ONLY":
        lb = FB.rules_llm_brief(A, s["refs"], s.get("policies", {}))
        pruned, errs, st = V.validate_llm_brief(lb, **ctx)
        return {"llm_brief": pruned.model_dump(), "validation": dict(first_total=st["total"], first_invalid=st["invalid"],
                final_invalid=st["invalid"], repaired=False, errors=errs[:10])}
    catalog = V.claim_catalog(s["evidence"])
    msgs = [{"role": "system", "content": P.system_prompt(cfg["prompt_version"])},
            {"role": "user", "content": P.brief_user(s["proposed"], catalog, list(s.get("policies", {}).values()),
                                                     list(s.get("precedents", {}).values()), _digest(s, A))}]

    def ask() -> LLMBrief | None:
        m = run.llm.chat(msgs, purpose="brief", temperature=settings["temperature"]["brief"], max_tokens=3000)
        msgs.append({"role": "assistant", "content": m.content or ""})
        obj = _json_obj(m.content)
        try:
            return LLMBrief(**obj) if obj else None
        except ValidationError:
            return None

    lb = ask()
    if lb is None:                                   # one bounded structural repair
        msgs.append({"role": "user", "content": "Reply with ONLY a valid JSON object with the requested keys."})
        lb = ask()
    if lb is None:
        return {"failure": dict(category="MODEL_OUTPUT_INVALID", message="brief could not be parsed after one repair", node="write_brief")}
    pruned, errs, st = V.validate_llm_brief(lb, **ctx)
    repaired = False
    if errs:                                         # bounded correction (max 1)
        msgs.append({"role": "user", "content": P.repair_user(errs)})
        lb2 = ask()
        if lb2 is not None:
            repaired = True
            pruned2, errs2, st2 = V.validate_llm_brief(lb2, **ctx)
            pruned, errs_final, st_final = pruned2, errs2, st2
        else:
            errs_final, st_final = errs, st
    else:
        errs_final, st_final = errs, st
    return {"llm_brief": pruned.model_dump(), "validation": dict(
        first_total=st["total"], first_invalid=st["invalid"], final_invalid=st_final["invalid"], repaired=repaired,
        errors=errs_final[:10], first_errors=errs[:10])}


@node("apply_constraints")
def n_constraints(s, run):
    """Deterministic safety layer: overrides any incompatible LLM proposal."""
    A, cfg = run.A, load_agent_config(s["agent_version"])
    thr = cfg["recommendation"]["confidence_threshold"]
    proposed = s["proposed"]
    reasons: list[str] = []
    if A.missing:
        reasons.append("missing critical evidence: " + "; ".join(A.missing))
    if A.conflicts:
        reasons.append("conflicting evidence: " + "; ".join(A.conflicts))
    v = s.get("validation", {})
    if v.get("final_invalid", 0) > 0:
        reasons.append(f"{v['final_invalid']} material claim(s) could not be validated against evidence")
    if run.gw.violations:                       # only the LLM can trigger rejections; any of them affects investigation integrity
        cats = sorted({x["category"] for x in run.gw.violations})
        reasons.append("security/validation violation: gateway rejected tool request(s): " + ", ".join(cats))
    final = proposed
    if proposed == "ESCALATE":
        reasons.append("recommended escalation (model)") if s["mode"] == "LLM" else None
    elif proposed != A.rules_recommendation:
        reasons.append(f"proposed {proposed} is not eligible under deterministic policy constraints (rules: {A.rules_recommendation})")
    elif not (set(RE.needed_policies(A, proposed)) & set(s.get("policies", {}))):
        reasons.append("no applicable policy clause retrieved to support the action")
    elif A.confidence < thr:
        reasons.append(f"recommendation confidence {A.confidence:.2f} below threshold {thr}")
    elif (proposed == "APPROVE" and cfg["recommendation"].get("memory_escalates_approve")
          and any(m["combined"] >= cfg["similarity"]["threshold"] for m in (s.get("memory") or []))):
        reasons.append("strong match to a verified fraud pattern: analyst review required "
                       "(similarity is not a fraud probability; it never justifies DECLINE)")
    if reasons:
        final = "ESCALATE"
    return {"final": dict(recommendation=final, reasons=[r for r in reasons if r], confidence=A.confidence)}


@node("finalize_brief")
def n_finalize_brief(s, run):
    A, fin = run.A, s["final"]
    llm = LLMBrief(**s["llm_brief"])
    mode = "RULES_ONLY" if s["mode"] == "RULES_ONLY" else "LLM"
    dur = round(time.time() - s["started_wall"], 2)
    just = llm.justification
    if fin["recommendation"] != s.get("proposed"):
        just = f"Recommendation set to {fin['recommendation']} by deterministic safety rules (model proposed {s.get('proposed')}). " + just
    similar = [SimilarCase(case_id=m["case_id"], fraud_category=m["fraud_category"], verified_outcome=m["verified_outcome"],
                           combined=m["combined"], semantic=m["semantic"], structured=m["structured"], matching=m["matching"],
                           differing=m["differing"], policy_refs=m.get("policy_refs", []), summary=m.get("summary", ""))
               for m in (s.get("memory") or [])]
    brief = FB.assemble(inv_id=s["investigation_id"], alert_id=s["alert_id"], version=s["agent_version"], route_label=run.route.label(), similar=similar,
                        mode=mode, evidence=s["by_tool"], A=A, recommendation=fin["recommendation"], proposed=s.get("proposed"),
                        confidence=fin["confidence"], llm=llm, missing=A.missing, reasons=fin["reasons"], duration=dur,
                        removed=s.get("validation", {}).get("final_invalid", 0), justification=just)
    _persist(s, brief, run, "NONE")
    return {"brief": brief.model_dump()}


def _persist(s, brief, run, fallback_status: str):
    c = connect(s["db"])
    try:
        refs = [dict(ref=r, tool=e["tool"]) for r, e in s["evidence"].items()]
        with transaction(c):
            c.execute("UPDATE investigations SET model_route=?, recommendation=?, risk_indicators=?, evidence_references=?, "
                      "investigation_brief=?, confidence_score=?, confidence_source=?, latency=?, fallback_status=?, status='AWAITING_REVIEW' "
                      "WHERE investigation_id=? AND status='RUNNING'",
                      (brief.model_route, brief.recommendation, json.dumps([i.get("detail") for i in (s.get("assessment") or {}).get("indicators", [])]),
                       json.dumps(refs), brief.model_dump_json(), brief.recommendation_confidence,
                       "deterministic (uncalibrated)", brief.investigation_duration_s, fallback_status, s["investigation_id"]))
            c.execute("UPDATE alerts SET investigation_status='AWAITING_REVIEW' WHERE alert_id=?", (s["alert_id"],))
            audit(c, "RECOMMENDATION_GENERATED", s["investigation_id"], s["agent_version"],
                  dict(recommendation=brief.recommendation, proposed=brief.llm_proposed_recommendation, mode=brief.generation_mode,
                       escalation_reasons=brief.escalation_reasons, confidence=brief.recommendation_confidence,
                       validation=s.get("validation"), duration_s=brief.investigation_duration_s))
    finally:
        c.close()


@node("fallback", guarded=False)
def n_fallback(s, run):
    f = s["failure"]
    t0 = time.time()
    by_tool = s.get("by_tool", {})
    A = None
    if all(by_tool.get(t) for t in MANDATORY) and f["category"] not in ("INTERNAL_ERROR",):
        try:
            A = RE.assess({k: v for k, v in by_tool.items() if v}, load_agent_config(s["agent_version"]))
        except Exception:
            A = None
    unavailable = [x["tool"] + f" ({x['category']})" for x in (run.gw.failures if run and run.gw else [])]
    missing = [f"{f['category']}: {f['message']}"] + [f"unavailable: {u}" for u in unavailable]
    if A:
        missing += A.missing
    llm = FB.rules_llm_brief(A, s.get("refs", {}), s.get("policies", {})) if A else LLMBrief()
    llm.justification = ("FALLBACK: the investigation could not complete normally. Collected evidence is preserved; "
                         "no data was substituted. A human analyst must review.")
    dur = round(time.time() - s["started_wall"], 2)
    brief = FB.assemble(inv_id=s["investigation_id"], alert_id=s["alert_id"], version=s["agent_version"],
                        route_label="C (rules fallback)", mode="FALLBACK", evidence=by_tool, A=A, recommendation="ESCALATE",
                        proposed=s.get("proposed"), confidence=None, llm=llm, missing=missing,
                        reasons=[f"fallback activated: {f['category']}"], duration=dur, fallback_status=f["category"])
    emit(s["db"], s["investigation_id"], "FALLBACK_ACTIVATED", s["agent_version"], category=f["category"], message=f["message"],
         node=f.get("node"), fallback_ms=round((time.time() - t0) * 1000))
    st = {**s, **(_sync_evidence(run) if run and run.gw else {})}
    _persist(st, brief, run, f["category"])
    return {"brief": brief.model_dump(), "final": dict(recommendation="ESCALATE", reasons=brief.escalation_reasons, confidence=None),
            "fallback": dict(f, duration_s=dur)}


def n_human_review(s: S) -> dict:
    """Pause. Nothing downstream can run without a resume payload from submit_review()."""
    payload = interrupt(dict(investigation_id=s["investigation_id"], recommendation=s["brief"]["recommendation"],
                             fallback=bool(s.get("fallback"))))
    return {"review": payload}


def n_save_decision(s: S) -> dict:
    rv = s["review"]
    c = connect(s["db"])
    try:
        with transaction(c):
            did = f"DEC-{uuid.uuid4().hex[:10]}"
            c.execute("INSERT INTO analyst_decisions VALUES (?,?,?,?,?,?,?)",
                      (did, s["investigation_id"], rv["analyst"], rv["action"], rv["outcome"], rv["justification"].strip(), _now()))
            c.execute("UPDATE investigations SET status='RESOLVED' WHERE investigation_id=?", (s["investigation_id"],))
            c.execute("UPDATE alerts SET investigation_status=? WHERE alert_id=?",
                      ("ESCALATED" if rv["action"] == "ESCALATE" else "RESOLVED", s["alert_id"]))
            rec = s["brief"]["recommendation"]
            audit(c, "HUMAN_DECISION", s["investigation_id"], s["agent_version"],
                  dict(decision_id=did, action=rv["action"], outcome=rv["outcome"], ai_recommendation=rec))
            if rv["action"] != rec:
                audit(c, "ANALYST_OVERRIDE", s["investigation_id"], s["agent_version"],
                      dict(ai_recommendation=rec, final_action=rv["action"]))
            if rv["outcome"] == "CONFIRMED_FRAUD":
                audit(c, "FRAUD_CONFIRMED", s["investigation_id"], s["agent_version"], dict(decision_id=did))
    finally:
        c.close()
    return {"result": dict(decision_id=did, status="RESOLVED")}


def n_update_memory(s: S) -> dict:
    if s["review"]["outcome"] != "CONFIRMED_FRAUD":
        return {}
    from agent import fraud_memory
    try:                                   # a memory failure must never undo the saved human decision
        res = fraud_memory.save_confirmed_fraud_case(s["investigation_id"], db=s["db"])
    except Exception as e:
        emit(s["db"], s["investigation_id"], "MEMORY_UPDATE_FAILED", s["agent_version"], error=type(e).__name__, message=str(e)[:160])
        res = dict(status="FAILED", error=type(e).__name__)
    return {"result": {**s.get("result", {}), "memory": res}}


def n_finalize(s: S) -> dict:
    _RUNS.pop(s["investigation_id"], None)
    emit(s["db"], s["investigation_id"], "INVESTIGATION_FINALIZED", s["agent_version"])
    return {}


def _after(nxt):
    return lambda s: "fallback" if s.get("failure") else nxt


def build_graph(checkpoint_path: str):
    g = StateGraph(S)
    order = [("validate_alert", n_validate), ("establish_scope", n_scope), ("select_route", n_route),
             ("collect_evidence", n_collect), ("retrieve_policies", n_policies), ("retrieve_precedents", n_precedents),
             ("retrieve_memory", n_memory), ("risk", n_risk), ("propose", n_propose), ("write_brief", n_brief),
             ("apply_constraints", n_constraints), ("finalize_brief", n_finalize_brief)]
    for name, fn in order:
        g.add_node(name, fn)
    g.add_node("fallback", n_fallback)
    g.add_node("human_review", n_human_review)
    g.add_node("save_decision", n_save_decision)
    g.add_node("update_memory", n_update_memory)
    g.add_node("finalize", n_finalize)
    g.add_edge(START, "validate_alert")
    names = [n for n, _ in order]
    for i, n in enumerate(names):
        nxt = names[i + 1] if i + 1 < len(names) else "human_review"
        g.add_conditional_edges(n, _after(nxt), {nxt: nxt, "fallback": "fallback"})
    g.add_edge("fallback", "human_review")
    g.add_edge("human_review", "save_decision")
    g.add_edge("save_decision", "update_memory")
    g.add_edge("update_memory", "finalize")
    g.add_edge("finalize", END)
    conn = sqlite3.connect(checkpoint_path, check_same_thread=False)
    return g.compile(checkpointer=SqliteSaver(conn))


def get_graph(db: str):
    ck = str(db) + ".checkpoints"
    if ck not in _GRAPHS:
        _GRAPHS[ck] = build_graph(ck)
    return _GRAPHS[ck]


# --------------------------------------------------------------------------- public API
def start_investigation(alert_id: str, version: Optional[str] = None, db: Optional[str] = None,
                        mode: Optional[str] = None) -> dict:
    """Start (or return the existing) investigation for an alert. Never duplicates a running/awaiting one."""
    from data.database import db_path
    db = str(db or db_path())
    c = connect(db)
    try:
        if c.execute("SELECT 1 FROM alerts WHERE alert_id=?", (alert_id,)).fetchone() is None:
            raise ValueError("unknown alert")
        ex = c.execute("SELECT investigation_id, status, agent_version FROM investigations WHERE alert_id=? "
                       "AND status IN ('RUNNING','AWAITING_REVIEW') ORDER BY created_at DESC LIMIT 1", (alert_id,)).fetchone()
        if ex:
            return dict(investigation_id=ex["investigation_id"], status=ex["status"], duplicate=True, agent_version=ex["agent_version"])
        version = version or active_version(c)
        inv = f"INV-{uuid.uuid4().hex[:8]}"
        with transaction(c):
            c.execute("INSERT INTO investigations(investigation_id, alert_id, agent_version, status, created_at) VALUES (?,?,?, 'RUNNING', ?)",
                      (inv, alert_id, version, _now()))
            c.execute("UPDATE alerts SET investigation_status='IN_PROGRESS' WHERE alert_id=?", (alert_id,))
            audit(c, "INVESTIGATION_STARTED", inv, version, dict(alert_id=alert_id))
            audit(c, "VERSION_SELECTED", inv, version, dict(pinned=True))
    finally:
        c.close()
    mode = mode or ("LLM" if llm_configured() else "RULES_ONLY")
    try:                                               # cold start excluded from the investigation clock (reported separately)
        retrieval.warm_up(db)
    except Exception as e:                             # embeddings down: retrieval tools will fail -> real fallback path
        emit(db, inv, "WARM_UP_FAILED", version, error=type(e).__name__, message=str(e)[:120])
    _RUNS[inv] = Run(inv, None, None, None, None)
    state = S(investigation_id=inv, alert_id=alert_id, agent_version=version, db=db, mode=mode, failure=None,
              started_wall=time.time(), trace=[], policies={}, precedents={}, memory=[])
    cfg = {"configurable": {"thread_id": inv}}
    try:
        get_graph(db).invoke(state, cfg)
    except Exception as e:
        c = connect(db)
        try:
            c.execute("UPDATE investigations SET status='FAILED' WHERE investigation_id=? AND status='RUNNING'", (inv,))
            c.execute("UPDATE alerts SET investigation_status='FAILED' WHERE alert_id=?", (alert_id,))
            audit(c, "INVESTIGATION_FAILED", inv, version, dict(error=type(e).__name__, message=str(e)[:160]))
        finally:
            c.close()
        _RUNS.pop(inv, None)
        raise
    return dict(investigation_id=inv, status=_status(db, inv), duplicate=False, agent_version=version)


def _status(db, inv) -> str:
    c = connect(db)
    try:
        return c.execute("SELECT status FROM investigations WHERE investigation_id=?", (inv,)).fetchone()["status"]
    finally:
        c.close()


def submit_review(investigation_id: str, action: str, outcome: str, justification: str, analyst: str,
                  db: Optional[str] = None) -> dict:
    """The ONLY path to finalize. Validates in the backend, then resumes the checkpointed graph."""
    from data.database import db_path
    db = str(db or db_path())
    if action not in ACTIONS:
        raise ValueError("invalid action")
    if outcome not in OUTCOMES:
        raise ValueError("invalid fraud outcome")
    if not (justification or "").strip():
        raise ValueError("justification is required")
    c = connect(db)
    try:
        r = c.execute("SELECT status FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
        if r is None:
            raise ValueError("unknown investigation")
        if r["status"] != "AWAITING_REVIEW":
            raise ValueError(f"investigation is {r['status']}; review not possible (duplicate or not ready)")
    finally:
        c.close()
    try:
        out = get_graph(db).invoke(Command(resume=dict(action=action, outcome=outcome, justification=justification, analyst=analyst)),
                                   {"configurable": {"thread_id": investigation_id}})
    except sqlite3.IntegrityError:                     # concurrent double submit: UNIQUE(investigation_id) held
        raise ValueError("a decision was already recorded for this investigation (duplicate submission)")
    return out.get("result", {})


def get_investigation(investigation_id: str, db: Optional[str] = None) -> dict:
    from data.database import db_path
    c = connect(str(db or db_path()))
    try:
        r = c.execute("SELECT * FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
        return dict(r) if r else {}
    finally:
        c.close()


def reap_stale(db: Optional[str] = None, grace_s: int = 120) -> int:
    """Mark RUNNING investigations that have no live in-process run (e.g. after a restart) as FAILED."""
    from data.database import db_path
    c = connect(str(db or db_path()))
    n = 0
    try:
        cutoff = datetime.fromtimestamp(time.time() - grace_s, timezone.utc).isoformat(timespec="seconds")
        for r in c.execute("SELECT investigation_id, alert_id, agent_version FROM investigations WHERE status='RUNNING' AND created_at < ?", (cutoff,)).fetchall():
            if r["investigation_id"] in _RUNS:
                continue
            with transaction(c):
                c.execute("UPDATE investigations SET status='FAILED' WHERE investigation_id=?", (r["investigation_id"],))
                c.execute("UPDATE alerts SET investigation_status='FAILED' WHERE alert_id=?", (r["alert_id"],))
                audit(c, "INVESTIGATION_FAILED", r["investigation_id"], r["agent_version"], dict(reason="stale RUNNING without live run (restart?)"))
            n += 1
    finally:
        c.close()
    return n
