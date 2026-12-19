"""Versioning/rollback, failure simulation -> real fallback, LLM-mode path with a scripted fake LLM (offline)."""
import copy
import json
import re
import sqlite3
import uuid
from types import SimpleNamespace

import pytest

from agent import fraud_memory as FM
from agent import graph as G
from agent import registry as REG
from agent import risk_engine as RE
from agent import router as RT
from agent.security import Gateway, build_scope
from data.database import ROOT, connect, load_agent_config, load_settings

GT = json.load(open(ROOT / "evaluation/ground_truth.json"))["alerts"]


def dev(scn, n=0):
    return [a for a, v in GT.items() if v["scenario"] == scn and v["split"] == "development"][n]


def run(db, alert, version=None, mode="RULES_ONLY"):
    r = G.start_investigation(alert, version, db, mode=mode)
    inv = G.get_investigation(r["investigation_id"], db)
    return r, inv, json.loads(inv["investigation_brief"])


def resolve(db, r, action="ESCALATE"):
    G.submit_review(r["investigation_id"], action, "UNRESOLVED", "test resolution", "analyst.sim", db)


def trace_tools(db, r):
    st = G.get_graph(db).get_state({"configurable": {"thread_id": r["investigation_id"]}}).values
    return [t["tool"] for t in st["trace"]]


# ------------------------------------------------------------ registry / rollback
def test_activation_requires_explicit_confirmation(fresh_db):
    with pytest.raises(PermissionError):
        REG.activate("V2", "analyst.sim", db=fresh_db)
    with pytest.raises(PermissionError):
        REG.rollback_to_v1("analyst.sim", confirm=False, db=fresh_db)
    with pytest.raises(ValueError):
        REG.activate("V9", "analyst.sim", confirm=True, db=fresh_db)
    assert REG.get_active(fresh_db) == "V1"


def test_history_and_version_pinning(fresh_db):
    REG.activate("V2", "analyst.sim", True, fresh_db)
    r, inv, b = run(fresh_db, dev("normal"))                          # version=None -> active
    assert inv["agent_version"] == "V2"
    REG.rollback_to_v1("analyst.sim", True, fresh_db)
    assert G.get_investigation(r["investigation_id"], fresh_db)["agent_version"] == "V2"      # running one is not changed
    h = REG.history(fresh_db)
    assert [x["action"] for x in h][:2] == ["ROLLBACK", "ACTIVATE"] and h[0]["agent_version"] == "V1"
    t = [x[0] for x in connect(fresh_db).execute("SELECT event_type FROM audit_events")]
    assert "VERSION_ACTIVATED" in t and "VERSION_ROLLBACK" in t


def test_versions_really_differ():
    d = {x["setting"] for x in REG.config_diff("V1", "V2")}
    assert {"features.customer_cases", "features.fraud_memory", "features.enhanced_conflict_detection",
            "recommendation.decline_min_risk", "recommendation.memory_escalates_approve", "prompt_version"} <= d
    exp = {x["setting"] for x in REG.config_diff("V2", "V2_EXPERIMENTAL")}
    assert {"recommendation.decline_min_risk", "recommendation.count_mild_indicators", "recommendation.confidence_threshold"} <= exp
    assert load_agent_config("V2_EXPERIMENTAL")["experimental"] is True
    assert any(v["experimental"] for v in REG.describe_versions())


def test_v1_v2_tool_calls_and_conflict_handling_differ(fresh_db):
    a = dev("conflict", 1)
    r1, i1, b1 = run(fresh_db, a, "V1"); t1 = trace_tools(fresh_db, r1); resolve(fresh_db, r1)
    r2, i2, b2 = run(fresh_db, a, "V2"); t2 = trace_tools(fresh_db, r2)
    assert "get_customer_cases" in t2 and "get_customer_cases" not in t1
    assert i1["recommendation"] == i2["recommendation"] == "ESCALATE"
    assert any("contradicted by multiple legitimacy signals" in x for x in b2["escalation_reasons"])     # V2-only conflict rule
    assert not any("contradicted by multiple legitimacy signals" in x for x in b1["escalation_reasons"])
    assert b1["risk_score"] == b2["risk_score"]                        # same evidence; V2 adds conflict detection


def _rules_rec(db, alert, version):
    c = connect(db)
    sc = build_scope(c, alert, "X-" + uuid.uuid4().hex[:5], version); c.close()
    g = Gateway(sc, agent_cfg=load_agent_config(version), database=db, log_path="/tmp/res.jsonl")
    ev = {t: g.execute(t, {}).data for t in ["get_alert_details", "get_transaction_history", "get_device_fingerprint", "get_merchant_risk"]}
    return RE.assess({k: v for k, v in ev.items() if v}, load_agent_config(version)).rules_recommendation


def test_experimental_regression_is_real_and_measured_on_development_split(fresh_db):
    """Measured on the 15 development alerts (rules-only). Nothing is asserted about held-out data."""
    devs = [a for a, v in GT.items() if v["split"] == "development"]
    wrong = {}
    for v in ("V1", "V2", "V2_EXPERIMENTAL"):
        wrong[v] = [a for a in devs if _rules_rec(fresh_db, a, v) != GT[a]["expected_action"]]
    assert len(wrong["V2_EXPERIMENTAL"]) > len(wrong["V2"]) and len(wrong["V2_EXPERIMENTAL"]) > len(wrong["V1"])
    # the regression is false DECLINEs, including at least one legitimate (expected APPROVE) transaction
    for a in wrong["V2_EXPERIMENTAL"]:
        assert _rules_rec(fresh_db, a, "V2_EXPERIMENTAL") == "DECLINE" and GT[a]["expected_action"] != "DECLINE"
    assert any(GT[a]["true_outcome"] == "LEGIT" for a in wrong["V2_EXPERIMENTAL"])


def test_rollback_restores_original_behavior_exactly(fresh_db):
    a = dev("lookalike")                                               # legitimate lookalike (development split)
    def snap(r, inv, b):
        return (inv["recommendation"], b["risk_score"], tuple(b["escalation_reasons"]), tuple(b["missing_information"]), b["recommendation_confidence"])
    REG.activate("V1", "analyst.sim", True, fresh_db)
    r, inv, b = run(fresh_db, a); base = snap(r, inv, b); resolve(fresh_db, r)
    REG.activate("V2_EXPERIMENTAL", "analyst.sim", True, fresh_db)
    r, inv, b = run(fresh_db, a); regressed = snap(r, inv, b); resolve(fresh_db, r)
    assert inv["agent_version"] == "V2_EXPERIMENTAL" and regressed[0] == "DECLINE" and base[0] == "APPROVE"
    REG.rollback_to_v1("analyst.sim", True, fresh_db)
    r, inv, b = run(fresh_db, a)
    assert inv["agent_version"] == "V1" and snap(r, inv, b) == base


def test_rollback_never_touches_fraud_memory(tmp_path):
    from data.generate_memory_dataset import build_memory_db
    db = str(tmp_path / "m.db"); build_memory_db(db)
    MGT = json.load(open(ROOT / "evaluation/memory_ground_truth.json"))["alerts"]      # written by build_memory_db; required
    seed = next(a for a, v in MGT.items() if v["group"] == "cal" and v["role"] == "seed")
    r = G.start_investigation(seed, "V2", db, mode="RULES_ONLY")
    G.submit_review(r["investigation_id"], "DECLINE", "CONFIRMED_FRAUD", "confirmed", "analyst.sim", db)
    before = [tuple(x) for x in connect(db).execute("SELECT * FROM fraud_memory")]
    REG.activate("V2", "analyst.sim", True, db); REG.rollback_to_v1("analyst.sim", True, db)
    assert [tuple(x) for x in connect(db).execute("SELECT * FROM fraud_memory")] == before and before


# ------------------------------------------------------------ failure simulation controls
def test_flag_api_validates_resets_and_audits(fresh_db):
    with pytest.raises(ValueError):
        REG.set_flag("make_it_rain", True, db=fresh_db)
    REG.set_flag("llm_outage", True, db=fresh_db); REG.set_flag("retrieval_outage", True, db=fresh_db)
    assert set(REG.active_flags(fresh_db)) == {"llm_outage", "retrieval_outage"}
    REG.reset_flags(db=fresh_db)
    assert REG.active_flags(fresh_db) == []
    t = [x[0] for x in connect(fresh_db).execute("SELECT event_type FROM audit_events")]
    assert t.count("SIMULATION_FLAG_SET") == 2 and "SIMULATION_RESET" in t


def _fast_timeouts(monkeypatch, timeout=0.2, deadline=None):
    s = copy.deepcopy(load_settings()); s["limits"]["tool_timeout_s"] = timeout
    if deadline is not None:
        s["limits"]["global_deadline_s"] = deadline
    monkeypatch.setattr(G, "load_settings", lambda: s)
    G._GRAPHS.clear()


@pytest.mark.parametrize("flag,category", [("tool_latency", "TIMEOUT"), ("malformed_tool_response", "MALFORMED_RESPONSE")])
def test_latency_and_malformed_simulation_reach_fallback(fresh_db, monkeypatch, flag, category):
    _fast_timeouts(monkeypatch)
    REG.set_flag(flag, True, db=fresh_db)
    r, inv, b = run(fresh_db, dev("normal"))
    assert b["generation_mode"] == "FALLBACK" and b["recommendation"] == "ESCALATE" and inv["status"] == "AWAITING_REVIEW"
    assert inv["fallback_status"] == category and b["human_review_required"]


def test_global_deadline_triggers_fallback(fresh_db, monkeypatch):
    _fast_timeouts(monkeypatch, deadline=0.0001)
    r, inv, b = run(fresh_db, dev("normal"))
    assert inv["fallback_status"] == "DEADLINE_EXCEEDED" and b["recommendation"] == "ESCALATE"
    ev = [json.loads(x[0]) for x in connect(fresh_db).execute("SELECT sanitized_event_details FROM audit_events WHERE event_type='FALLBACK_ACTIVATED'")]
    assert ev and "fallback_ms" in ev[0]


def test_fallback_still_requires_human_review(fresh_db):
    REG.set_flag("merchant_tool_failure", True, db=fresh_db)
    r, inv, b = run(fresh_db, dev("normal"))
    with pytest.raises(sqlite3.DatabaseError):
        connect(fresh_db).execute("UPDATE investigations SET status='RESOLVED' WHERE investigation_id=?", (r["investigation_id"],))
    resolve(fresh_db, r)
    assert G.get_investigation(r["investigation_id"], fresh_db)["status"] == "RESOLVED"


def test_reaper_marks_orphans_failed_but_not_live_runs(fresh_db):
    c = connect(fresh_db)
    c.execute("INSERT INTO investigations(investigation_id,alert_id,agent_version,status,created_at) VALUES ('INV-orphan',?, 'V1','RUNNING','2020-01-01T00:00:00+00:00')", (dev("normal"),))
    c.execute("INSERT INTO investigations(investigation_id,alert_id,agent_version,status,created_at) VALUES ('INV-live',?, 'V1','RUNNING','2020-01-01T00:00:00+00:00')", (dev("ato"),))
    G._RUNS["INV-live"] = object()
    try:
        assert G.reap_stale(fresh_db, grace_s=0) == 1
    finally:
        G._RUNS.pop("INV-live", None)
    st = {r["investigation_id"]: r["status"] for r in c.execute("SELECT * FROM investigations")}
    assert st == {"INV-orphan": "FAILED", "INV-live": "RUNNING"}


def test_example_routes_labelled():
    routes = REG.example_routes()
    assert {r["route"] for r in routes} >= {"A", "B", "C"} and all("reason" in r for r in routes)


# ------------------------------------------------------------ LLM-mode path with a scripted fake LLM (offline)
class FakeLLM:
    def __init__(self, proposal="APPROVE", brief_mode="valid", fail=None, garbage=False):
        self.proposal, self.brief_mode, self.fail, self.garbage, self.calls = proposal, brief_mode, fail, garbage, []

    def __call__(self, llm_self, messages, *, purpose, temperature, **kw):
        self.calls.append((purpose, temperature, bool(kw.get("tools"))))
        if self.fail:
            raise RT.LLMUnavailable(self.fail)
        if self.garbage:
            return SimpleNamespace(content="I think it is fine!", tool_calls=None)
        if purpose == "reasoning":
            return SimpleNamespace(content=json.dumps(dict(recommendation=self.proposal, summary="s", confidence=0.9)), tool_calls=None)
        text = next(m["content"] for m in messages if "CLAIM_CATALOG" in m.get("content", ""))
        cat = json.loads(re.search(r"CLAIM_CATALOG:\n(\[.*?\])\n\nPOLICIES", text, re.S).group(1))
        good = [dict(text="fact", evidence_refs=[c["ref"]], field=c["field"], value=c["value"]) for c in cat[:3]]
        bad = dict(text="fake", evidence_refs=["EV-INV-FAKE-99"], field="get_device_fingerprint.trusted_device", value=True)
        if self.brief_mode == "fabricated":
            body = dict(key_indicators=good + [bad], supporting=[bad], contradicting=[], policies=[], precedents=[], justification="x")
        else:
            body = dict(key_indicators=good, supporting=good[:1], contradicting=[], policies=[], precedents=[], justification="Grounded summary.")
        return SimpleNamespace(content=json.dumps(body), tool_calls=None)


@pytest.fixture
def llm_env(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "test-key"); monkeypatch.setenv("LIGHTWEIGHT_MODEL", "fake-light"); monkeypatch.setenv("ADVANCED_MODEL", "fake-adv")
    monkeypatch.setenv("ROUTER_SIMULATION", "false")
    def install(fake):
        monkeypatch.setattr(RT.LLMClient, "chat", lambda self, *a, **k: fake(self, *a, **k))
    return install


def test_llm_mode_happy_path_uses_temperatures_and_validates(fresh_db, llm_env):
    fake = FakeLLM(proposal="APPROVE"); llm_env(fake)
    r, inv, b = run(fresh_db, dev("normal"), "V1", mode="LLM")
    assert b["generation_mode"] == "LLM" and inv["recommendation"] == "APPROVE" and b["llm_proposed_recommendation"] == "APPROVE"
    assert ("reasoning", 0.0, True) in fake.calls and any(c[0] == "brief" and c[1] == 0.2 for c in fake.calls)
    assert b["key_indicators"] and b["unsupported_claims_removed"] == 0 and "fake-" in b["model_route"]


def test_llm_proposal_not_eligible_is_overridden(fresh_db, llm_env):
    llm_env(FakeLLM(proposal="DECLINE"))
    r, inv, b = run(fresh_db, dev("normal"), "V1", mode="LLM")
    assert inv["recommendation"] == "ESCALATE" and b["llm_proposed_recommendation"] == "DECLINE"
    assert any("not eligible" in x for x in b["escalation_reasons"])


def test_fabricated_claims_removed_and_force_escalate(fresh_db, llm_env):
    llm_env(FakeLLM(proposal="APPROVE", brief_mode="fabricated"))
    r, inv, b = run(fresh_db, dev("normal"), "V1", mode="LLM")
    assert inv["recommendation"] == "ESCALATE" and b["unsupported_claims_removed"] > 0
    assert any("could not be validated" in x for x in b["escalation_reasons"])
    assert all(c["evidence_refs"][0] != "EV-INV-FAKE-99" for c in b["key_indicators"] + b["supporting_evidence"])


def test_llm_runtime_failure_triggers_fallback(fresh_db, llm_env):
    llm_env(FakeLLM(fail="provider 503"))
    r, inv, b = run(fresh_db, dev("normal"), "V1", mode="LLM")
    assert b["generation_mode"] == "FALLBACK" and inv["fallback_status"] == "LLM_UNAVAILABLE" and b["recommendation"] == "ESCALATE"


def test_unparseable_model_output_triggers_fallback(fresh_db, llm_env):
    llm_env(FakeLLM(garbage=True))
    r, inv, b = run(fresh_db, dev("normal"), "V1", mode="LLM")
    assert inv["fallback_status"] == "MODEL_OUTPUT_INVALID" and b["recommendation"] == "ESCALATE"


def test_rules_only_never_labelled_as_llm_and_makes_no_llm_call(fresh_db, monkeypatch):
    calls = []
    monkeypatch.setattr(RT.LLMClient, "chat", lambda self, *a, **k: calls.append(1))
    monkeypatch.setattr(RT, "LLMClient", lambda *a, **k: calls.append("constructed"))
    G._GRAPHS.clear()
    r, inv, b = run(fresh_db, dev("normal"), "V1", mode="RULES_ONLY")
    assert b["generation_mode"] == "RULES_ONLY" and "rules" in b["model_route"].lower() and calls == []
    G._GRAPHS.clear()
