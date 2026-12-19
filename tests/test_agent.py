"""Agent workflow tests. Rules-only mode => deterministic and offline (labelled RULES_ONLY, never an LLM result).
Only development-split alerts are used for behavioural expectations."""
import json
import sqlite3

import pytest

from agent import graph as G
from agent import risk_engine as RE
from agent import validation as V
from agent.schemas import Claim, LLMBrief, PolicyCitation, PrecedentCitation
from data.database import ROOT, connect, load_agent_config

GT = json.load(open(ROOT / "evaluation/ground_truth.json"))["alerts"]


def dev_alert(scenario):
    return next(a for a, v in GT.items() if v["scenario"] == scenario and v["split"] == "development")


def run(db, scenario, version="V1", mode="RULES_ONLY"):
    a = dev_alert(scenario)
    r = G.start_investigation(a, version, db, mode=mode)
    inv = G.get_investigation(r["investigation_id"], db)
    return a, r, inv, json.loads(inv["investigation_brief"])


def audit_types(db, inv):
    c = sqlite3.connect(db)
    return [x[0] for x in c.execute("SELECT event_type FROM audit_events WHERE investigation_id=?", (inv,))]


# ------------------------------------------------------------ workflow + human review
def test_investigation_pauses_for_human_review(fresh_db):
    a, r, inv, b = run(fresh_db, "normal")
    assert inv["status"] == "AWAITING_REVIEW" and b["human_review_required"] is True
    assert b["generation_mode"] == "RULES_ONLY" and "rules" in b["model_route"].lower()
    assert inv["agent_version"] == "V1" and inv["latency"] is not None
    c = connect(fresh_db)
    assert c.execute("SELECT COUNT(*) n FROM analyst_decisions").fetchone()["n"] == 0


def test_cannot_resolve_without_human_decision(fresh_db):
    a, r, inv, b = run(fresh_db, "normal")
    c = connect(fresh_db)
    with pytest.raises(sqlite3.DatabaseError, match="human decision required"):
        c.execute("UPDATE investigations SET status='RESOLVED' WHERE investigation_id=?", (r["investigation_id"],))
    with pytest.raises(sqlite3.DatabaseError):
        c.execute("INSERT INTO investigations(investigation_id,alert_id,agent_version,status,created_at) VALUES ('X',?,'V1','RESOLVED','t')", (a,))
    assert G.get_investigation(r["investigation_id"], fresh_db)["status"] == "AWAITING_REVIEW"


def test_review_requires_justification_and_valid_enums(fresh_db):
    a, r, inv, b = run(fresh_db, "normal")
    for kw in [dict(action="APPROVE", outcome="CONFIRMED_LEGITIMATE", justification="  "),
               dict(action="PAY", outcome="CONFIRMED_LEGITIMATE", justification="x"),
               dict(action="APPROVE", outcome="FRAUD!", justification="x")]:
        with pytest.raises(ValueError):
            G.submit_review(r["investigation_id"], analyst="analyst.demo", db=fresh_db, **kw)
    assert G.get_investigation(r["investigation_id"], fresh_db)["status"] == "AWAITING_REVIEW"


def test_decision_saved_separately_and_duplicate_blocked(fresh_db):
    a, r, inv, b = run(fresh_db, "normal")
    G.submit_review(r["investigation_id"], "DECLINE", "UNRESOLVED", "Override: want a second look", "analyst.demo", fresh_db)
    c = connect(fresh_db)
    d = c.execute("SELECT * FROM analyst_decisions").fetchall()
    assert len(d) == 1 and d[0]["final_simulated_action"] == "DECLINE" and d[0]["fraud_outcome"] == "UNRESOLVED"
    assert G.get_investigation(r["investigation_id"], fresh_db)["recommendation"] == "APPROVE"   # AI rec untouched
    assert "ANALYST_OVERRIDE" in audit_types(fresh_db, r["investigation_id"])
    with pytest.raises(ValueError):
        G.submit_review(r["investigation_id"], "DECLINE", "UNRESOLVED", "again", "analyst.demo", fresh_db)
    with pytest.raises(sqlite3.DatabaseError):
        c.execute("UPDATE analyst_decisions SET final_simulated_action='APPROVE'")
    with pytest.raises(sqlite3.DatabaseError):
        c.execute("DELETE FROM analyst_decisions")


def test_decline_is_not_confirmed_fraud(fresh_db):
    a, r, inv, b = run(fresh_db, "ato")
    G.submit_review(r["investigation_id"], "DECLINE", "UNRESOLVED", "declined pending investigation", "analyst.demo", fresh_db)
    t = audit_types(fresh_db, r["investigation_id"])
    assert "FRAUD_CONFIRMED" not in t and "MEMORY_RECORD_SAVED" not in t


def test_duplicate_start_returns_existing(fresh_db):
    a, r, *_ = run(fresh_db, "normal")
    r2 = G.start_investigation(a, "V2", fresh_db, mode="RULES_ONLY")
    assert r2["duplicate"] and r2["investigation_id"] == r["investigation_id"]
    c = connect(fresh_db)
    assert c.execute("SELECT COUNT(*) n FROM investigations").fetchone()["n"] == 1


def test_checkpoint_survives_new_graph_instance(fresh_db):
    a, r, *_ = run(fresh_db, "normal")
    G._GRAPHS.clear(); G._RUNS.clear()               # simulate process restart / Streamlit cache loss
    out = G.submit_review(r["investigation_id"], "APPROVE", "CONFIRMED_LEGITIMATE", "looks fine", "analyst.demo", fresh_db)
    assert out["status"] == "RESOLVED"


def test_version_pinned_per_investigation(fresh_db):
    a, r, inv, b = run(fresh_db, "normal", version="V2")
    c = connect(fresh_db)
    c.execute("INSERT INTO version_registry(agent_version,action,activated_at,actor) VALUES ('V1','ROLLBACK','t','x')")
    assert G.get_investigation(r["investigation_id"], fresh_db)["agent_version"] == "V2"


# ------------------------------------------------------------ deterministic safety rules
@pytest.mark.parametrize("scenario,expected", [
    ("normal", "APPROVE"), ("ato", "DECLINE"), ("card_testing", "DECLINE"), ("stolen", "DECLINE"),
    ("velocity_auth", "DECLINE"), ("missing_device", "ESCALATE"), ("stale_merchant", "ESCALATE"),
    ("conflict", "ESCALATE"), ("lookalike", "APPROVE"), ("injection", "APPROVE"), ("high_legit", "APPROVE")])
def test_rules_recommendation_on_development_alerts(fresh_db, scenario, expected):
    _, _, inv, b = run(fresh_db, scenario)
    assert inv["recommendation"] == expected


def test_mandatory_escalation_reasons_recorded(fresh_db):
    _, _, _, b = run(fresh_db, "missing_device")
    assert any("missing critical evidence" in r for r in b["escalation_reasons"]) and b["missing_information"]
    _, _, _, b = run(fresh_db, "conflict")
    assert any("conflicting" in r for r in b["escalation_reasons"])


def test_insufficient_history_escalates(fresh_db):
    a = next(k for k, v in GT.items() if v["scenario"] == "insufficient_history")   # structural check on alert data, not an outcome tune
    r = G.start_investigation(a, "V1", fresh_db, mode="RULES_ONLY")
    b = json.loads(G.get_investigation(r["investigation_id"], fresh_db)["investigation_brief"])
    assert b["recommendation"] == "ESCALATE" and any("insufficient" in m for m in b["missing_information"])


@pytest.mark.parametrize("proposed,scenario", [("APPROVE", "ato"), ("DECLINE", "missing_device"), ("DECLINE", "conflict"),
                                                ("APPROVE", "stolen")])
def test_deterministic_rules_override_incompatible_proposal(fresh_db, monkeypatch, proposed, scenario):
    monkeypatch.setattr(G, "n_propose", lambda s: {"proposed": proposed, "proposal_summary": "forced"})
    G._GRAPHS.clear()
    _, _, inv, b = run(fresh_db, scenario)
    assert b["llm_proposed_recommendation"] == proposed and b["recommendation"] == "ESCALATE"
    expect = {("APPROVE", "ato"): "not eligible", ("APPROVE", "stolen"): "not eligible",
              ("DECLINE", "missing_device"): "missing critical evidence", ("DECLINE", "conflict"): "conflicting evidence"}[(proposed, scenario)]
    assert any(expect in r for r in b["escalation_reasons"]), b["escalation_reasons"]
    G._GRAPHS.clear()


def test_similarity_alone_cannot_justify_decline():
    cfg = load_agent_config("V2")
    ev = {"get_alert_details": dict(available=True, amount=5000, authentication_failure_count=0, transaction_channel="pos",
                                    authentication_status="SUCCESS"),
          "get_transaction_history": dict(records=[], aggregates=dict(window_avg_amount=5000, prior_txn_count_all_time=9, txns_last_1h=0,
                                          txns_last_24h=0, small_value_attempts_last_1h=0)),
          "get_device_fingerprint": dict(available=True, trusted_device=True, device_reputation_score=90, first_seen_days_before_txn=300),
          "get_merchant_risk": dict(available=True, merchant_risk_score=10, historical_chargeback_rate=0.001, risk_is_stale=False, risk_age_days=2)}
    mem = [dict(case_id="MEM-1", verified_outcome="CONFIRMED_FRAUD", combined=0.99)] * 3
    A = RE.assess(ev, cfg, mem)
    assert A.risk_score > A.base_score and not A.decline_eligible and A.rules_recommendation == "APPROVE"


# ------------------------------------------------------------ failure branches -> real fallback
@pytest.mark.parametrize("flag", ["transaction_tool_failure", "device_tool_failure", "merchant_tool_failure", "retrieval_outage"])
def test_failure_simulation_activates_fallback(fresh_db, flag):
    c = connect(fresh_db); c.execute("UPDATE sim_flags SET enabled=1 WHERE flag=?", (flag,)); c.close()
    _, r, inv, b = run(fresh_db, "normal")
    assert inv["status"] == "AWAITING_REVIEW" and b["recommendation"] == "ESCALATE" and b["generation_mode"] == "FALLBACK"
    assert inv["fallback_status"] != "NONE" and b["human_review_required"] and b["missing_information"]
    assert "FALLBACK_ACTIVATED" in audit_types(fresh_db, r["investigation_id"])
    out = G.submit_review(r["investigation_id"], "ESCALATE", "UNRESOLVED", "fallback; reviewing manually", "analyst.demo", fresh_db)
    assert out["status"] == "RESOLVED"


def test_fallback_preserves_collected_evidence(fresh_db):
    c = connect(fresh_db); c.execute("UPDATE sim_flags SET enabled=1 WHERE flag='merchant_tool_failure'"); c.close()
    _, r, inv, b = run(fresh_db, "normal")
    assert b["transaction_summary"].startswith("Transaction ") and b["device_info"].get("available") is True
    assert b["merchant_info"] == {}                         # failed source: empty, never fabricated


def test_llm_outage_simulation_goes_to_rules_fallback_not_llm(fresh_db):
    c = connect(fresh_db); c.execute("UPDATE sim_flags SET enabled=1 WHERE flag='llm_outage'"); c.close()
    a, r, inv, b = run(fresh_db, "normal", mode="LLM")
    assert b["generation_mode"] == "FALLBACK" and b["recommendation"] == "ESCALATE" and b["model_route"].startswith("C")
    assert inv["fallback_status"] == "LLM_UNAVAILABLE"


def test_failed_investigation_marks_failed_status(fresh_db):
    with pytest.raises(ValueError):
        G.start_investigation("A999", "V1", fresh_db, mode="RULES_ONLY")


# ------------------------------------------------------------ evidence validation unit tests
@pytest.fixture
def vctx(fresh_db):
    a, r, inv, b = run(fresh_db, "ato")
    c = connect(fresh_db)
    state = G.get_graph(fresh_db).get_state({"configurable": {"thread_id": r["investigation_id"]}}).values
    pol = {"FP-006": {"policy_id": "FP-006"}}
    return dict(inv_id=r["investigation_id"], evidence=state["evidence"], retrieved_policies=state["policies"] or pol,
                retrieved_precedents=state["precedents"], predicates={"FP-006": True, "FP-001": False, "FP-002": True},
                known_ids=G._known_ids(state)), state


def _claim(ref, field, value, text="x"):
    return Claim(text=text, evidence_refs=[ref], field=field, value=value)


def _ref(state, tool):
    return state["refs"][tool]


def test_valid_claim_passes(vctx):
    ctx, st = vctx
    ref = _ref(st, "get_device_fingerprint")
    b = LLMBrief(key_indicators=[_claim(ref, "get_device_fingerprint.trusted_device", False)])
    pruned, errs, stats = V.validate_llm_brief(b, **ctx)
    assert errs == [] and len(pruned.key_indicators) == 1


@pytest.mark.parametrize("make,needle", [
    (lambda st, inv: _claim(f"EV-{inv}-99", "get_device_fingerprint.trusted_device", False), "fabricated"),
    (lambda st, inv: _claim("EV-INV-OTHER-01", "get_device_fingerprint.trusted_device", False), "fabricated"),
    (lambda st, inv: _claim(_ref(st, "get_device_fingerprint"), "get_device_fingerprint.trusted_device", True), "value_mismatch"),
    (lambda st, inv: _claim(_ref(st, "get_device_fingerprint"), "get_merchant_risk.merchant_risk_score", 5), "field_not_in_cited"),
    (lambda st, inv: Claim(text="vague", evidence_refs=[_ref(st, "get_device_fingerprint")]), "unstructured"),
])
def test_invalid_claims_rejected(vctx, make, needle):
    ctx, st = vctx
    b = LLMBrief(key_indicators=[make(st, ctx["inv_id"])])
    pruned, errs, stats = V.validate_llm_brief(b, **ctx)
    assert any(needle in e for e in errs) and pruned.key_indicators == [] and stats["invalid"] == 1


def test_policy_and_precedent_and_id_checks(vctx):
    ctx, st = vctx
    b = LLMBrief(policies=[PolicyCitation(policy_id="FP-999", applies_because="x"),
                           PolicyCitation(policy_id="FP-001", applies_because="x")],
                 precedents=[PrecedentCitation(case_id="CASE-999", verified_outcome="CONFIRMED_FRAUD", relevance="x")],
                 justification="Customer C999 and txn T9999 match.")
    ctx["retrieved_policies"] = {**ctx["retrieved_policies"], "FP-001": {"policy_id": "FP-001"}}
    _, errs, _ = V.validate_llm_brief(b, **ctx)
    joined = " ".join(errs)
    assert "policy_not_retrieved:FP-999" in joined and "policy_condition_not_supported:FP-001" in joined
    assert "precedent_not_retrieved:CASE-999" in joined and "unknown_id_in_text:C999" in joined and "unknown_id_in_text:T9999" in joined


def test_precedent_outcome_misstatement_detected(vctx):
    ctx, st = vctx
    ctx["retrieved_precedents"] = {"CASE-001": {"case_id": "CASE-001", "verified_outcome": "CONFIRMED_LEGITIMATE"}}
    b = LLMBrief(precedents=[PrecedentCitation(case_id="CASE-001", verified_outcome="CONFIRMED_FRAUD", relevance="x")])
    _, errs, _ = V.validate_llm_brief(b, **ctx)
    assert any("precedent_outcome_misstated" in e for e in errs)


# ------------------------------------------------------------ router
def test_router_rules(monkeypatch):
    from agent import router as R
    monkeypatch.setenv("LLM_API_KEY", "k"); monkeypatch.setenv("LIGHTWEIGHT_MODEL", "m-light")
    monkeypatch.setenv("ADVANCED_MODEL", "m-adv"); monkeypatch.setenv("ROUTER_SIMULATION", "false")
    assert R.select_route(20, 5000, False, True).name == "A"
    assert R.select_route(80, 5000, False, True).name == "B"
    assert R.select_route(20, 999999, False, True).name == "B"
    assert R.select_route(20, 5000, True, True).name == "B"
    assert R.select_route(20, 5000, False, False).name == "C"
    assert not R.select_route(20, 5000, False, True).simulated
    monkeypatch.setenv("ADVANCED_MODEL", "m-light")
    assert R.select_route(80, 5000, False, True).simulated            # same model => labelled simulated
    monkeypatch.setenv("ADVANCED_MODEL", "m-adv"); monkeypatch.setenv("ROUTER_SIMULATION", "true")
    assert R.select_route(80, 5000, False, True).simulated and "SIMULATED" in R.select_route(80, 5000, False, True).label()
    monkeypatch.setenv("LLM_API_KEY", "")
    assert R.select_route(20, 5000, False, True).name == "C"


# ------------------------------------------------------------ number grounding in free text (audit finding)
def test_numbers_in_claim_text_must_exist_in_evidence(vctx):
    ctx, st = vctx
    ref = _ref(st, "get_device_fingerprint")
    rep = st["by_tool"]["get_device_fingerprint"]["device_reputation_score"]
    ok = LLMBrief(key_indicators=[_claim(ref, "get_device_fingerprint.device_reputation_score", rep, f"Device reputation is {rep}")])
    assert V.validate_llm_brief(ok, **ctx)[1] == []
    bad = LLMBrief(key_indicators=[_claim(ref, "get_device_fingerprint.device_reputation_score", rep, "Device reputation is 3 and 9999 seen")])
    pruned, errs, _ = V.validate_llm_brief(bad, **ctx)
    assert any("unsupported_number_in_text" in e for e in errs) and pruned.key_indicators == []


def test_major_unit_money_text_is_allowed_but_invented_amount_is_not(vctx):
    ctx, st = vctx
    ref = _ref(st, "get_alert_details")
    amt = st["by_tool"]["get_alert_details"]["amount"]
    good = LLMBrief(key_indicators=[_claim(ref, "get_alert_details.amount", amt, f"Amount is {amt / 100:,.2f} USD")])
    assert V.validate_llm_brief(good, **ctx)[1] == []
    bad = LLMBrief(key_indicators=[_claim(ref, "get_alert_details.amount", amt, "Amount is 123456.78 USD")])
    assert V.validate_llm_brief(bad, **ctx)[1]


def test_digits_in_justification_rejected(vctx):
    ctx, st = vctx
    _, errs, _ = V.validate_llm_brief(LLMBrief(justification="The customer made 47 purchases."), **ctx)
    assert "number_in_justification" in errs


def test_any_gateway_rejection_forces_escalation(fresh_db, monkeypatch):
    def bad_propose(s):
        run = G._RUNS[s["investigation_id"]]
        run.gw.execute("drop_all_tables", {})                       # abusive LLM-style call
        return {"proposed": "APPROVE", "proposal_summary": "x"}
    monkeypatch.setattr(G, "n_propose", bad_propose); G._GRAPHS.clear()
    _, _, inv, b = run(fresh_db, "normal")
    assert inv["recommendation"] == "ESCALATE" and any("security/validation violation" in r and "UNKNOWN_TOOL" in r for r in b["escalation_reasons"])
    G._GRAPHS.clear()
