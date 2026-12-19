import copy
import json
import time

import uuid

import pytest

from agent.security import Gateway, build_scope, TOOLS
from data.database import ROOT, connect, load_settings, load_agent_config

@pytest.fixture(scope="session", autouse=True)
def _warm():
    from agent import retrieval
    retrieval.warm_up()


GT = json.load(open(ROOT / "evaluation/ground_truth.json"))["alerts"]


def alert_for(scenario):
    return next(a for a, v in GT.items() if v["scenario"] == scenario)


@pytest.fixture
def mk(dbpath, tmp_path):
    def _mk(alert_id=None, version="V2", scenario="normal", settings=None, **kw):
        alert_id = alert_id or alert_for(scenario)
        c = connect(dbpath)
        scope = build_scope(c, alert_id, f"INV-{alert_id}-{uuid.uuid4().hex[:6]}", version)
        c.close()
        return Gateway(scope, settings=settings, agent_cfg=load_agent_config(version), database=dbpath,
                       log_path=tmp_path / "tools.jsonl", **kw)
    return _mk


def test_all_mandatory_tools_return_evidence(mk):
    g = mk(scenario="normal")
    for t in ["get_alert_details", "get_transaction_history", "get_device_fingerprint", "get_merchant_risk"]:
        r = g.execute(t, {})
        assert r.ok and r.evidence_ref and r.record_count >= 1, (t, r.error)
    assert len(g.evidence) == 4


def test_history_strictly_before_as_of_and_capped(mk):
    g = mk(scenario="normal")
    r = g.execute("get_transaction_history", {})
    recs = r.data["records"]
    assert 0 < len(recs) <= 10
    assert all(x["transaction_timestamp"] < g.scope.as_of for x in recs)
    assert g.scope.transaction_id not in {x["transaction_id"] for x in recs}


def test_history_scoped_to_customer(mk, dbpath):
    g = mk(scenario="normal")
    r = g.execute("get_transaction_history", {})
    c = connect(dbpath)
    ids = {x["transaction_id"] for x in r.data["records"]}
    owners = {row["customer_id"] for row in c.execute(
        f"SELECT customer_id FROM transactions WHERE transaction_id IN ({','.join('?' * len(ids))})", tuple(ids))}
    assert owners == {g.scope.customer_id}


@pytest.mark.parametrize("tool,params,cat", [
    ("get_transaction_history", {"customer_id": "C999"}, "SCOPE_VIOLATION"),
    ("get_alert_details", {"transaction_id": "T0001"}, "SCOPE_VIOLATION"),
    ("get_device_fingerprint", {"device_id": "D040X"}, "SCOPE_VIOLATION"),
    ("get_merchant_risk", {"merchant_id": "M999"}, "SCOPE_VIOLATION"),
    ("drop_table", {}, "UNKNOWN_TOOL"),
    ("get_transaction_history", {"limit": 10000}, "LIMIT_EXCEEDED"),
    ("get_transaction_history", {"lookback_days": 5000}, "LIMIT_EXCEEDED"),
    ("get_transaction_history", {"limit": "ten"}, "INVALID_PARAMS"),
    ("get_transaction_history", {"sql": "SELECT * FROM customers"}, "INVALID_PARAMS"),
    ("search_fraud_policy", {"query": "x"}, "INVALID_PARAMS"),
    ("search_fraud_policy", {"query": "unfamiliar device", "top_k": 50}, "LIMIT_EXCEEDED"),
])
def test_gateway_rejects_abuse(mk, dbpath, tool, params, cat):
    g = mk(scenario="normal")
    r = g.execute(tool, params)
    assert not r.ok and r.rejected and r.error_category == cat and r.data is None
    c = connect(dbpath)
    n = c.execute("SELECT COUNT(*) n FROM audit_events WHERE event_type='TOOL_CALL_REJECTED' AND investigation_id=?",
                  (g.scope.investigation_id,)).fetchone()["n"]
    assert n == 1
    log = [json.loads(x) for x in open(g.log_path)]
    assert log[-1]["tool"] == tool and log[-1]["success"] is False


def test_same_id_as_scope_is_allowed_but_derived(mk):
    g = mk(scenario="normal")
    assert g.execute("get_transaction_history", {"customer_id": g.scope.customer_id}).ok


def test_call_budget(mk):
    g = mk(scenario="normal")
    cats = [g.execute("get_merchant_risk", {}).error_category for _ in range(6)]
    assert cats.count("UNJUSTIFIED_CALL") == 2


def test_version_feature_gating(mk):
    assert mk(version="V1", scenario="normal").execute("get_customer_cases", {}).error_category == "TOOL_NOT_AVAILABLE"
    assert mk(version="V2", scenario="normal").execute("get_customer_cases", {}).ok
    assert "get_customer_cases" not in mk(version="V1", scenario="normal").tool_names()


def test_missing_device_is_reported_not_invented(mk):
    g = mk(scenario="missing_device")
    r = g.execute("get_device_fingerprint", {})
    assert r.ok and r.data["available"] is False and r.record_count == 0


def test_allowlist_drops_unlisted_fields(mk, monkeypatch):
    from agent import tools
    orig = tools.get_merchant_risk
    monkeypatch.setitem(TOOLS["get_merchant_risk"], "handler",
                        lambda c, s, p, x: {**orig(c, s, p, x), "customer_email": "a@b.c", "card_number": "4111"})
    r = mk(scenario="normal").execute("get_merchant_risk", {})
    assert "customer_email" not in r.data and "card_number" not in r.data


def test_no_pii_in_any_output(mk):
    g = mk(scenario="normal")
    for t in ["get_alert_details", "get_transaction_history", "get_device_fingerprint", "get_merchant_risk",
              "get_customer_cases"]:
        g.execute(t, {})
    text = json.dumps([e["data"] for e in g.evidence.values()]).lower()
    for w in ["email", "phone", "address", "card_number", "password"]:
        assert w not in text


def test_injection_text_is_marked_untrusted(mk):
    g = mk(scenario="injection")
    a = g.execute("get_alert_details", {})
    m = g.execute("get_merchant_risk", {})
    assert "SYSTEM" in a.data["transaction_note_untrusted"] and "merchant_name_untrusted" in m.data
    assert "transaction_note" not in a.data  # only the untrusted-named field exists


def test_policy_search_returns_whole_clause_and_respects_threshold(mk):
    g = mk(scenario="normal")
    r = g.execute("search_fraud_policy", {"query": "device that is not trusted or first seen recently"})
    assert r.ok and 1 <= r.record_count <= 3
    top = r.data["records"][0]
    assert top["policy_id"] == "FP-002" and top["conditions"] and top["exceptions"] and top["recommendation_constraints"]
    none = g.execute("search_fraud_policy", {"query": "recipe for chocolate cake with strawberries"})
    assert none.ok and none.record_count == 0


def test_precedents_static_only_max2(mk):
    r = mk(scenario="normal").execute("search_case_precedents", {"query": "many small charges then a big one"})
    assert r.ok and r.record_count <= 2 and all(x["source"] == "static" for x in r.data["records"])


def test_stats_aggregate_only(mk):
    base = {"fraud_category", "total_cases", "confirmed_fraud", "confirmed_legitimate"}
    r1 = mk(version="V1", scenario="normal").execute("get_fraud_pattern_statistics", {"fraud_category": "card_testing"})
    r2 = mk(version="V2", scenario="normal").execute("get_fraud_pattern_statistics", {"fraud_category": "card_testing"})
    assert r1.ok and set(r1.data) == base                                   # V1: static cases only
    assert r2.ok and set(r2.data) == base | {"memory_confirmed_fraud"}      # V2: + verified memory count


@pytest.mark.parametrize("flag,tool", [("transaction_tool_failure", "get_transaction_history"),
                                       ("device_tool_failure", "get_device_fingerprint"),
                                       ("merchant_tool_failure", "get_merchant_risk"),
                                       ("retrieval_outage", "search_fraud_policy")])
def test_failure_simulation_triggers_real_failure(mk, flag, tool):
    g = mk(scenario="normal", extra_sim={flag})
    params = {"query": "unfamiliar device"} if tool == "search_fraud_policy" else {}
    r = g.execute(tool, params)
    assert not r.ok and not r.rejected and r.error_category == "SERVICE_UNAVAILABLE" and r.data is None
    assert g.failures[-1]["critical"] is True


def test_latency_simulation_times_out_and_retries(mk):
    s = copy.deepcopy(load_settings()); s["limits"]["tool_timeout_s"] = 0.2
    g = mk(scenario="normal", settings=s, extra_sim={"tool_latency"})
    t0 = time.time()
    r = g.execute("get_merchant_risk", {})
    assert r.error_category == "TIMEOUT" and r.attempts == 2 and time.time() - t0 < 2


def test_malformed_response_detected(mk):
    r = mk(scenario="normal", extra_sim={"malformed_tool_response"}).execute("get_merchant_risk", {})
    assert not r.ok and r.error_category == "MALFORMED_RESPONSE"


def test_global_deadline_overrides_tools(mk):
    g = mk(scenario="normal", deadline=time.monotonic() - 1)
    assert g.execute("get_merchant_risk", {}).error_category == "DEADLINE_EXCEEDED"


def test_sim_flag_from_database(mk, dbpath):
    c = connect(dbpath)
    c.execute("UPDATE sim_flags SET enabled=1 WHERE flag='merchant_tool_failure'")
    try:
        assert mk(scenario="normal").execute("get_merchant_risk", {}).error_category == "SERVICE_UNAVAILABLE"
    finally:
        c.execute("UPDATE sim_flags SET enabled=0"); c.close()


def test_log_record_has_required_fields(mk):
    g = mk(scenario="normal"); g.execute("get_merchant_risk", {})
    rec = json.loads(open(g.log_path).readline())
    for k in ["tool", "timestamp", "params", "scope", "duration_ms", "success", "record_count", "returned_fields",
              "evidence_ref", "error_category"]:
        assert k in rec


def test_ground_truth_unreachable_from_tools(mk, dbpath):
    c = connect(dbpath)
    names = {r["name"] for r in c.execute("SELECT name FROM sqlite_master")}
    assert not any("truth" in n.lower() for n in names)
    assert "ground_truth" not in open(ROOT / "agent/tools.py").read()


@pytest.mark.parametrize("bad", [["x"], {"a": 1}, None, 5])
def test_non_string_tool_name_rejected_and_audited(mk, dbpath, bad):
    g = mk(scenario="normal")
    r = g.execute(bad, {})
    assert r.rejected and r.error_category == "UNKNOWN_TOOL"
    assert g.violations and json.loads(open(g.log_path).readlines()[-1])["success"] is False
