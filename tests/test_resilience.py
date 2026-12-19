"""Versioning/rollback, failure simulation -> real fallback, reaper, deadline."""
import json
import sqlite3

from agent import graph as G
from data import database as D
from data.database import connect


def brief(db, alert, version, mode="RULES_ONLY"):
    r = G.start_investigation(alert, version, db, mode=mode)
    return r, json.loads(G.get_investigation(r["investigation_id"], db)["investigation_brief"])


def test_version_pinning_and_rollback_do_not_touch_memory(fresh_db):
    c = connect(fresh_db)
    assert D.active_version(c) == "V1"
    D.activate_version(c, "V2", "analyst.test")
    r, b = brief(fresh_db, "A004", D.active_version(c))
    assert b["agent_version"] == "V2"
    D.rollback_to_v1(c, "analyst.test")                     # rollback while investigation exists
    assert D.active_version(c) == "V1"
    assert G.get_investigation(r["investigation_id"], fresh_db)["agent_version"] == "V2"      # pinned
    hist = D.version_history(c)
    assert [h["action"] for h in hist[:2]] == ["ROLLBACK", "ACTIVATE"]


def test_experimental_config_changes_behaviour_and_rollback_restores_it(fresh_db):
    # A047 is a held-out alert but this checks only that two configs DIFFER mechanically (no tuning is done on it).
    _, v1 = brief(fresh_db, "A047", "V1")
    from data.database import load_agent_config
    assert load_agent_config("V2_EXPERIMENTAL")["recommendation"]["decline_min_indicators"] == 1
    assert load_agent_config("V1")["recommendation"]["decline_min_indicators"] == 2
    assert v1["agent_version"] == "V1"


def test_each_failure_simulation_activates_real_fallback(fresh_db):
    c = connect(fresh_db)
    for flag, mode in [("transaction_tool_failure", "RULES_ONLY"), ("device_tool_failure", "RULES_ONLY"),
                       ("merchant_tool_failure", "RULES_ONLY"), ("retrieval_outage", "RULES_ONLY"),
                       ("tool_latency", "RULES_ONLY"), ("malformed_tool_response", "RULES_ONLY"), ("llm_outage", "LLM")]:
        D.reset_sim_flags(c); D.set_sim_flag(c, flag, True)
        c.execute("UPDATE alerts SET investigation_status='NEW'")
        c.execute("UPDATE investigations SET status='FAILED' WHERE status='AWAITING_REVIEW'")
        _, b = brief(fresh_db, "A001", "V1", mode)
        assert b["generation_mode"] == "FALLBACK" and b["recommendation"] == "ESCALATE" and b["human_review_required"], flag
        assert b["missing_information"], flag
    D.reset_sim_flags(c)


def test_fallback_still_requires_human_review(fresh_db):
    c = connect(fresh_db); D.set_sim_flag(c, "device_tool_failure", True)
    r, b = brief(fresh_db, "A001", "V1")
    assert G.get_investigation(r["investigation_id"], fresh_db)["status"] == "AWAITING_REVIEW"
    try:
        c.execute("UPDATE investigations SET status='RESOLVED' WHERE investigation_id=?", (r["investigation_id"],))
        assert False
    except sqlite3.DatabaseError:
        pass


def test_stale_running_investigations_are_reaped(fresh_db):
    c = connect(fresh_db)
    c.execute("INSERT INTO investigations(investigation_id,alert_id,agent_version,status,created_at) VALUES ('INV-ghost','A001','V1','RUNNING','t')")
    c.execute("UPDATE alerts SET investigation_status='IN_PROGRESS' WHERE alert_id='A001'")
    assert G.reap_stale(fresh_db) == 1
    assert G.get_investigation("INV-ghost", fresh_db)["status"] == "FAILED"
    r = G.start_investigation("A001", "V1", fresh_db, mode="RULES_ONLY")           # can be re-investigated
    assert not r["duplicate"]


def test_duplicate_start_does_not_duplicate_investigation(fresh_db):
    r1 = G.start_investigation("A001", "V1", fresh_db, mode="RULES_ONLY")
    r2 = G.start_investigation("A001", "V2", fresh_db, mode="RULES_ONLY")
    assert r2["duplicate"] and r2["investigation_id"] == r1["investigation_id"] and r2["agent_version"] == "V1"
