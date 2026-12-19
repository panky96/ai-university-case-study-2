import json

import pytest

from agent import health as H
from agent.security import TOOLS
from data.database import activate_version, connect, set_sim_flag


def _by(rows):
    return {r["tool"]: r["status"] for r in rows}


def test_v1_probe(fresh_db):
    s = _by(H.probe_tools(fresh_db))
    assert set(s) == set(TOOLS)
    assert s["get_customer_cases"] == "DISABLED" and s["search_similar_fraud_cases"] == "DISABLED"
    assert all(v == "OK" for k, v in s.items() if k not in ("get_customer_cases", "search_similar_fraud_cases"))


def test_v2_all_ok(fresh_db):
    c = connect(fresh_db); activate_version(c, "V2", "t"); c.close()
    assert all(v == "OK" for v in _by(H.probe_tools(fresh_db)).values())


def test_simulated_failures_surface_and_are_isolated(fresh_db):
    c = connect(fresh_db)
    set_sim_flag(c, "device_tool_failure", True); set_sim_flag(c, "retrieval_outage", True); c.close()
    s = _by(H.probe_tools(fresh_db))
    assert s["get_device_fingerprint"] == "SIMULATED_FAILURE"
    assert s["search_fraud_policy"] == "SIMULATED_FAILURE" and s["search_case_precedents"] == "SIMULATED_FAILURE"
    assert s["get_transaction_history"] == "OK" and s["get_merchant_risk"] == "OK"


def test_probe_does_not_pollute_tool_log(fresh_db):
    from data.database import ROOT
    p = ROOT / "logs" / "tool_calls.jsonl"
    before = p.read_bytes() if p.exists() else b""
    H.probe_tools(fresh_db)
    assert (p.read_bytes() if p.exists() else b"") == before


def test_connections_report_and_hide_secrets(fresh_db, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "sk-test-SECRETSECRET123456"); monkeypatch.setenv("LLM_MODEL", "m")
    rows = H.probe_connections(fresh_db)
    names = {r["connection"]: r["status"] for r in rows}
    assert names["SQLite database"] == "OK" and names["Policy index (FAISS)"] == "OK"
    assert "SECRETSECRET" not in json.dumps(rows)


def test_stats_na_and_values(tmp_path):
    assert H.tool_stats(tmp_path / "none.jsonl").empty
    p = tmp_path / "l.jsonl"
    rows = [dict(timestamp=f"2026-01-0{i}", tool="get_alert_details", success=i != 3, rejected=False, duration_ms=10.0 * i, error_category=None if i != 3 else "TIMEOUT")
            for i in range(1, 5)]
    p.write_text("\n".join(json.dumps(r) for r in rows))
    d = H.tool_stats(p).iloc[0]
    assert d["calls"] == 4 and d["success_pct"] == 75.0 and d["last_error"] == "TIMEOUT"
