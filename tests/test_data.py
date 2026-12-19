import json
from collections import Counter
from data.database import connect, ROOT


def q(conn, sql, *a):
    return conn.execute(sql, a).fetchall()


def test_counts(dbpath):
    c = connect(dbpath)
    for table, n in [("customers", 30), ("transactions", 300), ("devices", 40), ("merchants", 15),
                     ("cases", 30), ("alerts", 60)]:
        assert q(c, f"SELECT COUNT(*) n FROM {table}")[0]["n"] == n, table
    assert len(json.load(open(ROOT / "data/policies.json"))) == 10


def test_foreign_keys_and_money(dbpath):
    c = connect(dbpath)
    assert q(c, "PRAGMA foreign_key_check") == []
    assert q(c, "SELECT typeof(amount) t FROM transactions GROUP BY t")[0]["t"] == "integer"


def test_ground_truth_split_and_separation():
    gt = json.load(open(ROOT / "evaluation/ground_truth.json"))["alerts"]
    assert len(gt) == 60
    cnt = Counter(v["split"] for v in gt.values())
    assert cnt == {"development": 15, "calibration": 15, "held_out": 30}
    held = Counter(v["expected_action"] for v in gt.values() if v["split"] == "held_out")
    assert held == {"APPROVE": 10, "DECLINE": 10, "ESCALATE": 10}


def test_ground_truth_not_in_db(dbpath):
    c = connect(dbpath)
    cols = {r["name"] for t in ["alerts", "transactions", "cases"] for r in q(c, f"PRAGMA table_info({t})")}
    assert not cols & {"expected_action", "true_outcome", "split", "scenario"}


def test_deterministic(tmp_path):
    from data import generate_data as g
    g.build(tmp_path / "a.db"); g.build(tmp_path / "b.db")
    a, b = connect(tmp_path / "a.db"), connect(tmp_path / "b.db")
    sql = "SELECT * FROM transactions ORDER BY transaction_id"
    assert [tuple(r) for r in q(a, sql)] == [tuple(r) for r in q(b, sql)]


def test_alerts_after_history_and_cases_precede(dbpath):
    c = connect(dbpath)
    assert q(c, "SELECT COUNT(*) n FROM cases WHERE resolved_at >= '2026-03-01'")[0]["n"] == 0
    # every alert's alert_timestamp is after its transaction timestamp
    assert q(c, "SELECT COUNT(*) n FROM alerts a JOIN transactions t USING(transaction_id) "
                "WHERE a.alert_timestamp <= t.transaction_timestamp")[0]["n"] == 0


def test_no_pii_columns(dbpath):
    c = connect(dbpath)
    cols = {r["name"].lower() for t in ["customers", "transactions"] for r in q(c, f"PRAGMA table_info({t})")}
    assert not cols & {"name", "email", "phone", "address", "card_number", "pan"}


def test_scenario_coverage():
    gt = json.load(open(ROOT / "evaluation/ground_truth.json"))["alerts"]
    scs = {v["scenario"] for v in gt.values()}
    assert {"lookalike", "missing_device", "conflict", "insufficient_history", "injection", "card_testing", "ato"} <= scs
