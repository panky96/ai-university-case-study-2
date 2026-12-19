import json

import pytest

from agent import ingest as I
from data.database import connect


@pytest.fixture
def db(fresh_db):
    return fresh_db


def _status(db, eid):
    c = connect(db)
    r = c.execute("SELECT * FROM live_events WHERE event_id=?", (eid,)).fetchone()
    c.close()
    return dict(r)


def test_submit_is_pending_and_no_alert_yet(db):
    r = I.submit_preset("ato", "C001", db)
    assert _status(db, r["event_id"])["status"] == "PENDING"
    c = connect(db)
    assert c.execute("SELECT COUNT(*) FROM alerts WHERE alert_id LIKE 'AL%'").fetchone()[0] == 0
    # simulated clock is after every earlier transaction
    ts = c.execute("SELECT transaction_timestamp FROM transactions WHERE transaction_id=?", (r["transaction_id"],)).fetchone()[0]
    assert ts > c.execute("SELECT MAX(transaction_timestamp) FROM transactions WHERE transaction_id NOT LIKE 'TL%'").fetchone()[0]
    c.close()


def test_poll_creates_ticket_for_suspicious_and_not_for_normal(db):
    a = I.submit_preset("ato", "C001", db)
    n = I.submit_preset("normal", "C002", db)
    res = {x["event_id"]: x for x in I.poll_once(db)}
    assert res[a["event_id"]]["status"] == "ALERT_CREATED" and res[a["event_id"]]["alert_id"]
    assert res[n["event_id"]]["status"] == "SCREENED_NO_ALERT"
    c = connect(db)
    row = c.execute("SELECT investigation_status, triggering_signals FROM alerts WHERE alert_id=?", (res[a["event_id"]]["alert_id"],)).fetchone()
    assert row["investigation_status"] == "NEW" and "auth_failures" in json.loads(row["triggering_signals"])
    c.close()


def test_poll_is_idempotent(db):
    I.submit_preset("ato", "C001", db)
    assert len(I.poll_once(db)) == 1
    assert I.poll_once(db) == []
    c = connect(db)
    assert c.execute("SELECT COUNT(*) FROM alerts WHERE alert_id LIKE 'AL%'").fetchone()[0] == 1
    c.close()


def test_card_testing_burst_triggers_velocity(db):
    r = I.submit_preset("card_testing", "C003", db)
    out = [x for x in I.poll_once(db) if x["event_id"] == r["event_id"]][0]
    assert "velocity_burst" in out["signals"] and out["status"] == "ALERT_CREATED"


def test_all_presets_submit_and_screen(db):
    for k in I.PRESETS:
        I.submit_preset(k, "C004", db)
    assert all(x["status"] in ("ALERT_CREATED", "SCREENED_NO_ALERT") for x in I.poll_once(db))


@pytest.mark.parametrize("kw", [dict(customer_id="C999"), dict(merchant_id="M999"), dict(device_id="D999")])
def test_invalid_entities_rejected(db, kw):
    base = dict(customer_id="C001", merchant_id="M001", amount=1000)
    base.update(kw)
    with pytest.raises(ValueError):
        I.submit_live_transaction(I.LiveTxn(**base), db=db)


def test_malformed_input_rejected(db):
    with pytest.raises(Exception):
        I.LiveTxn(customer_id="C001; DROP TABLE alerts", merchant_id="M001", amount=100)
    with pytest.raises(Exception):
        I.LiveTxn(customer_id="C001", merchant_id="M001", amount=-5)


def test_live_ticket_investigation_has_history_and_awaits_review(db):
    from agent import graph as G
    r = I.submit_preset("ato", "C001", db)
    aid = I.poll_once(db)[0]["alert_id"]
    out = G.start_investigation(aid, db=db, mode="RULES_ONLY")
    assert out["status"] == "AWAITING_REVIEW"
    c = connect(db)
    inv = c.execute("SELECT recommendation, investigation_brief FROM investigations WHERE investigation_id=?", (out["investigation_id"],)).fetchone()
    assert inv["recommendation"] in ("APPROVE", "DECLINE", "ESCALATE")
    ev = c.execute("SELECT sanitized_event_details d FROM audit_events WHERE investigation_id=? AND event_type='NODE_END'", (out["investigation_id"],)).fetchall()
    assert ev
    c.close()
