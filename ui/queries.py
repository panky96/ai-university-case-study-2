"""Read-only SQLite helpers for the UI (parameterized; never cached - live data)."""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from data.database import connect

ROOT = Path(__file__).resolve().parent.parent


def q(sql: str, params: tuple = ()) -> pd.DataFrame:
    c = connect()
    try:
        return pd.DataFrame([dict(r) for r in c.execute(sql, params).fetchall()])
    finally:
        c.close()


def one(sql: str, params: tuple = ()):
    c = connect()
    try:
        r = c.execute(sql, params).fetchone()
        return dict(r) if r else None
    finally:
        c.close()


def db_ready() -> bool:
    try:
        r = one("SELECT COUNT(*) n FROM alerts")
        return bool(r and r["n"])
    except Exception:
        return False


def alerts_table() -> pd.DataFrame:
    return q("""SELECT a.alert_id, a.alert_timestamp, a.alert_type, a.initial_risk_score, a.investigation_status,
        t.amount, t.currency, t.transaction_channel, m.merchant_category,
        (SELECT i.recommendation FROM investigations i WHERE i.alert_id=a.alert_id ORDER BY i.created_at DESC LIMIT 1) AS recommendation,
        (SELECT i.agent_version FROM investigations i WHERE i.alert_id=a.alert_id ORDER BY i.created_at DESC LIMIT 1) AS agent_version
        FROM alerts a JOIN transactions t ON t.transaction_id=a.transaction_id
        JOIN merchants m ON m.merchant_id=t.merchant_id ORDER BY a.alert_timestamp DESC""")


def latest_investigation(alert_id: str) -> dict | None:
    return one("SELECT * FROM investigations WHERE alert_id=? ORDER BY created_at DESC LIMIT 1", (alert_id,))


def decision_for(inv_id: str) -> dict | None:
    return one("SELECT * FROM analyst_decisions WHERE investigation_id=?", (inv_id,))


def audit_for(inv_id: str) -> pd.DataFrame:
    return q("SELECT event_timestamp, event_type, agent_version, sanitized_event_details FROM audit_events WHERE investigation_id=? ORDER BY event_id", (inv_id,))


def jsonl(name: str, inv: str | None = None, limit: int = 2000) -> list[dict]:
    p = ROOT / "logs" / name
    if not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines()[-limit * 3:]:
        try:
            d = json.loads(line)
        except Exception:
            continue
        if inv is None or d.get("investigation_id") == inv:
            out.append(d)
    return out[-limit:]


def result_file(name: str) -> dict | None:
    p = ROOT / "evaluation" / "results" / name
    return json.loads(p.read_text()) if p.exists() else None
