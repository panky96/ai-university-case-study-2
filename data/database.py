"""SQLite access layer: schema, connection helper, config loading.

All SQL in the project is parameterized. SQLite is the authoritative store.
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_settings() -> dict:
    with open(ROOT / "config" / "settings.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


def db_path() -> Path:
    p = os.environ.get("DATABASE_PATH") or load_settings()["paths"]["database"]
    p = Path(p)
    return p if p.is_absolute() else ROOT / p


SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    customer_id TEXT PRIMARY KEY,
    account_created_at TEXT NOT NULL,
    account_reference TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    trusted_device INTEGER NOT NULL CHECK (trusted_device IN (0,1)),
    device_reputation_score INTEGER NOT NULL CHECK (device_reputation_score BETWEEN 0 AND 100),
    recent_activity_count INTEGER NOT NULL,
    risk_indicators TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS merchants (
    merchant_id TEXT PRIMARY KEY,
    merchant_name TEXT NOT NULL,
    merchant_category TEXT NOT NULL,
    merchant_risk_score INTEGER NOT NULL CHECK (merchant_risk_score BETWEEN 0 AND 100),
    historical_chargeback_rate REAL NOT NULL,
    risk_last_updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    transaction_id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL REFERENCES customers(customer_id),
    merchant_id TEXT NOT NULL REFERENCES merchants(merchant_id),
    device_id TEXT REFERENCES devices(device_id),      -- NULL = missing device info
    amount INTEGER NOT NULL CHECK (amount > 0),         -- minor units
    currency TEXT NOT NULL,
    transaction_timestamp TEXT NOT NULL,
    transaction_channel TEXT NOT NULL,
    authentication_status TEXT NOT NULL,
    authentication_failure_count INTEGER NOT NULL DEFAULT 0,
    transaction_status TEXT NOT NULL,
    transaction_metadata TEXT NOT NULL DEFAULT '{}'      -- untrusted free text lives here
);
CREATE INDEX IF NOT EXISTS ix_txn_cust_ts ON transactions(customer_id, transaction_timestamp);
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    customer_id TEXT REFERENCES customers(customer_id),
    fraud_category TEXT NOT NULL,
    sanitized_case_notes TEXT NOT NULL,
    verified_outcome TEXT NOT NULL CHECK (verified_outcome IN ('CONFIRMED_FRAUD','CONFIRMED_LEGITIMATE')),
    resolved_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL UNIQUE REFERENCES transactions(transaction_id),
    alert_timestamp TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    initial_risk_score INTEGER NOT NULL,
    triggering_signals TEXT NOT NULL DEFAULT '[]',
    investigation_status TEXT NOT NULL DEFAULT 'NEW'
);
CREATE TABLE IF NOT EXISTS investigations (
    investigation_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
    agent_version TEXT NOT NULL,
    model_route TEXT,
    recommendation TEXT CHECK (recommendation IN ('APPROVE','DECLINE','ESCALATE')),
    risk_indicators TEXT,
    evidence_references TEXT,
    investigation_brief TEXT,
    confidence_score REAL,
    confidence_source TEXT,
    latency REAL,
    fallback_status TEXT NOT NULL DEFAULT 'NONE',
    status TEXT NOT NULL DEFAULT 'RUNNING'
        CHECK (status IN ('RUNNING','AWAITING_REVIEW','RESOLVED','FAILED')),
    created_at TEXT NOT NULL
);
-- Only one active (non-failed) investigation per alert+version is enforced in code; DB blocks double-resolve below.
CREATE TABLE IF NOT EXISTS analyst_decisions (
    decision_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL UNIQUE REFERENCES investigations(investigation_id),
    analyst_reference TEXT NOT NULL,
    final_simulated_action TEXT NOT NULL CHECK (final_simulated_action IN ('APPROVE','DECLINE','ESCALATE')),
    fraud_outcome TEXT NOT NULL CHECK (fraud_outcome IN ('CONFIRMED_FRAUD','CONFIRMED_LEGITIMATE','UNRESOLVED')),
    justification TEXT NOT NULL CHECK (length(trim(justification)) > 0),
    reviewed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fraud_memory (
    memory_id TEXT PRIMARY KEY,
    source_alert_id TEXT NOT NULL UNIQUE REFERENCES alerts(alert_id),
    source_investigation_id TEXT NOT NULL REFERENCES investigations(investigation_id),
    fraud_category TEXT NOT NULL,
    sanitized_summary TEXT NOT NULL,
    fraud_indicators_json TEXT NOT NULL,
    structured_features_json TEXT NOT NULL,
    policy_references_json TEXT NOT NULL,
    confirmed_by TEXT NOT NULL,
    confirmed_at TEXT NOT NULL,
    agent_version TEXT NOT NULL,
    embedding_id INTEGER,
    verification_status TEXT NOT NULL DEFAULT 'VERIFIED'
        CHECK (verification_status IN ('VERIFIED','INVALIDATED','CORRECTED')),
    index_status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (index_status IN ('PENDING','INDEXED','FAILED')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT,
    event_type TEXT NOT NULL,
    agent_version TEXT,
    event_timestamp TEXT NOT NULL,
    sanitized_event_details TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ix_audit_inv ON audit_events(investigation_id);
-- small support tables
CREATE TABLE IF NOT EXISTS version_registry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_version TEXT NOT NULL,
    action TEXT NOT NULL,            -- ACTIVATE | ROLLBACK
    activated_at TEXT NOT NULL,
    actor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sim_flags (
    flag TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0
);
-- Backend enforcement of mandatory human review (not just UI): cannot resolve without a recorded decision.
CREATE TRIGGER IF NOT EXISTS trg_resolve_requires_decision
BEFORE UPDATE OF status ON investigations
WHEN NEW.status = 'RESOLVED' AND NOT EXISTS (SELECT 1 FROM analyst_decisions WHERE investigation_id = NEW.investigation_id)
BEGIN SELECT RAISE(ABORT, 'human decision required before resolving investigation'); END;
CREATE TRIGGER IF NOT EXISTS trg_no_insert_resolved
BEFORE INSERT ON investigations
WHEN NEW.status = 'RESOLVED'
BEGIN SELECT RAISE(ABORT, 'investigation cannot be created already resolved'); END;
CREATE TRIGGER IF NOT EXISTS trg_decisions_immutable_u
BEFORE UPDATE ON analyst_decisions BEGIN SELECT RAISE(ABORT, 'analyst decisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS trg_decisions_immutable_d
BEFORE DELETE ON analyst_decisions BEGIN SELECT RAISE(ABORT, 'analyst decisions are immutable'); END;
"""


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    p = Path(path) if path else db_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=10, isolation_level=None)  # explicit transactions
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    """BEGIN IMMEDIATE ... COMMIT/ROLLBACK."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def audit(conn: sqlite3.Connection, event_type: str, investigation_id: str | None = None,
          agent_version: str | None = None, details: dict | None = None) -> None:
    from datetime import datetime, timezone
    conn.execute(
        "INSERT INTO audit_events(investigation_id,event_type,agent_version,event_timestamp,sanitized_event_details)"
        " VALUES (?,?,?,?,?)",
        (investigation_id, event_type, agent_version,
         datetime.now(timezone.utc).isoformat(timespec="seconds"), json.dumps(details or {}, default=str)),
    )


def load_agent_config(version: str) -> dict:
    """Load config/agent_<version>.yaml (V1, V2, or V2_EXPERIMENTAL)."""
    fn = {"V1": "agent_v1.yaml", "V2": "agent_v2.yaml", "V2_EXPERIMENTAL": "agent_v2_experimental.yaml"}[version]
    with open(ROOT / "config" / fn, encoding="utf-8") as f:
        return yaml.safe_load(f)


def active_version(conn) -> str:
    r = conn.execute("SELECT agent_version FROM version_registry ORDER BY id DESC LIMIT 1").fetchone()
    return r["agent_version"] if r else "V1"
