"""Operational tool handlers. They only run through security.Gateway (never called by the LLM directly).

Every handler: parameterized SQL, strictly 'before as_of' history, scope-derived entity IDs.
Handlers return plain dicts; the gateway enforces field allowlists, limits and logging.
"""
from __future__ import annotations

import json
import statistics
from datetime import datetime, timedelta
from typing import Optional

from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr, Field

from agent import retrieval
from agent.schemas import Scope


# ------------------------------------------------------------------ param models
class _P(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Entity identifiers are accepted ONLY so the gateway can detect substitution attempts.
    alert_id: Optional[StrictStr] = None
    transaction_id: Optional[StrictStr] = None
    customer_id: Optional[StrictStr] = None
    device_id: Optional[StrictStr] = None
    merchant_id: Optional[StrictStr] = None


class NoParams(_P):
    pass


class HistoryParams(_P):
    lookback_days: Optional[StrictInt] = None
    limit: Optional[StrictInt] = None


class CasesParams(_P):
    limit: Optional[StrictInt] = None


class SearchParams(_P):
    query: StrictStr = Field(min_length=3, max_length=300)
    top_k: Optional[StrictInt] = None


class StatsParams(_P):
    fraud_category: StrictStr = Field(pattern=r"^[a-z_]{3,40}$")


# ------------------------------------------------------------------ helpers
def _dt(s: str) -> datetime:
    return datetime.fromisoformat(s)


def _days(a: str, b: str) -> int:
    return (_dt(b) - _dt(a)).days


def _note(meta_json: str) -> str:
    try:
        return str(json.loads(meta_json or "{}").get("note", ""))[:200]
    except (ValueError, AttributeError):
        return ""


# ------------------------------------------------------------------ handlers
def get_alert_details(conn, scope: Scope, p, ctx) -> dict:
    r = conn.execute(
        """SELECT a.alert_id, a.alert_type, a.initial_risk_score, a.triggering_signals, a.alert_timestamp,
                  t.transaction_id, t.amount, t.currency, t.transaction_timestamp, t.transaction_channel,
                  t.authentication_status, t.authentication_failure_count, t.transaction_status,
                  t.transaction_metadata, t.device_id, c.account_created_at
           FROM alerts a JOIN transactions t ON t.transaction_id = a.transaction_id
           JOIN customers c ON c.customer_id = t.customer_id
           WHERE a.alert_id = ? AND t.transaction_id = ? AND t.customer_id = ?""",
        (scope.alert_id, scope.transaction_id, scope.customer_id)).fetchone()
    if r is None:
        return {"available": False}
    return dict(
        available=True, alert_id=r["alert_id"], alert_type=r["alert_type"], initial_risk_score=r["initial_risk_score"],
        triggering_signals=json.loads(r["triggering_signals"]), alert_timestamp=r["alert_timestamp"],
        transaction_id=r["transaction_id"], amount=r["amount"], currency=r["currency"],
        transaction_timestamp=r["transaction_timestamp"], transaction_channel=r["transaction_channel"],
        authentication_status=r["authentication_status"], authentication_failure_count=r["authentication_failure_count"],
        transaction_status=r["transaction_status"], device_present=r["device_id"] is not None,
        transaction_note_untrusted=_note(r["transaction_metadata"]),
        customer_id=scope.customer_id, merchant_id=scope.merchant_id,
        account_age_days=_days(r["account_created_at"], scope.as_of))


def get_transaction_history(conn, scope: Scope, p: HistoryParams, ctx) -> dict:
    lim = ctx["limits"]
    lookback = p.lookback_days or lim["lookback_days"]
    limit = p.limit or lim["max_history_txns"]
    start = (_dt(scope.as_of) - timedelta(days=lookback)).isoformat(timespec="seconds")
    rows = conn.execute(
        """SELECT t.transaction_id, t.amount, t.currency, t.transaction_timestamp, t.transaction_channel,
                  t.authentication_status, t.authentication_failure_count, t.transaction_status,
                  t.merchant_id, m.merchant_category, d.trusted_device
           FROM transactions t JOIN merchants m ON m.merchant_id = t.merchant_id
           LEFT JOIN devices d ON d.device_id = t.device_id
           WHERE t.customer_id = ? AND t.transaction_timestamp < ? AND t.transaction_timestamp >= ?
           ORDER BY t.transaction_timestamp DESC""", (scope.customer_id, scope.as_of, start)).fetchall()
    prior_all = conn.execute("SELECT COUNT(*) n FROM transactions WHERE customer_id=? AND transaction_timestamp < ?",
                             (scope.customer_id, scope.as_of)).fetchone()["n"]
    settled = [r["amount"] for r in rows if r["transaction_status"] == "SETTLED"]
    asof = _dt(scope.as_of)
    h1 = [r for r in rows if _dt(r["transaction_timestamp"]) >= asof - timedelta(hours=1)]
    h24 = [r for r in rows if _dt(r["transaction_timestamp"]) >= asof - timedelta(hours=24)]
    agg = dict(
        lookback_days=lookback, prior_txn_count_all_time=prior_all, window_txn_count=len(rows),
        window_settled_count=len(settled),
        window_avg_amount=round(statistics.fmean(settled)) if settled else None,
        window_median_amount=round(statistics.median(settled)) if settled else None,
        window_max_amount=max(settled) if settled else None,
        txns_last_1h=len(h1), txns_last_24h=len(h24),
        small_value_attempts_last_1h=sum(1 for r in h1 if r["amount"] < 500),
        declined_last_1h=sum(1 for r in h1 if r["transaction_status"].startswith("DECLINED")),
        auth_failures_in_window=sum(r["authentication_failure_count"] for r in rows),
        same_merchant_prior_count=sum(1 for r in rows if r["merchant_id"] == scope.merchant_id))
    recs = [dict(transaction_id=r["transaction_id"], amount=r["amount"], currency=r["currency"],
                 transaction_timestamp=r["transaction_timestamp"], transaction_channel=r["transaction_channel"],
                 authentication_status=r["authentication_status"],
                 authentication_failure_count=r["authentication_failure_count"],
                 transaction_status=r["transaction_status"], merchant_category=r["merchant_category"],
                 device_trusted=None if r["trusted_device"] is None else bool(r["trusted_device"]))
            for r in rows[:limit]]
    return dict(records=recs, aggregates=agg, as_of=scope.as_of)


def get_device_fingerprint(conn, scope: Scope, p, ctx) -> dict:
    if scope.device_id is None:
        return dict(available=False, reason="no device identifier recorded on this transaction")
    d = conn.execute("SELECT * FROM devices WHERE device_id = ?", (scope.device_id,)).fetchone()
    if d is None:
        return dict(available=False, reason="device record not found")
    asof = scope.as_of
    prior_dev = conn.execute("SELECT MIN(transaction_timestamp) f, MAX(transaction_timestamp) l, COUNT(*) n "
                             "FROM transactions WHERE device_id=? AND transaction_timestamp < ?", (scope.device_id, asof)).fetchone()
    by_cust = conn.execute("SELECT COUNT(*) n FROM transactions WHERE device_id=? AND customer_id=? AND transaction_timestamp < ?",
                           (scope.device_id, scope.customer_id, asof)).fetchone()["n"]
    day = (_dt(asof) - timedelta(hours=24)).isoformat(timespec="seconds")
    act = conn.execute("SELECT COUNT(*) n, COUNT(DISTINCT customer_id) c FROM transactions "
                       "WHERE device_id=? AND transaction_timestamp < ? AND transaction_timestamp >= ?",
                       (scope.device_id, asof, day)).fetchone()
    return dict(available=True, device_id=d["device_id"], trusted_device=bool(d["trusted_device"]),
                device_reputation_score=d["device_reputation_score"], first_seen=d["first_seen"],
                first_seen_days_before_txn=max(0, _days(d["first_seen"], asof)),
                last_seen_before_txn=prior_dev["l"], prior_txn_count_on_device=prior_dev["n"],
                prior_txn_count_by_customer_on_device=by_cust, device_txn_count_24h=act["n"],
                distinct_customers_24h=act["c"], risk_indicators=json.loads(d["risk_indicators"]))


def get_merchant_risk(conn, scope: Scope, p, ctx) -> dict:
    m = conn.execute("SELECT * FROM merchants WHERE merchant_id = ?", (scope.merchant_id,)).fetchone()
    if m is None:
        return dict(available=False, reason="merchant record not found")
    age = _days(m["risk_last_updated_at"], scope.as_of)
    return dict(available=True, merchant_id=m["merchant_id"], merchant_name_untrusted=m["merchant_name"][:80],
                merchant_category=m["merchant_category"], merchant_risk_score=m["merchant_risk_score"],
                historical_chargeback_rate=m["historical_chargeback_rate"],
                risk_last_updated_at=m["risk_last_updated_at"], risk_age_days=age, risk_is_stale=age > 30)


def get_customer_cases(conn, scope: Scope, p: CasesParams, ctx) -> dict:
    limit = p.limit or ctx["limits"].get("max_customer_cases", 3)
    rows = conn.execute("SELECT case_id, fraud_category, verified_outcome, sanitized_case_notes, resolved_at FROM cases "
                        "WHERE customer_id = ? AND resolved_at < ? ORDER BY resolved_at DESC LIMIT ?",
                        (scope.customer_id, scope.as_of, limit)).fetchall()
    return dict(records=[dict(case_id=r["case_id"], fraud_category=r["fraud_category"], verified_outcome=r["verified_outcome"],
                              case_notes_untrusted=r["sanitized_case_notes"][:240], resolved_at=r["resolved_at"]) for r in rows])


def search_fraud_policy(conn, scope: Scope, p: SearchParams, ctx) -> dict:
    lim, rt = ctx["limits"], ctx["retrieval"]
    k = min(p.top_k or lim["policy_top_k"], lim["policy_top_k"])
    res = retrieval.search_policies(p.query, k, rt["policy_min_score"], scope.as_of)
    keep = ("policy_id", "title", "version", "effective_date", "summary", "conditions", "exceptions",
            "required_evidence", "recommendation_constraints", "score")
    return dict(records=[{f: r[f] for f in keep} for r in res], min_score=rt["policy_min_score"])


def search_case_precedents(conn, scope: Scope, p: SearchParams, ctx) -> dict:
    lim, rt = ctx["limits"], ctx["retrieval"]
    k = min(p.top_k or lim["precedent_top_k"], lim["precedent_top_k"])
    res = retrieval.search_precedents(p.query, k, rt["precedent_min_score"], scope.as_of, source="static", db=ctx.get("db"))
    keep = ("case_id", "fraud_category", "verified_outcome", "text", "policy_refs", "resolved_at", "source", "score")
    out = []
    for r in res:
        d = {f: r[f] for f in keep}
        d["case_text_untrusted"] = d.pop("text")
        out.append(d)
    return dict(records=out, min_score=rt["precedent_min_score"])


def get_fraud_pattern_statistics(conn, scope: Scope, p: StatsParams, ctx) -> dict:
    rows = conn.execute("SELECT verified_outcome o, COUNT(*) n FROM cases WHERE fraud_category = ? AND resolved_at < ? "
                        "GROUP BY verified_outcome", (p.fraud_category, scope.as_of)).fetchall()
    c = {r["o"]: r["n"] for r in rows}
    out = dict(fraud_category=p.fraud_category, total_cases=sum(c.values()),
               confirmed_fraud=c.get("CONFIRMED_FRAUD", 0), confirmed_legitimate=c.get("CONFIRMED_LEGITIMATE", 0))
    if (ctx.get("agent") or {}).get("features", {}).get("fraud_memory"):     # V2: active verified memory, no future leakage
        rows = conn.execute("SELECT structured_features_json f FROM fraud_memory WHERE fraud_category=? "
                            "AND verification_status IN ('VERIFIED','CORRECTED')", (p.fraud_category,)).fetchall()
        out["memory_confirmed_fraud"] = sum(1 for r in rows if json.loads(r["f"]).get("source_transaction_ts", "") < scope.as_of)
    return out
