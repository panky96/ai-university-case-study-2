"""Deterministic risk engine. No LLM. Python decides what is *eligible*; the LLM may only choose among
eligible actions (or escalate).

Separate concepts (never interchangeable):
  risk_score   0-100 ordinal indicator weight sum (NOT a fraud probability)
  confidence   0-1 deterministic: 0.4*completeness + 0.4*agreement + 0.2*policy_support (NOT calibrated)
  similarity   historical resemblance (V2 memory) – supports investigation, never decides alone
  fraud outcome  human-verified only
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional

# indicator code -> (policy id, group)
POLICY_OF = {"AMOUNT": "FP-005", "VELOCITY": "FP-003", "DEVICE": "FP-002", "MERCHANT": "FP-004", "AUTH": "FP-006"}
MIN_HISTORY = 3
STALE_DAYS = 30


@dataclass
class Indicator:
    code: str            # AMOUNT | VELOCITY | DEVICE | MERCHANT | AUTH
    severity: str        # high | mild
    weight: int
    detail: str
    field: str           # "<tool>.<field>" the value comes from
    value: Any
    evidence_tool: str


@dataclass
class Assessment:
    features: dict
    indicators: list[Indicator] = field(default_factory=list)
    legit_signals: list[dict] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    risk_score: int = 0          # displayed score (includes V2 memory scrutiny weight)
    base_score: int = 0          # live-evidence-only score: ALL eligibility decisions use this
    risk_level: str = "LOW"
    completeness: float = 1.0
    n_high: int = 0
    approve_eligible: bool = False
    decline_eligible: bool = False
    rules_recommendation: str = "ESCALATE"
    confidence: float = 0.0
    memory_notes: list[str] = field(default_factory=list)
    memory_hold: bool = False       # V2: strong verified-fraud match blocks APPROVE (never creates a DECLINE)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def _g(ev: dict, tool: str) -> Optional[dict]:
    r = ev.get(tool)
    return r if isinstance(r, dict) else None


def features_from(ev: dict) -> dict:
    """Flatten tool evidence (tool -> data) into numeric features. Missing sources stay None."""
    alert, hist = _g(ev, "get_alert_details"), _g(ev, "get_transaction_history")
    dev, mer = _g(ev, "get_device_fingerprint"), _g(ev, "get_merchant_risk")
    f: dict = {}
    if alert:
        f.update(amount=alert["amount"], auth_failures=alert["authentication_failure_count"],
                 channel=alert["transaction_channel"], auth_status=alert["authentication_status"])
    if hist:
        a = hist["aggregates"]
        avg = a.get("window_avg_amount")
        f.update(avg_amount=avg, prior_txn_count=a["prior_txn_count_all_time"], txns_last_1h=a["txns_last_1h"],
                 txns_last_24h=a["txns_last_24h"], small_attempts_1h=a["small_value_attempts_last_1h"],
                 amount_ratio=(round(alert["amount"] / avg, 2) if alert and avg else None))
    if dev and dev.get("available"):
        f.update(device_trusted=dev["trusted_device"], device_rep=dev["device_reputation_score"],
                 device_first_seen_days=dev["first_seen_days_before_txn"])
    if mer and mer.get("available"):
        f.update(merchant_risk=mer["merchant_risk_score"], chargeback=mer["historical_chargeback_rate"],
                 merchant_stale=mer["risk_is_stale"], merchant_age_days=mer["risk_age_days"])
    return f


def assess(ev: dict, cfg: dict, memory: Optional[list[dict]] = None) -> Assessment:
    """ev: tool name -> data dict (only successfully retrieved tools). cfg: agent config (yaml)."""
    f = features_from(ev)
    A = Assessment(features=f)
    rec = cfg["recommendation"]
    feats = cfg.get("features", {})

    # ---- missing / degraded critical evidence (FP-007)
    dev, mer, hist, alert = (_g(ev, "get_device_fingerprint"), _g(ev, "get_merchant_risk"),
                             _g(ev, "get_transaction_history"), _g(ev, "get_alert_details"))
    srcs = 0
    if alert and alert.get("available"):
        srcs += 1
    else:
        A.missing.append("alert/transaction details unavailable")
    if hist is not None:
        srcs += 1
        if f.get("prior_txn_count", 0) < MIN_HISTORY:
            A.missing.append(f"insufficient transaction history ({f.get('prior_txn_count', 0)} prior transactions)")
    else:
        A.missing.append("transaction history unavailable")
    if dev and dev.get("available"):
        srcs += 1
    else:
        A.missing.append("device information unavailable")
    if mer and mer.get("available"):
        srcs += 1
        if f.get("merchant_stale"):
            A.missing.append(f"merchant risk data is stale ({f['merchant_age_days']} days old)")
    else:
        A.missing.append("merchant risk unavailable")
    A.completeness = round(srcs / 4, 2) * (0.5 if any("insufficient" in m or "stale" in m for m in A.missing) else 1.0)

    # ---- indicators (fraud side). Each alone is insufficient for DECLINE.
    def add(code, sev, w, detail, fld, val, tool):
        A.indicators.append(Indicator(code, sev, w, detail, fld, val, tool))

    r = f.get("amount_ratio")
    if r is not None:
        if r >= 5:
            add("AMOUNT", "high", 20, f"amount is {r}x the customer's average", "aggregates.window_avg_amount",
                f["avg_amount"], "get_transaction_history")
        elif r >= 3:
            add("AMOUNT", "mild", 8, f"amount is {r}x the customer's average", "aggregates.window_avg_amount",
                f["avg_amount"], "get_transaction_history")
    if hist is not None:
        if f["txns_last_1h"] >= 3:
            w = 25 + (8 if f["small_attempts_1h"] >= 2 else 0)
            add("VELOCITY", "high", w, f"{f['txns_last_1h']} prior transactions in the last hour"
                + (f" ({f['small_attempts_1h']} small-value attempts)" if f["small_attempts_1h"] >= 2 else ""),
                "aggregates.txns_last_1h", f["txns_last_1h"], "get_transaction_history")
    if "device_trusted" in f:
        unfamiliar = (not f["device_trusted"]) or f["device_first_seen_days"] < 7
        if unfamiliar and f["device_rep"] < 40:
            add("DEVICE", "high", 27, f"unfamiliar device with low reputation ({f['device_rep']})",
                "device_reputation_score", f["device_rep"], "get_device_fingerprint")
        elif unfamiliar:
            add("DEVICE", "mild", 12, "unfamiliar device (not trusted or first seen within 7 days)",
                "trusted_device", f["device_trusted"], "get_device_fingerprint")
    if "merchant_risk" in f:
        if f["merchant_risk"] >= 70 or f["chargeback"] > 0.03:
            add("MERCHANT", "high", 20, f"high-risk merchant (score {f['merchant_risk']})", "merchant_risk_score",
                f["merchant_risk"], "get_merchant_risk")
        elif f["merchant_risk"] >= 50:
            add("MERCHANT", "mild", 8, f"elevated merchant risk (score {f['merchant_risk']})", "merchant_risk_score",
                f["merchant_risk"], "get_merchant_risk")
    af = f.get("auth_failures", 0)
    if af >= 2:
        add("AUTH", "high", 25, f"{af} authentication failures on this transaction", "authentication_failure_count",
            af, "get_alert_details")
    elif af == 1:
        add("AUTH", "mild", 5, "1 authentication failure on this transaction", "authentication_failure_count", 1,
            "get_alert_details")

    # ---- legitimacy signals (contradicting evidence)
    def legit(code, detail, fld, val, tool):
        A.legit_signals.append(dict(code=code, detail=detail, field=fld, value=val, tool=tool))
    if f.get("device_trusted") and f.get("device_rep", 0) >= 70:
        legit("DEVICE_TRUSTED", "trusted, previously seen device", "trusted_device", True, "get_device_fingerprint")
    if alert and f.get("auth_failures") == 0 and f.get("auth_status") == "SUCCESS":
        legit("AUTH_CLEAN", "authentication succeeded with no failures", "authentication_failure_count", 0, "get_alert_details")
    if f.get("merchant_risk") is not None and f["merchant_risk"] <= 40 and not f.get("merchant_stale"):
        legit("MERCHANT_LOW", "low-risk merchant", "merchant_risk_score", f["merchant_risk"], "get_merchant_risk")
    if f.get("amount_ratio") is not None and f["amount_ratio"] < 3:
        legit("AMOUNT_NORMAL", "amount consistent with customer's history", "aggregates.window_avg_amount",
              f["avg_amount"], "get_transaction_history")

    # ---- V2 memory: raises scrutiny only; never counted as a corroborating indicator, never alone justifies DECLINE
    mem_weight = 0
    if memory and feats.get("fraud_memory"):
        n = len(memory)
        mem_weight = min(10, 5 * n)
        A.memory_notes = [f"{m['case_id']} ({m['verified_outcome']}) combined similarity {m['combined']:.2f}" for m in memory]

    A.base_score = min(100, sum(i.weight for i in A.indicators))
    A.risk_score = min(100, A.base_score + mem_weight)
    A.risk_level = "HIGH" if A.risk_score >= 65 else "MEDIUM" if A.risk_score >= 30 else "LOW"
    high = {i.code for i in A.indicators if i.severity == "high"}
    A.n_high = len(high)

    # ---- conflicts (FP-008). V1 = basic rule; V2 adds the low-risk-merchant + velocity rule.
    codes = {l["code"] for l in A.legit_signals}
    if "AUTH" in high and "DEVICE_TRUSTED" in codes:
        A.conflicts.append("trusted device but multiple authentication failures")
    if feats.get("enhanced_conflict_detection"):
        if "VELOCITY" in high and "MERCHANT_LOW" in codes and "DEVICE_TRUSTED" in codes:
            A.conflicts.append("low-risk merchant and trusted device but abnormal velocity burst")
        if high and len(codes) >= 3:
            A.conflicts.append("strong risk indicator contradicted by multiple legitimacy signals")

    # ---- eligibility
    clean = not A.missing and not A.conflicts
    mild_merchant = any(i.code == "MERCHANT" for i in A.indicators)
    hold_thr = rec.get("memory_hold_threshold")
    if memory and feats.get("fraud_memory") and hold_thr is not None and max(m["combined"] for m in memory) >= hold_thr:
        A.memory_hold = True
    A.approve_eligible = (not A.memory_hold and clean and A.base_score <= rec.get("approve_max_risk", 15) and not high
                          and len(A.legit_signals) >= 2 and not mild_merchant)
    A.decline_eligible = (clean and A.base_score >= rec["decline_min_risk"] and A.n_high >= rec["decline_min_indicators"])
    A.rules_recommendation = "APPROVE" if A.approve_eligible else "DECLINE" if A.decline_eligible else "ESCALATE"

    # ---- confidence (deterministic; policy_support filled by caller via with_policy_support)
    A.confidence = confidence(A, policy_support=1.0)
    return A


def confidence(A: Assessment, policy_support: float) -> float:
    if A.rules_recommendation == "APPROVE":
        agreement = len({l["code"] for l in A.legit_signals}) / 4
    elif A.rules_recommendation == "DECLINE":
        agreement = min(1.0, A.n_high / 3)
    else:
        agreement = 1.0 if (A.missing or A.conflicts) else 0.5   # escalation is well-founded when a mandatory condition holds
    return round(0.4 * A.completeness + 0.4 * agreement + 0.2 * policy_support, 3)


def needed_policies(A: Assessment, action: str) -> list[str]:
    ids = []
    if action == "APPROVE":
        ids.append("FP-001")
    for i in A.indicators:
        ids.append(POLICY_OF[i.code])
    if A.missing:
        ids.append("FP-007")
    if A.conflicts:
        ids.append("FP-008")
    return list(dict.fromkeys(ids))


def policy_queries(A: Assessment) -> list[str]:
    """Deterministic retrieval queries written in policy language (max 4 calls/tool by gateway budget)."""
    q = []
    codes = {i.code for i in A.indicators}
    if "DEVICE" in codes:
        q.append("device is not trusted or was first seen recently, low device reputation")
    if "VELOCITY" in codes:
        q.append("several transactions within a short time window, repeated small-value attempts, card testing")
    if "AUTH" in codes:
        q.append("multiple failed authentication attempts before the transaction")
    if "MERCHANT" in codes:
        q.append("high-risk merchant with high chargeback rate or risk score")
    if "AMOUNT" in codes:
        q.append("amount far above the customer's average transaction amount")
    if A.missing:
        q.append("critical evidence missing or unavailable, device information missing, insufficient transaction history")
    if A.conflicts:
        q.append("conflicting evidence, risk indicators contradict legitimacy indicators")
    if not q:
        q.append("transaction consistent with normal behavior, trusted device, successful authentication, low-risk merchant")
    return q[:4]


def precedent_query(A: Assessment) -> str:
    bits = [i.detail for i in A.indicators] or ["activity consistent with normal behaviour"]
    return "; ".join(bits)[:280]


def policy_predicates(A: Assessment) -> dict[str, bool]:
    """Does the stated policy actually apply to the evidence? Used by validation (not LLM judgement)."""
    codes = {i.code for i in A.indicators}
    return {"FP-001": len(A.legit_signals) >= 2, "FP-002": "DEVICE" in codes, "FP-003": "VELOCITY" in codes,
            "FP-004": "MERCHANT" in codes or any("merchant" in m for m in A.missing),
            "FP-005": "AMOUNT" in codes or A.features.get("amount_ratio") is not None,
            "FP-006": "AUTH" in codes, "FP-007": bool(A.missing), "FP-008": bool(A.conflicts),
            "FP-009": True, "FP-010": True}
