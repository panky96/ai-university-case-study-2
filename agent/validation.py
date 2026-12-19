"""Evidence validation for LLM-authored brief content. Python decides; the LLM is never asked to self-validate.

Checks: evidence IDs exist and belong to THIS investigation; the cited tool matches the field; the stated
value equals the source value; policy IDs were actually retrieved, are ACTIVE, and their condition applies to
the evidence; precedent outcomes match the source; no unknown IDs appear in free text.
"""
from __future__ import annotations

import re
from typing import Any

from agent.schemas import Claim, LLMBrief

ID_RE = re.compile(r"\b(?:EV-[A-Za-z0-9\-]+|CASE-\d{3}|FP-\d{3}|[ACDMT]\d{3,4})\b")
CATALOG_FIELDS = {
    "get_alert_details": ["amount", "currency", "transaction_channel", "authentication_status",
                          "authentication_failure_count", "initial_risk_score", "account_age_days"],
    "get_device_fingerprint": ["trusted_device", "device_reputation_score", "first_seen_days_before_txn",
                               "prior_txn_count_by_customer_on_device", "distinct_customers_24h"],
    "get_merchant_risk": ["merchant_category", "merchant_risk_score", "historical_chargeback_rate", "risk_age_days",
                          "risk_is_stale"],
    "get_transaction_history": ["aggregates.prior_txn_count_all_time", "aggregates.window_avg_amount",
                                "aggregates.txns_last_1h", "aggregates.txns_last_24h",
                                "aggregates.small_value_attempts_last_1h", "aggregates.auth_failures_in_window"],
}


def lookup(data: Any, path: str):
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur


def claim_catalog(evidence: dict) -> list[dict]:
    """Every scalar fact the model may cite, with its true value and evidence ref. Built from real tool output."""
    out = []
    for ref, e in evidence.items():
        for path in CATALOG_FIELDS.get(e["tool"], []):
            ok, v = lookup(e["data"], path)
            if ok and isinstance(v, (bool, int, float, str)):
                out.append(dict(ref=ref, field=f"{e['tool']}.{path}", value=v))
    return out


def _eq(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(float(a) - float(b)) < 1e-6
    return str(a) == str(b)


def check_claim(c: Claim, inv_id: str, evidence: dict, require_structured: bool = True) -> str | None:
    for ref in c.evidence_refs:
        if ref not in evidence or not ref.startswith(f"EV-{inv_id}-"):
            return f"fabricated_or_foreign_evidence_ref:{ref[:40]}"
    if c.field is None and c.value is None:
        return "unstructured_material_claim" if require_structured else None
    if c.field is None or c.value is None:
        return "claim_needs_both_field_and_value"
    tool, _, path = c.field.partition(".")
    for ref in c.evidence_refs:
        e = evidence[ref]
        if e["tool"] != tool:
            continue
        ok, actual = lookup(e["data"], path)
        if ok:
            return None if _eq(actual, c.value) else f"value_mismatch:{c.field} stated={c.value!r} actual={actual!r}"
    return f"field_not_in_cited_evidence:{c.field}"


def validate_llm_brief(b: LLMBrief, *, inv_id: str, evidence: dict, retrieved_policies: dict, retrieved_precedents: dict,
                       predicates: dict, known_ids: set[str]) -> tuple[LLMBrief, list[str], dict]:
    """Return (pruned brief containing only valid items, error list, stats)."""
    errors: list[str] = []
    total = bad = 0

    def keep(claims, label):
        nonlocal total, bad
        good = []
        for c in claims:
            total += 1
            err = check_claim(c, inv_id, evidence)
            if err:
                bad += 1
                errors.append(f"{label}:{err}")
            else:
                good.append(c)
        return good

    ki, su, co = keep(b.key_indicators, "key_indicator"), keep(b.supporting, "supporting"), keep(b.contradicting, "contradicting")
    pols = []
    for p in b.policies:
        total += 1
        rec = retrieved_policies.get(p.policy_id)
        if rec is None:
            bad += 1; errors.append(f"policy_not_retrieved:{p.policy_id}")
        elif not predicates.get(p.policy_id, False):
            bad += 1; errors.append(f"policy_condition_not_supported:{p.policy_id}")
        else:
            pols.append(p)
    precs = []
    for p in b.precedents:
        total += 1
        rec = retrieved_precedents.get(p.case_id)
        if rec is None:
            bad += 1; errors.append(f"precedent_not_retrieved:{p.case_id}")
        elif rec["verified_outcome"] != p.verified_outcome:
            bad += 1; errors.append(f"precedent_outcome_misstated:{p.case_id}")
        else:
            precs.append(p)
    texts = [b.justification] + [c.text for c in b.key_indicators + b.supporting + b.contradicting]
    texts += [p.applies_because for p in b.policies] + [p.relevance for p in b.precedents]
    for t in texts:
        for tok in ID_RE.findall(t or ""):
            if tok not in known_ids:
                total += 1; bad += 1; errors.append(f"unknown_id_in_text:{tok}")
    pruned = LLMBrief(key_indicators=ki, supporting=su, contradicting=co, policies=pols, precedents=precs,
                      justification=b.justification)
    return pruned, errors, dict(total=total, invalid=bad)
