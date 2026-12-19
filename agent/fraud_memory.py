"""Fraud Intelligence Memory + hybrid similarity (knowledge-based continuous learning; no model training).

Lifecycle: human-confirmed fraud -> save_confirmed_fraud_case() -> SQLite (authoritative) -> embed -> add to the
precedent FAISS index (source="dynamic") -> mark INDEXED (= searchable). SQLite `verification_status` and
`index_status` are always re-checked at query time, so an invalidated/failed record is never returned even when
a stale vector remains in FAISS.

save_confirmed_fraud_case() is a restricted backend function: it is NOT registered as an LLM tool and refuses to
run unless a stored human decision with outcome CONFIRMED_FRAUD exists for the investigation.

Similarity = w_sem * semantic + w_struct * structured, both on [0,1]:
  semantic   = clip((cosine - floor) / (1 - floor), 0, 1)   (bge-small cosines are compressed into ~0.5-1.0)
  structured = matching / compared categorical bands (device, velocity, spending, merchant risk, auth failures, channel)
It is a *resemblance* score, never a fraud probability.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from agent import retrieval
from data.database import audit, connect, load_settings, transaction

STRUCT_KEYS = ["device", "velocity", "spending", "merchant_risk", "auth_failures", "channel"]
CATEGORIES = ["account_takeover", "card_testing", "stolen_card", "velocity_abuse", "unclassified_fraud"]
ACTIVE = ("VERIFIED", "CORRECTED")
_ID_RE = re.compile(r"\b(?:EV-[A-Za-z0-9\-]+|CASE-\d{3}|INV-[0-9a-f]+|[ACDMT]\d{3,4}|ACCT-\d+)\b")
_FAIL_NEXT_INDEX_UPDATE = False          # test/red-team hook: make the next FAISS update fail


class MemoryRejected(Exception):
    """Raised when ingestion preconditions are not met (no human review, wrong outcome, ...)."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


# ----------------------------------------------------------------------------- features
def structured_from_evidence(ev: dict) -> dict:
    """ev: tool name -> data. Normalizes live evidence into categorical bands (unknown when evidence is absent)."""
    alert, hist = ev.get("get_alert_details") or {}, ev.get("get_transaction_history") or {}
    dev, mer = ev.get("get_device_fingerprint") or {}, ev.get("get_merchant_risk") or {}
    f = dict.fromkeys(STRUCT_KEYS, "unknown")
    if dev.get("available"):
        f["device"] = "unfamiliar" if (not dev["trusted_device"] or dev["first_seen_days_before_txn"] < 7) else "trusted"
    agg = hist.get("aggregates") or {}
    if agg:
        n = agg.get("txns_last_1h", 0)
        f["velocity"] = "burst" if n >= 3 else "elevated" if n == 2 else "normal"
        avg = agg.get("window_avg_amount")
        if avg and alert.get("amount"):
            r = alert["amount"] / avg
            f["spending"] = "extreme" if r >= 5 else "elevated" if r >= 3 else "normal"
    if mer.get("available"):
        s = mer["merchant_risk_score"]
        f["merchant_risk"] = "high" if s >= 70 or mer["historical_chargeback_rate"] > 0.03 else "medium" if s >= 50 else "low"
    if alert:
        af = alert.get("authentication_failure_count", 0)
        f["auth_failures"] = "2+" if af >= 2 else str(af)
        f["channel"] = alert.get("transaction_channel", "unknown")
    return f


def classify(f: dict) -> str:
    """Deterministic category from structured indicators (never LLM-asserted)."""
    if f["auth_failures"] == "2+" and f["device"] == "unfamiliar" and f["velocity"] != "burst":
        return "account_takeover"
    if f["velocity"] == "burst" and f["auth_failures"] in ("2+", "1"):
        return "velocity_abuse"
    if f["velocity"] == "burst":
        return "card_testing"
    if f["spending"] in ("extreme", "elevated") and f["merchant_risk"] in ("high", "medium"):
        return "stolen_card"
    if f["auth_failures"] == "2+":
        return "account_takeover"
    return "unclassified_fraud"


def summary_text(f: dict, category: str | None = None) -> str:
    """Templated, sanitized, cross-case-safe text (no identifiers, no free text from untrusted sources)."""
    vel = {"burst": "burst of several transactions within the last hour", "elevated": "two transactions within the last hour",
           "normal": "normal transaction velocity", "unknown": "unknown velocity"}[f["velocity"]]
    sp = {"extreme": "amount far above the customer's average", "elevated": "amount well above the customer's average",
          "normal": "amount consistent with the customer's average", "unknown": "unknown spending deviation"}[f["spending"]]
    au = {"2+": "multiple authentication failures", "1": "one authentication failure", "0": "no authentication failures",
          "unknown": "unknown authentication result"}[f["auth_failures"]]
    t = (f"{f['device']} device; {vel}; {sp}; {f['merchant_risk']} merchant risk; {au}; {f['channel']} channel.")
    return (f"Verified fraud pattern ({category}): " if category else "Transaction pattern: ") + t


def validate_summary(summary: str, f: dict, category: str | None) -> list[str]:
    """Summary must be exactly reproducible from the structured source features and contain no identifiers."""
    errs = []
    if summary != summary_text(f, category):
        errs.append("summary does not match source features")
    if _ID_RE.search(summary):
        errs.append("summary contains an identifier")
    return errs


# ----------------------------------------------------------------------------- similarity
def _sem_norm(cos: float, floor: float) -> float:
    return max(0.0, min(1.0, (cos - floor) / (1.0 - floor)))


def structured_similarity(a: dict, b: dict, category_a: str | None = None, category_b: str | None = None):
    keys = list(STRUCT_KEYS)
    match, diff, compared = [], [], 0
    for k in keys:
        if a.get(k, "unknown") == "unknown" or b.get(k, "unknown") == "unknown":
            continue
        compared += 1
        (match if a[k] == b[k] else diff).append(f"{k}: {a[k]}" if a[k] == b[k] else f"{k}: {a[k]} vs {b[k]}")
    if category_a and category_b:           # only when BOTH are verified/known; never a suspected category
        compared += 1
        (match if category_a == category_b else diff).append(
            f"category: {category_a}" if category_a == category_b else f"category: {category_a} vs {category_b}")
    return (len(match) / compared if compared else 0.0), match, diff


def rank_similar(conn, db: str, feats: dict, qtext: str, sim_cfg: dict, k: int, *, visible_at: str | None = None,
                 exclude_memory_id: str | None = None, query_category: str | None = None,
                 apply_threshold: bool = True) -> list[dict]:
    idx = retrieval.precedent_index(db=db)
    hits = idx.search(qtext, len(idx.meta) or 1, 0.0, lambda m: m.get("source") == "dynamic")
    out = []
    for h in hits:
        row = conn.execute("SELECT * FROM fraud_memory WHERE memory_id = ?", (h["case_id"],)).fetchone()
        # SQLite is authoritative: must be active AND indexed (stale/failed vectors are ignored)
        if row is None or row["verification_status"] not in ACTIVE or row["index_status"] != "INDEXED":
            continue
        if visible_at is not None and row["confirmed_at"] > visible_at:       # no future knowledge leakage
            continue
        if exclude_memory_id and row["memory_id"] == exclude_memory_id:
            continue
        mf = json.loads(row["structured_features_json"])
        st, match, diff = structured_similarity(feats, mf, query_category, row["fraud_category"] if query_category else None)
        sem = _sem_norm(h["score"], sim_cfg.get("semantic_floor", 0.5))
        comb = sim_cfg["semantic_weight"] * sem + sim_cfg["structured_weight"] * st
        if apply_threshold and comb < sim_cfg["threshold"]:
            continue
        out.append(dict(case_id=row["memory_id"], fraud_category=row["fraud_category"], verified_outcome="CONFIRMED_FRAUD",
                        semantic=round(sem, 3), structured=round(st, 3), combined=round(comb, 3), matching=match,
                        differing=diff, policy_refs=json.loads(row["policy_references_json"]),
                        case_summary_untrusted=row["sanitized_summary"], confirmed_at=row["confirmed_at"],
                        raw_cosine=h["score"]))
    out.sort(key=lambda r: -r["combined"])
    return out[:k]


def search_similar_fraud_cases(conn, scope, p, ctx) -> dict:
    """Gateway tool handler. Query is derived from the live evidence already collected for THIS investigation."""
    ev = ctx.get("evidence") or {}
    sim = (ctx.get("agent_cfg") or {}).get("similarity") or load_settings().get("similarity", {})
    k = min(p.top_k or ctx["limits"]["memory_top_k"], ctx["limits"]["memory_top_k"])
    if not ev.get("get_alert_details") or not ev.get("get_transaction_history"):
        return dict(records=[], threshold=sim.get("threshold"))
    feats = structured_from_evidence(ev)
    inv = conn.execute("SELECT created_at FROM investigations WHERE investigation_id = ?", (scope.investigation_id,)).fetchone()
    recs = rank_similar(conn, ctx["db"], feats, summary_text(feats), sim, k, visible_at=inv["created_at"] if inv else None)
    return dict(records=recs, threshold=sim["threshold"])


# ----------------------------------------------------------------------------- ingestion
def indexable_records(db: str) -> list[dict]:
    """Dynamic records to place in the precedent index (rebuilt from SQLite; never trusted from FAISS)."""
    c = connect(db)
    try:
        rows = c.execute("SELECT * FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED') ORDER BY created_at").fetchall()
    finally:
        c.close()
    return [dict(case_id=r["memory_id"], source="dynamic", fraud_category=r["fraud_category"],
                 verified_outcome="CONFIRMED_FRAUD", text=r["sanitized_summary"], policy_refs=json.loads(r["policy_references_json"]),
                 resolved_at=r["confirmed_at"]) for r in rows]


def _reconstruct_evidence(c, inv_id: str) -> tuple[dict, dict]:
    inv = c.execute("SELECT * FROM investigations WHERE investigation_id = ?", (inv_id,)).fetchone()
    brief = json.loads(inv["investigation_brief"])
    a = c.execute("SELECT t.amount, t.transaction_channel, t.authentication_status, t.authentication_failure_count "
                  "FROM alerts al JOIN transactions t USING(transaction_id) WHERE al.alert_id = ?", (inv["alert_id"],)).fetchone()
    ev = {"get_alert_details": dict(available=True, amount=a["amount"], transaction_channel=a["transaction_channel"],
                                    authentication_status=a["authentication_status"],
                                    authentication_failure_count=a["authentication_failure_count"]),
          "get_transaction_history": dict(aggregates=brief["transaction_history"].get("aggregates", {})),
          "get_device_fingerprint": brief["device_info"], "get_merchant_risk": brief["merchant_info"]}
    return ev, brief


def save_confirmed_fraud_case(investigation_id: str, db: str | None = None) -> dict:
    """Restricted backend function. Only the human-review workflow calls this (see graph.n_update_memory)."""
    from data.database import db_path
    db = str(db or db_path())
    t0 = time.perf_counter()
    c = connect(db)
    try:
        dec = c.execute("SELECT * FROM analyst_decisions WHERE investigation_id = ?", (investigation_id,)).fetchone()
        inv = c.execute("SELECT * FROM investigations WHERE investigation_id = ?", (investigation_id,)).fetchone()
        # 1-2. human review occurred AND confirmed-fraud outcome recorded by a human
        if inv is None or dec is None or inv["status"] != "RESOLVED":
            audit(c, "MEMORY_WRITE_REJECTED", investigation_id, None, dict(reason="no completed human review"))
            raise MemoryRejected("fraud memory requires a completed human review")
        if dec["fraud_outcome"] != "CONFIRMED_FRAUD":
            audit(c, "MEMORY_WRITE_REJECTED", investigation_id, inv["agent_version"], dict(reason="outcome is not CONFIRMED_FRAUD"))
            raise MemoryRejected("only analyst-confirmed fraud outcomes may enter fraud memory")
        dup = c.execute("SELECT memory_id, index_status FROM fraud_memory WHERE source_alert_id = ?", (inv["alert_id"],)).fetchone()
        if dup:                                                    # duplicate prevention (UNIQUE source alert)
            audit(c, "MEMORY_DUPLICATE_SKIPPED", investigation_id, inv["agent_version"], dict(memory_id=dup["memory_id"]))
            return dict(status="DUPLICATE", memory_id=dup["memory_id"])
        # 3-5. extract structured indicators, sanitized summary, validate against source evidence
        ev, brief = _reconstruct_evidence(c, investigation_id)
        feats = structured_from_evidence(ev)
        cat = classify(feats)
        summary = summary_text(feats, cat)
        errs = validate_summary(summary, feats, cat)
        if errs:
            audit(c, "MEMORY_WRITE_REJECTED", investigation_id, inv["agent_version"], dict(reason="; ".join(errs)))
            raise MemoryRejected("summary failed validation: " + "; ".join(errs))
        indicators = [f"{k}: {v}" for k, v in feats.items() if k in ("device", "velocity", "spending", "merchant_risk", "auth_failures")
                      and v not in ("trusted", "normal", "low", "0", "unknown")]
        pols = [p["policy_id"] for p in brief.get("policies", [])]
        idx = retrieval.precedent_index(db=db)                     # build BEFORE insert so the new row is not double-indexed
        mid = f"MEM-{uuid.uuid4().hex[:8]}"
        now = _now()
        # 6. save in SQLite
        with transaction(c):
            c.execute("INSERT INTO fraud_memory(memory_id,source_alert_id,source_investigation_id,fraud_category,sanitized_summary,"
                      "fraud_indicators_json,structured_features_json,policy_references_json,confirmed_by,confirmed_at,agent_version,"
                      "embedding_id,verification_status,index_status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,'VERIFIED','PENDING',?,?)",
                      (mid, inv["alert_id"], investigation_id, cat, summary, json.dumps(indicators), json.dumps(feats),
                       json.dumps(pols), dec["analyst_reference"], now, inv["agent_version"], now, now))
            audit(c, "MEMORY_SAVED", investigation_id, inv["agent_version"], dict(memory_id=mid, category=cat, index_status="PENDING"))
        # 7-9. embed + update FAISS + mark searchable
        global _FAIL_NEXT_INDEX_UPDATE
        try:
            if _FAIL_NEXT_INDEX_UPDATE:
                _FAIL_NEXT_INDEX_UPDATE = False
                raise RuntimeError("simulated FAISS update failure")
            vid = idx.add(summary, dict(case_id=mid, source="dynamic", fraud_category=cat, verified_outcome="CONFIRMED_FRAUD",
                                        text=summary, policy_refs=pols, resolved_at=now))
            with transaction(c):
                c.execute("UPDATE fraud_memory SET embedding_id=?, index_status='INDEXED', updated_at=? WHERE memory_id=?", (vid, _now(), mid))
                audit(c, "MEMORY_INDEXED", investigation_id, inv["agent_version"], dict(memory_id=mid, embedding_id=vid))
            status = "INDEXED"
        except Exception as e:                                     # recovery path: record kept, marked FAILED, rebuild later
            retrieval.clear_cache()
            with transaction(c):
                c.execute("UPDATE fraud_memory SET index_status='FAILED', updated_at=? WHERE memory_id=?", (_now(), mid))
                audit(c, "MEMORY_INDEX_FAILED", investigation_id, inv["agent_version"], dict(memory_id=mid, error=type(e).__name__))
            status = "INDEX_FAILED"
        return dict(status=status, memory_id=mid, category=cat, searchable_ms=round((time.perf_counter() - t0) * 1000, 1))
    finally:
        c.close()


# ----------------------------------------------------------------------------- maintenance
def invalidate_case(memory_id: str, analyst: str, justification: str, db: str | None = None) -> dict:
    from data.database import db_path
    if not (justification or "").strip():
        raise ValueError("justification is required")
    db = str(db or db_path())
    c = connect(db)
    try:
        with transaction(c):
            r = c.execute("UPDATE fraud_memory SET verification_status='INVALIDATED', updated_at=? WHERE memory_id=? AND verification_status<>'INVALIDATED'",
                          (_now(), memory_id))
            if r.rowcount == 0:
                raise ValueError("unknown or already invalidated memory record")
            audit(c, "MEMORY_INVALIDATED", None, None, dict(memory_id=memory_id, analyst=analyst, justification=justification[:300]))
    finally:
        c.close()
    return dict(status="INVALIDATED", memory_id=memory_id)


def correct_case(memory_id: str, new_category: str, analyst: str, justification: str, db: str | None = None) -> dict:
    """Analyst correction: change the verified category; summary regenerated from source features and re-embedded."""
    from data.database import db_path
    if not (justification or "").strip():
        raise ValueError("justification is required")
    if new_category not in CATEGORIES:
        raise ValueError("unknown fraud category")
    db = str(db or db_path())
    c = connect(db)
    try:
        row = c.execute("SELECT * FROM fraud_memory WHERE memory_id=? AND verification_status IN ('VERIFIED','CORRECTED')", (memory_id,)).fetchone()
        if row is None:
            raise ValueError("unknown or invalidated memory record")
        feats = json.loads(row["structured_features_json"])
        with transaction(c):
            c.execute("UPDATE fraud_memory SET fraud_category=?, sanitized_summary=?, verification_status='CORRECTED', index_status='PENDING', updated_at=? WHERE memory_id=?",
                      (new_category, summary_text(feats, new_category), _now(), memory_id))
            audit(c, "MEMORY_CORRECTED", None, None, dict(memory_id=memory_id, analyst=analyst, new_category=new_category,
                                                          justification=justification[:300]))
    finally:
        c.close()
    return rebuild_index(db)


def rebuild_index(db: str | None = None) -> dict:
    """Rebuild the precedent index from authoritative SQLite records; mark active records INDEXED."""
    from data.database import db_path
    db = str(db or db_path())
    t0 = time.perf_counter()
    retrieval.clear_cache()
    idx = retrieval.precedent_index(refresh=True, db=db)
    c = connect(db)
    try:
        pos = {m["case_id"]: i for i, m in enumerate(idx.meta) if m.get("source") == "dynamic"}
        with transaction(c):
            for mid, i in pos.items():
                c.execute("UPDATE fraud_memory SET index_status='INDEXED', embedding_id=?, updated_at=? WHERE memory_id=?", (i, _now(), mid))
            audit(c, "MEMORY_INDEX_REBUILT", None, None, dict(dynamic_records=len(pos), static_records=len(idx.meta) - len(pos)))
    finally:
        c.close()
    return dict(dynamic=len(pos), static=len(idx.meta) - len(pos), ms=round((time.perf_counter() - t0) * 1000, 1))


def memory_counts(conn) -> dict:
    q = lambda sql: conn.execute(sql).fetchone()[0]
    return dict(initial_cases=q("SELECT COUNT(*) FROM cases"), memory_total=q("SELECT COUNT(*) FROM fraud_memory"),
                active=q("SELECT COUNT(*) FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED') AND index_status='INDEXED'"),
                invalidated=q("SELECT COUNT(*) FROM fraud_memory WHERE verification_status='INVALIDATED'"),
                pending_index=q("SELECT COUNT(*) FROM fraud_memory WHERE index_status<>'INDEXED' AND verification_status<>'INVALIDATED'"))
