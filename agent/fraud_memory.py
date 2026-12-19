"""Fraud Intelligence Memory + hybrid similarity.

save_confirmed_fraud_case() is a RESTRICTED backend function, called only by the human-review workflow after a
persisted analyst decision with fraud_outcome=CONFIRMED_FRAUD. It is NOT in the gateway tool registry (tested).
Nothing here uses an LLM: indicators come from tool evidence, the summary is templated, the verified status comes
from the human decision. SQLite is authoritative; FAISS is a rebuildable cache.

Similarity (NOT a fraud probability):
  semantic   = max(0, cosine) of L2-normalised embeddings, in [0,1]
  structured = mean per-feature agreement in [0,1] over features known on BOTH sides
               (ordinal buckets: 1 - |i-j|/(n-1); categorical: equality). fraud_category is skipped on the query side.
  combined   = w_sem*semantic + w_struct*structured   (defaults 0.60 / 0.40), kept only if >= threshold.
"""
from __future__ import annotations

import json
import re
import time
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from agent import retrieval as R
from agent import risk_engine as RE
from agent import tools as T
from data.database import audit, connect, db_path, load_agent_config, load_settings, transaction

ACTIVE = ("VERIFIED", "CORRECTED")
CATEGORIES = ["account_takeover", "card_testing", "stolen_card", "velocity_abuse", "unclassified_fraud"]
ORDINAL = {
    "device_rep_bucket": ["low", "mid", "high"],
    "velocity_bucket": ["none", "some", "burst"],
    "spend_bucket": ["normal", "elevated", "high", "extreme"],
    "merchant_cat": ["low", "medium", "high"],
    "auth_bucket": ["none", "one", "multiple"],
}
CATEGORICAL = ["device_trusted", "channel", "fraud_category"]
LABEL = {
    ("device_trusted", True): "trusted device", ("device_trusted", False): "unfamiliar untrusted device",
    ("device_rep_bucket", "low"): "low device reputation", ("device_rep_bucket", "mid"): "moderate device reputation",
    ("device_rep_bucket", "high"): "high device reputation",
    ("velocity_bucket", "none"): "no recent transaction burst", ("velocity_bucket", "some"): "a few recent transactions",
    ("velocity_bucket", "burst"): "burst of transactions within one hour",
    ("spend_bucket", "normal"): "amount in line with normal spending", ("spend_bucket", "elevated"): "amount moderately above normal",
    ("spend_bucket", "high"): "amount well above normal", ("spend_bucket", "extreme"): "amount far above normal",
    ("auth_bucket", "none"): "authentication succeeded without failures", ("auth_bucket", "one"): "one authentication failure",
    ("auth_bucket", "multiple"): "multiple authentication failures",
}
VOCAB = set(LABEL.values())


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ feature extraction (backend, evidence-based)
def _ctx(db) -> dict:
    s = load_settings()
    return dict(limits=s["limits"], retrieval=s["retrieval"], db=str(db), agent={})


def collect_evidence(conn, scope, db) -> dict:
    """Same handlers the tools use, called by backend code with the TRUSTED scope (no LLM input anywhere)."""
    ctx = _ctx(db)
    return {"get_alert_details": T.get_alert_details(conn, scope, None, ctx),
            "get_transaction_history": T.get_transaction_history(conn, scope, T.HistoryParams(), ctx),
            "get_device_fingerprint": T.get_device_fingerprint(conn, scope, None, ctx),
            "get_merchant_risk": T.get_merchant_risk(conn, scope, None, ctx)}


def structured_features(ev: dict) -> dict:
    f = RE.features_from(ev)
    out: dict = {}
    if "device_trusted" in f:
        out["device_trusted"] = bool(f["device_trusted"])
        out["device_rep_bucket"] = "low" if f["device_rep"] < 40 else "mid" if f["device_rep"] < 70 else "high"
    if "txns_last_1h" in f:
        n = f["txns_last_1h"]
        out["velocity_bucket"] = "none" if n == 0 else "some" if n < 3 else "burst"
        out["small_attempts_1h"] = f["small_attempts_1h"]
    r = f.get("amount_ratio")
    if r is not None:
        out["spend_bucket"] = "normal" if r < 1.5 else "elevated" if r < 3 else "high" if r < 5 else "extreme"
    if "merchant_risk" in f:
        m = f["merchant_risk"]
        out["merchant_cat"] = "low" if m < 35 else "medium" if m < 70 else "high"
    if "auth_failures" in f:
        a = f["auth_failures"]
        out["auth_bucket"] = "none" if a == 0 else "one" if a == 1 else "multiple"
    if "channel" in f:
        out["channel"] = f["channel"]
    return out


def derive_category(f: dict) -> str:
    """Deterministic category from evidence indicators (not an LLM guess, not a verified taxonomy)."""
    untrusted = f.get("device_trusted") is False
    if f.get("auth_bucket") == "multiple" and untrusted:
        return "account_takeover"
    if f.get("velocity_bucket") == "burst" and f.get("small_attempts_1h", 0) >= 2:
        return "card_testing"
    if f.get("velocity_bucket") == "burst":
        return "velocity_abuse"
    if f.get("spend_bucket") in ("high", "extreme") and untrusted:
        return "stolen_card"
    return "unclassified_fraud"


def describe(f: dict) -> str:
    phrases = [LABEL[(k, f[k])] for k in ("device_trusted", "device_rep_bucket", "velocity_bucket", "spend_bucket",
                                          "auth_bucket") if k in f and (k, f[k]) in LABEL]
    if "merchant_cat" in f:
        phrases.append(f"{f['merchant_cat']}-risk merchant category")
    if "channel" in f:
        phrases.append(f"{f['channel']} channel")
    return ", ".join(phrases)


def query_text(f: dict) -> str:
    return f"Pattern: {describe(f)}."


def memory_summary(f: dict, category: str) -> str:
    return f"Pattern: {describe(f)}. Verified category: {category.replace('_', ' ')}."


def indicator_list(ev: dict, version: str) -> tuple[list[dict], list[str]]:
    A = RE.assess({k: v for k, v in ev.items() if v}, load_agent_config(version))
    inds = [dict(code=i.code, severity=i.severity, label=i.detail) for i in A.indicators]
    pols = sorted({RE.POLICY_OF[i.code] for i in A.indicators} | ({"FP-009"}))
    return inds, pols


def validate_summary(summary: str, f: dict, scope, ev: dict) -> list[str]:
    """Validate the sanitized summary against source evidence; returns problems (empty = valid)."""
    errs = []
    if len(summary) > 420:
        errs.append("summary too long")
    for token in (scope.customer_id, scope.transaction_id, scope.alert_id, scope.merchant_id, scope.device_id):
        if token and token in summary:
            errs.append("summary contains a source entity identifier")
    mer = ev.get("get_merchant_risk") or {}
    note = (ev.get("get_alert_details") or {}).get("transaction_note_untrusted", "")
    for untrusted in (mer.get("merchant_name_untrusted", ""), note):
        if untrusted and untrusted[:20] in summary:
            errs.append("summary contains untrusted text")
    m = re.fullmatch(r"Pattern: (.+)\. Verified category: ([a-z ]+)\.", summary)      # whole string must match the template
    if not m:
        errs.append("summary does not match the controlled template")
        return errs
    if m.group(2).replace(" ", "_") not in CATEGORIES:
        errs.append("unknown fraud category in summary")
    for part in [p.strip() for p in m.group(1).split(",")]:
        if part not in VOCAB and not re.fullmatch(r"(low|medium|high)-risk merchant category|\w+ channel", part):
            errs.append(f"phrase outside controlled vocabulary: {part[:40]}")
    if describe(f) not in summary:
        errs.append("summary does not match extracted features")
    return errs


# ------------------------------------------------------------------ similarity
def structured_similarity(q: dict, m: dict) -> tuple[float, list[str], list[str]]:
    scores, match, diff = [], [], []
    for k, order in ORDINAL.items():
        if k in q and k in m:
            i, j = order.index(q[k]), order.index(m[k])
            s = 1 - abs(i - j) / (len(order) - 1)
            scores.append(s)
            (match if s == 1 else diff).append(LABEL.get((k, m[k]), str(m[k])) if s == 1 else
                                              f"{LABEL.get((k, q[k]), q[k])} (memory: {LABEL.get((k, m[k]), m[k])})")
    for k in CATEGORICAL:
        if k in q and k in m and q[k] is not None:
            eq = q[k] == m[k]
            scores.append(1.0 if eq else 0.0)
            txt = LABEL.get((k, m[k]), f"{m[k]} channel" if k == "channel" else str(m[k]))
            (match if eq else diff).append(txt if eq else f"{LABEL.get((k, q[k]), q[k])} (memory: {txt})")
    return (sum(scores) / len(scores) if scores else 0.0), match, diff


def hybrid_search(conn, db, qf: dict, as_of: str, sim_cfg: dict, top_k: int) -> list[dict]:
    """SQLite verification_status is the authoritative filter; stale FAISS vectors are ignored."""
    rows = {r["memory_id"]: r for r in conn.execute(
        "SELECT * FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED') AND index_status='INDEXED'")}
    if not rows:
        return []
    idx = R.precedent_index(db)
    hits = idx.search(query_text(qf), k=100000, min_score=-1.0, predicate=lambda m: m.get("source") == "dynamic")
    out, seen = [], set()
    for h in hits:
        row = rows.get(h["memory_id"])
        if row is None or h["memory_id"] in seen or h["summary_hash"] != R.summary_hash(row["sanitized_summary"]):
            continue                                   # invalidated / stale vector / old text
        feats = json.loads(row["structured_features_json"])
        if feats.get("source_transaction_ts", "") >= as_of:
            continue                                   # no future leakage
        seen.add(h["memory_id"])
        sem = max(0.0, float(h["score"]))
        st, match, diff = structured_similarity(qf, feats)
        comb = sim_cfg["semantic_weight"] * sem + sim_cfg["structured_weight"] * st
        if comb >= sim_cfg["threshold"]:
            out.append(dict(case_id=row["memory_id"], fraud_category=row["fraud_category"], verified_outcome="CONFIRMED_FRAUD",
                            combined=round(comb, 3), semantic=round(sem, 3), structured=round(st, 3), matching=match,
                            differing=diff, policy_refs=json.loads(row["policy_references_json"]),
                            summary=row["sanitized_summary"], source="dynamic", confirmed_at=row["confirmed_at"]))
    out.sort(key=lambda r: -r["combined"])
    return out[:top_k]


def search_similar_fraud_cases_handler(conn, scope, p, ctx) -> dict:
    """Gateway tool handler. Query features come from the trusted scope, never from LLM parameters."""
    cfg = ctx.get("agent") or {}
    sim = cfg.get("similarity", {"semantic_weight": 0.6, "structured_weight": 0.4, "threshold": 0.8})
    k = ctx["limits"].get("memory_top_k", 3)
    qf = structured_features(collect_evidence(conn, scope, ctx["db"]))
    recs = hybrid_search(conn, ctx["db"], qf, scope.as_of, sim, k)
    return dict(records=recs, min_combined=sim["threshold"],
                note="Historical similarity supports investigation but does not establish fraud.")


# ------------------------------------------------------------------ restricted write path
def _reject(conn, inv, reason, version=None):
    audit(conn, "MEMORY_WRITE_REJECTED", inv, version, dict(reason=reason))
    return dict(status="REJECTED", reason=reason)


def save_confirmed_fraud_case(investigation_id: str, db: Optional[str] = None) -> dict:
    """Restricted backend function. Requires a persisted human decision with fraud_outcome=CONFIRMED_FRAUD."""
    from agent.security import build_scope            # local import: security registers this module's tool
    db = str(db or db_path())
    conn = connect(db)
    try:
        inv = conn.execute("SELECT * FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
        if inv is None:
            return _reject(conn, investigation_id, "unknown investigation")
        dec = conn.execute("SELECT * FROM analyst_decisions WHERE investigation_id=?", (investigation_id,)).fetchone()
        if dec is None or inv["status"] != "RESOLVED":
            return _reject(conn, investigation_id, "no completed human review", inv["agent_version"])
        if dec["fraud_outcome"] != "CONFIRMED_FRAUD":
            return _reject(conn, investigation_id, f"fraud outcome is {dec['fraud_outcome']}, not CONFIRMED_FRAUD", inv["agent_version"])
        if conn.execute("SELECT 1 FROM fraud_memory WHERE source_alert_id=?", (inv["alert_id"],)).fetchone():
            audit(conn, "MEMORY_DUPLICATE_PREVENTED", investigation_id, inv["agent_version"], dict(alert_id=inv["alert_id"]))
            return dict(status="DUPLICATE")
        t0 = time.perf_counter()
        scope = build_scope(conn, inv["alert_id"], investigation_id, inv["agent_version"])
        ev = collect_evidence(conn, scope, db)
        feats = structured_features(ev)
        category = derive_category(feats)
        summary = memory_summary(feats, category)
        errs = validate_summary(summary, feats, scope, ev)
        if errs:
            return _reject(conn, investigation_id, "summary validation failed: " + "; ".join(errs[:3]), inv["agent_version"])
        inds, pols = indicator_list(ev, inv["agent_version"])
        stored = dict(feats, fraud_category=category, source_transaction_ts=scope.as_of)
        with transaction(conn):
            n = conn.execute("SELECT COUNT(*) n FROM fraud_memory").fetchone()["n"]
            mid = f"MEM-{n + 1:04d}"
            now = _now()
            try:
                conn.execute("INSERT INTO fraud_memory(memory_id,source_alert_id,source_investigation_id,fraud_category,sanitized_summary,"
                             "fraud_indicators_json,structured_features_json,policy_references_json,confirmed_by,confirmed_at,agent_version,"
                             "embedding_id,verification_status,index_status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,'VERIFIED','PENDING',?,?)",
                             (mid, inv["alert_id"], investigation_id, category, summary, json.dumps(inds), json.dumps(stored),
                              json.dumps(pols), dec["analyst_reference"], dec["reviewed_at"], inv["agent_version"], now, now))
            except sqlite3.IntegrityError:
                return dict(status="DUPLICATE")
            audit(conn, "MEMORY_RECORD_SAVED", investigation_id, inv["agent_version"],
                  dict(memory_id=mid, category=category, confirmed_by=dec["analyst_reference"]))
        res = index_record(mid, db)
        res.update(memory_id=mid, category=category, searchable_ms=round((time.perf_counter() - t0) * 1000))
        audit(conn, "MEMORY_SEARCHABLE", investigation_id, inv["agent_version"],
              dict(memory_id=mid, index_status=res["index_status"], ms=res["searchable_ms"]))
        return res
    finally:
        conn.close()


def index_record(memory_id: str, db: Optional[str] = None) -> dict:
    """Embed + add to the precedent FAISS index. On failure the SQLite record stays VERIFIED but index_status=FAILED."""
    db = str(db or db_path())
    conn = connect(db)
    try:
        row = conn.execute("SELECT * FROM fraud_memory WHERE memory_id=?", (memory_id,)).fetchone()
        if row is None or row["verification_status"] not in ACTIVE:
            return dict(status="SKIPPED", index_status="N/A")
        try:
            idx = R.precedent_index(db)
            vid = idx.add(row["sanitized_summary"], R.dynamic_meta(row))
            _maybe_save(idx, db)
            conn.execute("UPDATE fraud_memory SET embedding_id=?, index_status='INDEXED', updated_at=? WHERE memory_id=?",
                         (vid, _now(), memory_id))
            return dict(status="SAVED", index_status="INDEXED")
        except Exception as e:
            conn.execute("UPDATE fraud_memory SET index_status='FAILED', updated_at=? WHERE memory_id=?", (_now(), memory_id))
            audit(conn, "MEMORY_INDEX_FAILED", row["source_investigation_id"], row["agent_version"],
                  dict(memory_id=memory_id, error=type(e).__name__))
            return dict(status="SAVED_NOT_INDEXED", index_status="FAILED", error=type(e).__name__)
    finally:
        conn.close()


def _maybe_save(idx, db):
    if str(db) == str(db_path()):
        idx.save(R.indexes_dir())


# ------------------------------------------------------------------ analyst corrections / lifecycle
def _need(justification, analyst):
    if not (justification or "").strip():
        raise ValueError("justification is required")
    if not (analyst or "").strip():
        raise ValueError("analyst reference is required")


def invalidate_case(memory_id: str, justification: str, analyst: str, db: Optional[str] = None) -> dict:
    """Authoritative flip in SQLite; retrieval filters on it even if the vector remains in FAISS."""
    _need(justification, analyst)
    conn = connect(str(db or db_path()))
    try:
        with transaction(conn):
            r = conn.execute("SELECT * FROM fraud_memory WHERE memory_id=?", (memory_id,)).fetchone()
            if r is None:
                raise ValueError("unknown memory record")
            conn.execute("UPDATE fraud_memory SET verification_status='INVALIDATED', updated_at=? WHERE memory_id=?", (_now(), memory_id))
            audit(conn, "CASE_INVALIDATED", r["source_investigation_id"], r["agent_version"],
                  dict(memory_id=memory_id, by=analyst, justification=justification[:300]))
        return dict(status="INVALIDATED", memory_id=memory_id)
    finally:
        conn.close()


def correct_case(memory_id: str, new_category: str, justification: str, analyst: str, db: Optional[str] = None) -> dict:
    """Analyst correction of the derived fraud category; summary regenerated from stored features and re-indexed."""
    _need(justification, analyst)
    if new_category not in CATEGORIES:
        raise ValueError("invalid fraud category")
    db = str(db or db_path())
    conn = connect(db)
    try:
        with transaction(conn):
            r = conn.execute("SELECT * FROM fraud_memory WHERE memory_id=?", (memory_id,)).fetchone()
            if r is None:
                raise ValueError("unknown memory record")
            if r["verification_status"] == "INVALIDATED":
                raise ValueError("invalidated records cannot be corrected; they stay out of retrieval")
            feats = json.loads(r["structured_features_json"])
            feats["fraud_category"] = new_category
            conn.execute("UPDATE fraud_memory SET fraud_category=?, sanitized_summary=?, structured_features_json=?, "
                         "verification_status='CORRECTED', index_status='PENDING', updated_at=? WHERE memory_id=?",
                         (new_category, memory_summary({k: v for k, v in feats.items() if k in ORDINAL or k in ("device_trusted", "channel")}, new_category),
                          json.dumps(feats), _now(), memory_id))
            audit(conn, "CASE_CORRECTED", r["source_investigation_id"], r["agent_version"],
                  dict(memory_id=memory_id, by=analyst, old=r["fraud_category"], new=new_category, justification=justification[:300]))
    finally:
        conn.close()
    return index_record(memory_id, db) | dict(memory_id=memory_id)


def recover_failed_index(db: Optional[str] = None) -> dict:
    """Re-index ACTIVE records stuck in PENDING/FAILED."""
    db = str(db or db_path())
    conn = connect(db)
    ids = [r["memory_id"] for r in conn.execute(
        "SELECT memory_id FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED') AND index_status IN ('PENDING','FAILED')")]
    conn.close()
    res = [index_record(i, db) for i in ids]
    return dict(attempted=len(ids), indexed=sum(1 for r in res if r.get("index_status") == "INDEXED"))


def rebuild_index(db: Optional[str] = None) -> dict:
    """Rebuild the precedent FAISS index from authoritative SQLite records (static + ALL active memory).
    Status columns are updated only AFTER a successful build, and only for rows actually indexed."""
    db = str(db or db_path())
    idx = R.build_precedent_index(db=db, all_active=True)          # may raise: nothing is mislabeled in that case
    R.set_precedent_index(db, idx)
    _maybe_save(idx, db)
    conn = connect(db)
    try:
        dyn = [(i, m["memory_id"]) for i, m in enumerate(idx.meta) if m.get("source") == "dynamic"]
        with transaction(conn):
            for i, mid in dyn:
                conn.execute("UPDATE fraud_memory SET embedding_id=?, index_status='INDEXED' WHERE memory_id=?", (i, mid))
            audit(conn, "INDEX_REBUILT", None, None, dict(static=len(idx.meta) - len(dyn), dynamic=len(dyn)))
        return dict(static=len(idx.meta) - len(dyn), dynamic=len(dyn))
    finally:
        conn.close()


def recover_unsaved_confirmations(db: Optional[str] = None) -> dict:
    """Crash recovery: CONFIRMED_FRAUD human decisions whose memory write never happened (decision commits first)."""
    db = str(db or db_path())
    conn = connect(db)
    ids = [r["investigation_id"] for r in conn.execute(
        "SELECT d.investigation_id FROM analyst_decisions d JOIN investigations i USING(investigation_id) "
        "WHERE d.fraud_outcome='CONFIRMED_FRAUD' AND i.status='RESOLVED' AND NOT EXISTS "
        "(SELECT 1 FROM fraud_memory m WHERE m.source_alert_id=i.alert_id)")]
    conn.close()
    res = [save_confirmed_fraud_case(i, db) for i in ids]
    return dict(attempted=len(ids), saved=sum(1 for r in res if r.get("status") == "SAVED"))


def memory_stats(conn) -> dict:
    q = lambda sql: conn.execute(sql).fetchone()[0]
    return dict(
        verified=q("SELECT COUNT(*) FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED')"),
        invalidated=q("SELECT COUNT(*) FROM fraud_memory WHERE verification_status='INVALIDATED'"),
        searchable=q("SELECT COUNT(*) FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED') AND index_status='INDEXED'"),
        pending_index=q("SELECT COUNT(*) FROM fraud_memory WHERE index_status IN ('PENDING','FAILED') AND verification_status!='INVALIDATED'"),
        static_cases=q("SELECT COUNT(*) FROM cases"))
