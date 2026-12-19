"""Fraud Intelligence Memory: ingestion gates, searchability, invalidation, duplicates, index failure + recovery."""
import json

import pytest

from agent import fraud_memory as FM
from agent import graph as G
from data.database import ROOT, connect

GT = json.load(open(ROOT / "evaluation/ground_truth.json"))["alerts"]
# ATO alerts from dev/calibration splits. A004 and A024 have identical structured bands (A006 differs in the spending band),
# so a confirmed A004 is a "related" pattern for A024. Order matters for the tests below.
ATO = ["A004", "A024", "A006", "A026"]
assert all(GT[a]["scenario"] == "ato" and GT[a]["split"] in ("development", "calibration") for a in ATO)


def investigate(db, alert, version="V2"):
    return G.start_investigation(alert, version, db, mode="RULES_ONLY")["investigation_id"]


def review(db, inv, outcome="CONFIRMED_FRAUD", action="DECLINE"):
    return G.submit_review(inv, action, outcome, "test justification", "analyst.test", db)


def n_mem(db):
    c = connect(db)
    return c.execute("SELECT COUNT(*) n FROM fraud_memory").fetchone()["n"]


def test_unreviewed_and_unverified_cannot_enter_memory(fresh_db):
    inv = investigate(fresh_db, ATO[0])
    with pytest.raises(FM.MemoryRejected):
        FM.save_confirmed_fraud_case(inv, db=fresh_db)             # no human review yet
    review(fresh_db, inv, outcome="UNRESOLVED")
    with pytest.raises(FM.MemoryRejected):
        FM.save_confirmed_fraud_case(inv, db=fresh_db)             # reviewed but not confirmed fraud
    assert n_mem(fresh_db) == 0


def test_llm_cannot_call_memory_write():
    from agent.security import TOOLS
    assert "save_confirmed_fraud_case" not in TOOLS


def test_confirmed_fraud_saved_indexed_and_searchable(fresh_db):
    inv = investigate(fresh_db, ATO[0])
    res = review(fresh_db, inv)
    assert res["memory"]["status"] == "INDEXED"
    c = connect(fresh_db)
    r = c.execute("SELECT * FROM fraud_memory").fetchone()
    assert r["verification_status"] == "VERIFIED" and r["index_status"] == "INDEXED" and r["embedding_id"] is not None
    assert not FM._ID_RE.search(r["sanitized_summary"])             # sanitized: no identifiers
    # a later related alert retrieves it, with matching + differing indicators
    inv2 = investigate(fresh_db, ATO[1])
    brief = json.loads(G.get_investigation(inv2, fresh_db)["investigation_brief"])
    assert brief["similar_fraud_cases"], "newly confirmed pattern should be retrieved"
    s = brief["similar_fraud_cases"][0]
    assert s["case_id"] == r["memory_id"] and s["matching"] and "combined" in s


def test_v1_does_not_use_memory(fresh_db):
    review(fresh_db, investigate(fresh_db, ATO[0]))
    inv2 = investigate(fresh_db, ATO[1], version="V1")
    assert json.loads(G.get_investigation(inv2, fresh_db)["investigation_brief"])["similar_fraud_cases"] == []


def test_duplicate_memory_prevented(fresh_db):
    inv = investigate(fresh_db, ATO[0])
    review(fresh_db, inv)
    assert FM.save_confirmed_fraud_case(inv, db=fresh_db)["status"] == "DUPLICATE"
    assert n_mem(fresh_db) == 1


def test_invalidated_case_not_retrieved_even_if_vector_remains(fresh_db):
    inv = investigate(fresh_db, ATO[0])
    mid = review(fresh_db, inv)["memory"]["memory_id"]
    with pytest.raises(ValueError):
        FM.invalidate_case(mid, "analyst.test", " ", fresh_db)
    FM.invalidate_case(mid, "analyst.test", "entered in error", fresh_db)
    from agent import retrieval
    idx = retrieval.precedent_index(db=fresh_db)
    assert any(m["case_id"] == mid for m in idx.meta)               # stale vector still in FAISS
    inv2 = investigate(fresh_db, ATO[1])
    assert json.loads(G.get_investigation(inv2, fresh_db)["investigation_brief"])["similar_fraud_cases"] == []
    assert FM.memory_counts(connect(fresh_db))["invalidated"] == 1


def test_failed_index_update_is_recoverable_by_rebuild(fresh_db):
    FM._FAIL_NEXT_INDEX_UPDATE = True
    inv = investigate(fresh_db, ATO[0])
    res = review(fresh_db, inv)
    assert res["memory"]["status"] == "INDEX_FAILED"
    inv2 = investigate(fresh_db, ATO[1])                            # not searchable while FAILED
    assert json.loads(G.get_investigation(inv2, fresh_db)["investigation_brief"])["similar_fraud_cases"] == []
    out = FM.rebuild_index(fresh_db)
    assert out["dynamic"] == 1
    assert connect(fresh_db).execute("SELECT index_status s FROM fraud_memory").fetchone()["s"] == "INDEXED"
    G._RUNS.clear()
    c = connect(fresh_db); c.execute("UPDATE alerts SET investigation_status='NEW'"); c.execute("UPDATE investigations SET status='FAILED' WHERE status='AWAITING_REVIEW'")
    inv3 = investigate(fresh_db, ATO[1])
    assert json.loads(G.get_investigation(inv3, fresh_db)["investigation_brief"])["similar_fraud_cases"]


def test_correction_requires_justification_and_reindexes(fresh_db):
    mid = review(fresh_db, investigate(fresh_db, ATO[0]))["memory"]["memory_id"]
    with pytest.raises(ValueError):
        FM.correct_case(mid, "stolen_card", "analyst.test", "", fresh_db)
    FM.correct_case(mid, "stolen_card", "analyst.test", "reclassified after review", fresh_db)
    r = connect(fresh_db).execute("SELECT * FROM fraud_memory").fetchone()
    assert r["fraud_category"] == "stolen_card" and r["verification_status"] == "CORRECTED" and "stolen_card" in r["sanitized_summary"]


def test_similarity_never_causes_decline_and_future_memory_hidden(fresh_db):
    from agent.fraud_memory import structured_similarity
    st, m, d = structured_similarity({"device": "unfamiliar", "channel": "pos"}, {"device": "unfamiliar", "channel": "ecommerce"})
    assert st == 0.5 and m == ["device: unfamiliar"] and d == ["channel: pos vs ecommerce"]
    # memory confirmed AFTER an investigation started is invisible to it
    inv_early = investigate(fresh_db, ATO[1])
    review(fresh_db, investigate(fresh_db, ATO[0]))
    b = json.loads(G.get_investigation(inv_early, fresh_db)["investigation_brief"])
    assert b["similar_fraud_cases"] == []
