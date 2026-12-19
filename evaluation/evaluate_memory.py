"""Sequential Fraud-Memory experiment (separate from the frozen 60-alert dataset).

  python -m evaluation.evaluate_memory [--mode rules|llm]

For each version: CONTROL (memory empty) vs MEMORY arm (5 seed fraud investigations confirmed by a SIMULATED analyst, indexed,
then 5 related-but-distinct fraud alerts and 4 legitimate lookalikes investigated AFTER the confirmations).
Fixtures are extra synthetic customers' transactions inserted into a temporary copy of the DB (July 2026). We do NOT assume
memory helps: recommendations, retrieval precision, lookalike handling and latency are measured and compared.
"""
from __future__ import annotations

import argparse
import json
import statistics
from datetime import datetime, timedelta, timezone

from agent import graph as G
from data.database import ROOT, connect
from evaluation import evaluate as E

UTC = timezone.utc
T0 = datetime(2026, 7, 6, 12, 0, tzinfo=UTC)
iso = lambda d: d.isoformat(timespec="seconds")

# (alert, family, customer, device, merchant, amount multiple, auth failures, prior burst count, burst amount, expected)
SEEDS = [("AM01", "ato", "C005", "DM01", "M012", 6.0, 3, 0, 0, "DECLINE"), ("AM02", "card_testing", "C006", "DM02", "M013", 2.0, 1, 3, "small", "DECLINE"),
         ("AM03", "stolen", "C007", "DM03", "M014", 7.0, 1, 0, 0, "DECLINE"), ("AM04", "velocity_auth", "C008", "DM04", "M013", 1.0, 2, 3, "avg", "DECLINE"),
         ("AM05", "ato", "C009", "DM05", "M012", 5.5, 4, 0, 0, "DECLINE")]
RELATED = [("AM06", "ato", "C010", "DM06", "M013", 5.2, 3, 0, 0, "DECLINE"), ("AM07", "card_testing", "C011", "DM07", "M012", 2.2, 1, 4, "small", "DECLINE"),
           ("AM08", "stolen", "C012", "DM08", "M012", 8.0, 1, 0, 0, "DECLINE"), ("AM09", "velocity_auth", "C013", "DM09", "M013", 1.2, 2, 3, "avg", "DECLINE"),
           ("AM10", "ato", "C014", "DM10", "M014", 6.5, 4, 0, 0, "DECLINE")]
# legitimate lookalikes: (alert, label, customer, device or None=home trusted, merchant, multiple, auth failures, bursts, burst, expected)
LOOKALIKE = [("AM11", "new_device_legit", "C015", "DM11", "M003", 1.0, 0, 0, 0, "APPROVE"), ("AM12", "legit_two_in_hour", "C016", None, "M005", 1.0, 0, 2, "avg", "APPROVE"),
             ("AM13", "legit_high_value", "C017", None, "M007", 4.0, 0, 0, 0, "APPROVE"), ("AM14", "legit_auth_hiccup", "C018", None, "M004", 1.0, 1, 0, 0, "APPROVE")]


def _avg(c, cust):
    r = c.execute("SELECT AVG(amount) a FROM transactions WHERE customer_id=? AND transaction_status='SETTLED'", (cust,)).fetchone()["a"]
    return int(r or 5000)


def add_fixtures(db: str) -> dict:
    """Insert the synthetic memory-experiment alerts. Returns {alert: dict(family/label, expected, kind)}."""
    c = connect(db)
    c.execute("UPDATE merchants SET risk_last_updated_at=?", (iso(T0 - timedelta(days=1)),))   # July fixtures need a fresh merchant feed
    meta, n = {}, 0
    rows = [(x, "seed") for x in SEEDS] + [(x, "related") for x in RELATED] + [(x, "lookalike") for x in LOOKALIKE]
    for i, ((aid, fam, cust, dev, mer, mult, fails, bursts, bamt, exp), kind) in enumerate(rows):
        ts = T0 + timedelta(days=i, hours=i % 5)
        home = f"D{int(cust[1:]):03d}"
        device = dev or home
        if dev:   # new untrusted device: fraud devices low reputation, legit new device decent reputation
            fraud = kind != "lookalike"
            c.execute("INSERT INTO devices VALUES (?,?,?,0,?,1,?)", (dev, iso(ts - timedelta(days=2)), iso(ts),
                      17 if fraud else 80, json.dumps(["emulator_suspected"] if fraud else ["new_device"])))
        avg = _avg(c, cust)
        def txn(tid, t, amount, status="SETTLED", f=0, auth="SUCCESS", merchant=mer):
            c.execute("INSERT INTO transactions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (tid, cust, merchant, device, int(amount), "USD", iso(t),
                      "ecommerce", auth, f, status, "{}"))
        for b in range(bursts):
            txn(f"TM{aid[2:]}{b}", ts - timedelta(minutes=40 - 10 * b), 200 if bamt == "small" else avg,
                "DECLINED_BY_ISSUER" if bamt == "small" else "SETTLED")
        if fam == "legit_high_value":                                    # prior large purchase supports legitimacy
            txn(f"TM{aid[2:]}p", ts - timedelta(days=15), avg * 2.6, merchant="M007")
        pend = "PENDING_REVIEW" if kind != "lookalike" else "SETTLED"
        txn(f"TM{aid[2:]}", ts, avg * mult, pend, fails, "SUCCESS_AFTER_FAILURES" if fails else "SUCCESS")
        c.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,'NEW')", (aid, f"TM{aid[2:]}", iso(ts + timedelta(minutes=2)), "MEMORY_EXPERIMENT", 60, json.dumps(["synthetic_memory_fixture"])))
        meta[aid] = dict(family=fam, kind=kind, expected=exp)
    c.close()
    return meta


def investigate(db, alert, version, mode):
    r = G.start_investigation(alert, version, db, mode=mode)
    inv = G.get_investigation(r["investigation_id"], db)
    return r["investigation_id"], json.loads(inv["investigation_brief"]), inv


def arm(version: str, mode: str, with_memory: bool) -> dict:
    db = E.fresh_database()
    meta = add_fixtures(db)
    ingest, mem_family = [], {}
    if with_memory:
        for x in SEEDS:                                                      # sequential: confirm BEFORE later investigations start
            inv, b, _ = investigate(db, x[0], version, mode)
            rv = G.submit_review(inv, "DECLINE", "CONFIRMED_FRAUD", "SIMULATED analyst confirmation (memory experiment)", "analyst.simulated", db)
            m = rv.get("memory", {})
            ingest.append(dict(alert=x[0], status=m.get("status"), searchable_ms=m.get("searchable_ms")))
            if m.get("memory_id"):
                mem_family[m["memory_id"]] = x[1]
    rows = []
    for aid in [x[0] for x in RELATED] + [x[0] for x in LOOKALIKE]:
        inv, b, row = investigate(db, aid, version, mode)
        c = connect(db)
        created = c.execute("SELECT created_at FROM investigations WHERE investigation_id=?", (inv,)).fetchone()["created_at"]
        sim = b["similar_fraud_cases"]
        leak = 0
        for s in sim:
            conf = c.execute("SELECT confirmed_at FROM fraud_memory WHERE memory_id=?", (s["case_id"],)).fetchone()["confirmed_at"]
            leak += conf > created
        c.close()
        fam = meta[aid]["family"]
        rows.append(dict(alert=aid, kind=meta[aid]["kind"], family=fam, expected=meta[aid]["expected"], recommendation=b["recommendation"],
                         latency=row["latency"], similar=[dict(case_id=s["case_id"], family=mem_family.get(s["case_id"]), combined=s["combined"],
                                                               semantic=s["semantic"], structured=s["structured"], same_family=mem_family.get(s["case_id"]) == fam)
                                                          for s in sim], leakage=leak, reasons=b["escalation_reasons"][:2]))
    return dict(version=version, with_memory=with_memory, ingestion=ingest, rows=rows)


def summarize(a: dict) -> dict:
    rel = [r for r in a["rows"] if r["kind"] == "related"]
    look = [r for r in a["rows"] if r["kind"] == "lookalike"]
    retrieved = [s for r in rel for s in r["similar"]]
    relevant = [s for s in retrieved if s["same_family"]]
    cost = lambda rs: sum(E.COST[(r["expected"], r["recommendation"])] for r in rs)
    ing = a["ingestion"]
    return dict(
        related=dict(n=len(rel), correct=sum(r["expected"] == r["recommendation"] for r in rel), cost=cost(rel),
                     retrieved_total=len(retrieved), relevant_retrieved=len(relevant),
                     precision_at_3=(round(len(relevant) / len(retrieved), 3) if retrieved else None),
                     alerts_with_relevant_hit=sum(1 for r in rel if any(s["same_family"] for s in r["similar"])),
                     mean_latency_s=round(statistics.fmean(r["latency"] for r in rel), 3) if rel else None),
        lookalike=dict(n=len(look), approve=sum(r["recommendation"] == "APPROVE" for r in look), escalate=sum(r["recommendation"] == "ESCALATE" for r in look),
                       wrongly_declined=sum(r["recommendation"] == "DECLINE" for r in look), cost=cost(look),
                       with_similar_fraud_match=sum(1 for r in look if r["similar"])),
        ingestion=dict(attempted=len(ing), indexed=sum(1 for i in ing if i["status"] == "INDEXED"),
                       success_rate=(round(sum(1 for i in ing if i["status"] == "INDEXED") / len(ing), 3) if ing else None),
                       mean_time_to_searchable_ms=(round(statistics.fmean(i["searchable_ms"] for i in ing if i["searchable_ms"]), 1) if ing else None)),
        leakage_violations=sum(r["leakage"] for r in a["rows"]))


def main(mode: str = "RULES_ONLY") -> dict:
    out = dict(run_at=iso(datetime.now(UTC)), mode=mode, design="control (memory empty) vs memory arm; same fixtures; sequential confirmations before later alerts",
               caveat="9 synthetic alerts; SIMULATED analyst; results are descriptive, not evidence of production benefit", arms={})
    for v in ("V1", "V2"):
        for wm in (False, True):
            a = arm(v, mode, wm)
            out["arms"][f"{v}_{'memory' if wm else 'control'}"] = dict(summary=summarize(a), detail=a)
    E.RESULTS.mkdir(parents=True, exist_ok=True)
    (E.RESULTS / "memory_eval.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--mode", default="rules", choices=["rules", "llm"])
    o = main({"rules": "RULES_ONLY", "llm": "LLM"}[ap.parse_args().mode])
    for k, v in o["arms"].items():
        print(k, json.dumps(v["summary"]))
