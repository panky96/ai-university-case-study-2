"""Calibrate the hybrid-similarity cutoff on the CAL group of the synthetic memory dataset only.

Seeds are confirmed through the real review workflow (rules-only mode: memory extraction is evidence-based and does not
use an LLM). Every (query alert, memory record) pair is scored; positives = related alert vs its own seed; negatives =
related vs other seeds and every lookalike (legitimate) vs every seed. The eval group is never touched.
Run: python -m evaluation.calibrate_similarity
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone

from sklearn.metrics import roc_auc_score

from agent import fraud_memory as FM
from agent import graph as G
from agent.security import build_scope
from data.database import ROOT, connect, load_agent_config
from data.generate_memory_dataset import build_memory_db


def main():
    d = tempfile.mkdtemp()
    db = os.path.join(d, "mem_cal.db")
    build_memory_db(db)
    gt = json.load(open(ROOT / "evaluation" / "memory_ground_truth.json"))["alerts"]
    cal = {a: v for a, v in gt.items() if v["group"] == "cal"}
    seed_mem = {}
    for a, v in cal.items():
        if v["role"] != "seed":
            continue
        r = G.start_investigation(a, "V2", db, mode="RULES_ONLY")
        out = G.submit_review(r["investigation_id"], "DECLINE", "CONFIRMED_FRAUD", "Simulated analyst confirmation (calibration seed)",
                              "analyst.sim", db)
        seed_mem[a] = out["memory"]["memory_id"]
    conn = connect(db)
    cfg = load_agent_config("V2")["similarity"]
    pairs = []
    for a, v in cal.items():
        if v["role"] == "seed":
            continue
        sc = build_scope(conn, a, "CAL", "V2")
        qf = FM.structured_features(FM.collect_evidence(conn, sc, db))
        res = FM.hybrid_search(conn, db, qf, sc.as_of, dict(cfg, threshold=-1.0), 100)
        got = {r["case_id"]: r for r in res}
        for seed, mid in seed_mem.items():
            r = got[mid]
            pos = seed in v["relevant_seeds"]
            pairs.append(dict(alert=a, role=v["role"], pattern=v["pattern"], seed=seed, memory_id=mid, positive=pos,
                              semantic=r["semantic"], structured=r["structured"], combined=r["combined"]))
    y = [p["positive"] for p in pairs]
    sep = {k: round(roc_auc_score(y, [p[k] for p in pairs]), 3) for k in ("semantic", "structured", "combined")}
    table, best = [], None
    for t in [x / 100 for x in range(50, 100)]:
        tp = sum(1 for p in pairs if p["combined"] >= t and p["positive"])
        fp = sum(1 for p in pairs if p["combined"] >= t and not p["positive"])
        fn = sum(1 for p in pairs if p["combined"] < t and p["positive"])
        fp_look = sum(1 for p in pairs if p["combined"] >= t and p["role"] == "lookalike")
        P = tp / (tp + fp) if tp + fp else None
        Rc = tp / (tp + fn) if tp + fn else None
        f = (1.25 * P * Rc / (0.25 * P + Rc)) if P and Rc else 0.0
        table.append(dict(threshold=t, tp=tp, fp=fp, fn=fn, lookalike_matches=fp_look,
                          precision=None if P is None else round(P, 3), recall=None if Rc is None else round(Rc, 3), f05=round(f, 3)))
        if best is None or f >= best[0]:
            best = (f, t)
    start = next(r for r in table if abs(r["threshold"] - 0.80) < 1e-9)
    out = dict(run_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), group="cal", n_pairs=len(pairs),
               n_positive=sum(y), auc=sep, selected_threshold=best[1], start_threshold=0.80, start_threshold_metrics=start,
               selected_metrics=next(r for r in table if r["threshold"] == best[1]), sweep=table, pairs=pairs,
               note="Selection: max F0.5 (ties -> higher threshold). 15 query alerts x 5 memory records, synthetic; small-sample.")
    (ROOT / "evaluation" / "results" / "similarity_calibration.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("AUC", sep, "| start 0.80:", start, "| selected", best[1], out["selected_metrics"])
    for role in ("related", "lookalike"):
        xs = [p for p in pairs if p["role"] == role]
        pos = [p["combined"] for p in xs if p["positive"]]; neg = [p["combined"] for p in xs if not p["positive"]]
        print(role, "pos", (round(min(pos), 3), round(max(pos), 3)) if pos else None, "neg", (round(min(neg), 3), round(max(neg), 3)))


if __name__ == "__main__":
    main()
