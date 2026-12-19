"""Cost-sensitive calibration on the 15 CALIBRATION alerts only (+ similarity-threshold relevance tests on dev/calibration).

  python -m evaluation.calibrate

1. Runs the real workflow (rules-only, deterministic) on the calibration alerts for V1 and V2.
2. Sweeps the recommendation confidence threshold; picks the minimum total error cost (ties: lower FNR, then lower
   escalation rate, then HIGHER threshold = more conservative). Accuracy alone is NOT the objective.
3. Writes results/calibration.json and results/frozen_config.json (hashes of the configs used for the held-out run).
Held-out alerts are never touched here.
"""
from __future__ import annotations

import json
import re

from evaluation import evaluate as E
from data.database import ROOT

THRESHOLDS = [round(0.50 + 0.05 * i, 2) for i in range(10)]    # 0.50 .. 0.95


def capture(version: str) -> list[dict]:
    res = E.run_split("calibration", version, "rules")
    return res["rows"]


def at_threshold(rows: list[dict], thr: float) -> list[dict]:
    out = []
    for r in rows:
        indep = any(not x.startswith("recommendation confidence") for x in r["escalation_reasons"])
        proposed = r["llm_proposed"] or "ESCALATE"
        final = "ESCALATE" if (indep or proposed == "ESCALATE" or (r["confidence"] or 0) < thr) else proposed
        out.append({**r, "recommendation": final})
    return out


def sweep(rows: list[dict]) -> list[dict]:
    res = []
    for t in THRESHOLDS:
        m = E.compute_metrics(at_threshold(rows, t))
        res.append(dict(threshold=t, total_cost=m["total_error_cost"], accuracy=m["accuracy"]["value"],
                        fnr=m["false_negative_rate"]["value"], fpr=m["false_positive_rate"]["value"],
                        escalation_rate=m["escalation_rate"]["value"],
                        decisive_rate=round(1 - (m["escalation_rate"]["value"] or 0), 4)))
    return res


def pick(table: list[dict], start: float = 0.85) -> dict:
    """Minimum (cost, FNR, escalation rate) plateau. If the pre-registered start value lies on the plateau there is no
    evidence to move it (keep it); otherwise take the median of the plateau (avoid fragile plateau edges)."""
    best = min((x["total_cost"], x["fnr"] or 0, x["escalation_rate"] or 0) for x in table)
    plateau = [x for x in table if (x["total_cost"], x["fnr"] or 0, x["escalation_rate"] or 0) == best]
    for x in plateau:
        if x["threshold"] == start:
            return {**x, "plateau": [p["threshold"] for p in plateau], "reason": "start value lies on the minimum-cost plateau; unchanged"}
    m = plateau[len(plateau) // 2]
    return {**m, "plateau": [p["threshold"] for p in plateau], "reason": "median of the minimum-cost plateau"}


def calibrate_similarity() -> dict:
    """Synthetic relevance tests on development+calibration alerts ONLY. Pair (query alert, memory case) is relevant iff both
    come from the same fraud scenario family. Sweeps the combined-similarity cutoff; picks max F0.5 (precision favoured)."""
    from agent import fraud_memory as FM
    from agent import graph as G
    from data.database import connect
    gt = E.ground_truth()
    ids = sorted(a for a, v in gt.items() if v["split"] in ("development", "calibration"))
    db = E.fresh_database()
    inv = {a: G.start_investigation(a, "V1", db, mode="RULES_ONLY")["investigation_id"] for a in ids}   # V1: memory not consulted
    mem = {}
    for a in ids:
        if gt[a]["true_outcome"] == "FRAUD":
            r = G.submit_review(inv[a], "DECLINE", "CONFIRMED_FRAUD", "calibration seed (synthetic)", "analyst.calibration", db)
            mem[a] = r["memory"]["memory_id"]
    c = connect(db)
    sim = dict(semantic_weight=0.6, structured_weight=0.4, threshold=0.0, semantic_floor=0.5)
    pairs = []
    for q in ids:
        ev, _ = FM._reconstruct_evidence(c, inv[q])
        f = FM.structured_from_evidence(ev)
        for hit in FM.rank_similar(c, db, f, FM.summary_text(f), sim, 99, exclude_memory_id=mem.get(q), apply_threshold=False):
            src = next(a for a, m in mem.items() if m == hit["case_id"])
            pairs.append(dict(query=q, memory_of=src, combined=hit["combined"], relevant=gt[q]["scenario"] == gt[src]["scenario"]))
    table = []
    for t in [round(0.40 + 0.05 * i, 2) for i in range(12)]:
        tp = sum(1 for p in pairs if p["combined"] >= t and p["relevant"]); fp = sum(1 for p in pairs if p["combined"] >= t and not p["relevant"])
        fn = sum(1 for p in pairs if p["combined"] < t and p["relevant"])
        pr = tp / (tp + fp) if tp + fp else None; rc = tp / (tp + fn) if tp + fn else None
        f05 = (1.25 * pr * rc / (0.25 * pr + rc)) if pr and rc else 0.0
        table.append(dict(threshold=t, precision=None if pr is None else round(pr, 3), recall=None if rc is None else round(rc, 3), f0_5=round(f05, 3), tp=tp, fp=fp, fn=fn))
    best = max(table, key=lambda x: (x["f0_5"], x["threshold"]))
    return dict(n_pairs=len(pairs), n_relevant=sum(1 for p in pairs if p["relevant"]), table=table, selected=best, start_value=0.80,
                caveat="tuned on the same dev/calibration alerts it is scored on (optimistic); small synthetic sample")


def main() -> dict:
    out = dict(method="min total error cost on 15 calibration alerts; plateau of ties -> keep start value if on it, else median",
               cost_matrix={f"{k[0]}->{k[1]}": v for k, v in E.COST.items()}, assumptions="synthetic business costs, not real",
               start_value=0.85, versions={})
    for v in ("V1", "V2"):
        rows = capture(v)
        tab = sweep(rows)
        out["versions"][v] = dict(table=tab, selected=pick(tab))
    chosen = {v: out["versions"][v]["selected"]["threshold"] for v in out["versions"]}
    out["selected_thresholds"] = chosen
    out["similarity"] = calibrate_similarity()
    sim_thr = out["similarity"]["selected"]["threshold"]
    # apply selection to YAML (frozen BEFORE held-out)
    for v, fn in (("V1", "agent_v1.yaml"), ("V2", "agent_v2.yaml")):
        p = ROOT / "config" / fn
        txt = p.read_text(encoding="utf-8")
        import re
        txt = re.sub(r"confidence_threshold: [0-9.]+[^\n]*", f"confidence_threshold: {chosen[v]}   # calibrated (start 0.85); see evaluation/results/calibration.json", txt)
        p.write_text(txt, encoding="utf-8")
    for fn in ("agent_v1.yaml", "agent_v2.yaml", "agent_v2_experimental.yaml"):
        p = ROOT / "config" / fn
        t = re.sub(r"(similarity: \{[^}]*threshold: )[0-9.]+", rf"\g<1>{sim_thr}", p.read_text(encoding="utf-8"))
        if fn != "agent_v1.yaml":
            t = re.sub(r"memory_hold_threshold: [0-9.]+", f"memory_hold_threshold: {sim_thr}", t)
        p.write_text(t, encoding="utf-8")
    E.RESULTS.mkdir(parents=True, exist_ok=True)
    (E.RESULTS / "calibration.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    (E.RESULTS / "frozen_config.json").write_text(json.dumps(dict(
        note="Configuration frozen before the held-out run. Do not tune on held-out.",
        config_sha={v: E.config_hash(v) for v in ("V1", "V2")}, selected_thresholds=chosen, similarity_threshold=sim_thr), indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    o = main()
    for v, d in o["versions"].items():
        print(v, "selected:", d["selected"])
