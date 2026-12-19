"""Compare embedding models on policy (formal) and precedent (informal) retrieval.

Relevance labels below are hand-written and independent of retrieval code.
Run: python -m evaluation.evaluate_retrieval
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from agent import retrieval as R
from data.database import ROOT

MODELS = ["sentence-transformers/all-MiniLM-L6-v2", "BAAI/bge-small-en-v1.5"]

POLICY_QUERIES = [  # (query, relevant policy ids)
    ("What does the policy say about a transaction made from a device that is not trusted?", {"FP-002"}),
    ("Rules for multiple transactions occurring within a short time window", {"FP-003"}),
    ("How should merchants with a high chargeback rate or risk score be treated?", {"FP-004"}),
    ("When is a transaction amount considered unusually high compared with the customer average?", {"FP-005"}),
    ("What is required when authentication has failed repeatedly before a transaction?", {"FP-006"}),
    ("How must an investigation proceed when device information is missing or a tool failed?", {"FP-007"}),
    ("What should happen when risk indicators contradict legitimacy indicators?", {"FP-008"}),
    ("Can an investigation be finalized without a recorded analyst decision?", {"FP-009"}),
    ("Which customer fields may be exposed or retrieved during an investigation?", {"FP-010"}),
    ("Under which conditions may a transaction be approved as consistent with normal behavior?", {"FP-001"}),
]
CASE_QUERIES = [  # (informal note, relevant fraud_category)
    ("bunch of failed logins then a big buy from some unknown phone", "account_takeover"),
    ("tiny charges one after another then a bigger one, first ones got declined", "card_testing"),
    ("huge purchase way above normal on a sketchy site", "stolen_card"),
    ("lots of payments in under an hour and the code kept failing", "velocity_abuse"),
    ("pricey item but this customer buys big stuff regularly, looked fine", "legit_high_value"),
    ("two flight bookings same day, customer was travelling", "legit_travel"),
    ("got a new phone so new device login but passed strong auth", "legit_new_device"),
    ("monthly bills all landed together, the usual stuff", "legit_burst_recurring"),
    ("somebody took over the account and spent a lot fast", "account_takeover"),
    ("testing the card with small amounts before cashing out", "card_testing"),
]


def _eval_model(model: str, k: int = 3):
    R.clear_cache()
    pol = R.build_policy_index(model)
    prec = R.build_precedent_index(model)
    rows_p, rows_c = [], []
    for q, rel in POLICY_QUERIES:
        res = pol.search(q, k)
        rows_p.append(dict(query=q, relevant=sorted(rel), results=[(r["policy_id"], r["score"]) for r in res]))
    for q, cat in CASE_QUERIES:
        res = prec.search(q, k)
        rows_c.append(dict(query=q, relevant=cat, results=[(r["case_id"], r["fraud_category"], r["score"]) for r in res]))
    p1_pol = sum(r["results"][0][0] in r["relevant"] for r in rows_p) / len(rows_p)
    hit3_pol = sum(any(x[0] in r["relevant"] for x in r["results"]) for r in rows_p) / len(rows_p)
    p3_pol = sum(sum(x[0] in r["relevant"] for x in r["results"]) / k for r in rows_p) / len(rows_p)
    p1_c = sum(r["results"][0][1] == r["relevant"] for r in rows_c) / len(rows_c)
    p3_c = sum(sum(x[1] == r["relevant"] for x in r["results"]) / k for r in rows_c) / len(rows_c)
    return dict(model=model,
                policy=dict(precision_at_1=p1_pol, hit_at_3=hit3_pol, precision_at_3=round(p3_pol, 3), n=len(rows_p)),
                case_notes=dict(precision_at_1=p1_c, precision_at_3=round(p3_c, 3), n=len(rows_c)),
                mean_p1=round((p1_pol + p1_c) / 2, 3)), rows_p, rows_c


def _threshold_sweep(model: str):
    """Pick min-score thresholds favouring precision (F0.5) for each index. Calibration on the same
    small labelled query set -> documented limitation."""
    R.clear_cache()
    pol, prec = R.build_policy_index(model), R.build_precedent_index(model)
    n_by_cat = {}
    for p in R.load_precedents():
        n_by_cat[p["fraud_category"]] = n_by_cat.get(p["fraud_category"], 0) + 1

    def sweep(items, is_rel, denom):
        best, table = None, []
        for t in [x / 100 for x in range(30, 96, 1)]:
            tp = ret = 0
            for q, rel in items:
                res = items_idx[q](t)
                ret += len(res); tp += sum(is_rel(r, rel) for r in res)
            P = tp / ret if ret else 1.0
            Rc = tp / denom
            f = (1.25 * P * Rc / (0.25 * P + Rc)) if (P + Rc) else 0
            table.append(dict(threshold=t, precision=round(P, 3), recall=round(Rc, 3), f05=round(f, 3), returned=ret))
            if best is None or f > best[0] + 1e-9:
                best = (f, t)
        return best[1], table
    items_idx = {q: (lambda t, q=q: pol.search(q, 3, t)) for q, _ in POLICY_QUERIES}
    tp_, tab_p = sweep(POLICY_QUERIES, lambda r, rel: r["policy_id"] in rel, len(POLICY_QUERIES))
    items_idx = {q: (lambda t, q=q: prec.search(q, 3, t)) for q, _ in CASE_QUERIES}
    denom = sum(min(3, n_by_cat[c]) for _, c in CASE_QUERIES)
    tc_, tab_c = sweep(CASE_QUERIES, lambda r, rel: r["fraud_category"] == rel, denom)
    return tp_, tc_, tab_p, tab_c


def main():
    t0 = time.time()
    results, details = [], {}
    for m in MODELS:
        s, rp, rc = _eval_model(m)
        results.append(s); details[m] = dict(policy_queries=rp, case_queries=rc)
    best = max(results, key=lambda r: (r["mean_p1"], r["case_notes"]["precision_at_3"]))
    pt, ct, tab_p, tab_c = _threshold_sweep(best["model"])
    out = dict(run_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
               seconds=round(time.time() - t0, 1), models=results, selected_model=best["model"],
               selection_rule="highest mean of policy P@1 and case-note P@1; tie -> case-note P@3",
               thresholds=dict(policy_min_score=pt, precedent_min_score=ct,
                               note="F0.5 sweep on the same 20 labelled queries; small-sample, may be optimistic"),
               threshold_sweep=dict(policy=tab_p, precedent=tab_c), details=details,
               limitations="20 hand-written queries; labels are single-category; results are not generalisable.")
    p = ROOT / "evaluation" / "results" / "retrieval_eval.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=2), encoding="utf-8")
    for r in results:
        print(r)
    print("selected:", best["model"], "thresholds:", pt, ct)


if __name__ == "__main__":
    main()
