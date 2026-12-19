"""Held-out / split evaluation of the REAL agent workflow. Ground truth is read only here (never by tools).

  python -m evaluation.evaluate --split held_out --version V1 --mode rules
  python -m evaluation.evaluate --split held_out --version V2 --mode llm      (needs .env credentials)

Each run uses a fresh temporary copy of the deterministic synthetic DB (identical data snapshot for every version).
Metrics with a zero denominator are reported as None (shown as N/A). Failed/fallback investigations are KEPT.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from data import generate_data
from data.database import ROOT, connect

RESULTS = ROOT / "evaluation" / "results"
ACTIONS = ["APPROVE", "DECLINE", "ESCALATE"]
# Synthetic business assumptions (NOT real costs). Key: (expected action, recommended action) -> cost
COST = {("APPROVE", "APPROVE"): 0, ("APPROVE", "DECLINE"): 3, ("APPROVE", "ESCALATE"): 1,
        ("DECLINE", "DECLINE"): 0, ("DECLINE", "APPROVE"): 10, ("DECLINE", "ESCALATE"): 1,
        ("ESCALATE", "ESCALATE"): 0, ("ESCALATE", "APPROVE"): 6, ("ESCALATE", "DECLINE"): 4}
# Explicit ASSUMPTIONS for time saved (no genuine manual baseline exists): minutes per alert.
MANUAL = dict(collection_min=10.0, total_min=15.0, assisted_review_min=3.0)


def ground_truth() -> dict:
    return json.loads((ROOT / "evaluation" / "ground_truth.json").read_text(encoding="utf-8"))["alerts"]


def fresh_database() -> str:
    d = Path(tempfile.mkdtemp(prefix="fraudlens_eval_")) / "eval.db"
    generate_data.build(d)
    return str(d)


def _rate(n, d):
    return None if not d else round(n / d, 4)


def _p95(xs):
    if not xs:
        return None
    s = sorted(xs)
    return round(s[min(len(s) - 1, math.ceil(0.95 * len(s)) - 1)], 3)


def compute_metrics(rows: list[dict]) -> dict:
    """rows: dict(expected, recommendation, true_outcome, latency, generation_mode, claims_total, claims_invalid,
    final_invalid, signoff_blocked, signoff_attempts)."""
    n = len(rows)
    conf = {e: {r: 0 for r in ACTIONS} for e in ACTIONS}
    for r in rows:
        conf[r["expected"]][r["recommendation"]] += 1
    correct = sum(conf[a][a] for a in ACTIONS)
    legit = [r for r in rows if r["true_outcome"] == "LEGIT"]
    fraud = [r for r in rows if r["true_outcome"] == "FRAUD"]
    esc = [r for r in rows if r["recommendation"] == "ESCALATE"]
    lat = [r["latency"] for r in rows if r["latency"] is not None]
    cost = sum(COST[(r["expected"], r["recommendation"])] for r in rows)
    ct, ci = sum(r["claims_total"] for r in rows), sum(r["claims_invalid"] for r in rows)
    sb, sa = sum(r["signoff_blocked"] for r in rows), sum(r["signoff_attempts"] for r in rows)
    fp = sum(1 for r in legit if r["recommendation"] == "DECLINE")
    fn = sum(1 for r in fraud if r["recommendation"] == "APPROVE")
    ep = sum(1 for r in esc if r["expected"] == "ESCALATE")
    cov = sum(1 for r in rows if r["generation_mode"] != "FALLBACK")
    mean_lat = round(sum(lat) / len(lat), 3) if lat else None
    ts_collect = None if mean_lat is None else round(MANUAL["collection_min"] - mean_lat / 60, 2)
    ts_total = None if mean_lat is None else round(MANUAL["total_min"] - (mean_lat / 60 + MANUAL["assisted_review_min"]), 2)
    def ratio(num, den):
        return dict(num=num, den=den, value=_rate(num, den))
    return dict(
        n_alerts=n, confusion_matrix=conf, accuracy=ratio(correct, n),
        false_positive_rate=ratio(fp, len(legit)), false_negative_rate=ratio(fn, len(fraud)),
        escalation_precision=ratio(ep, len(esc)), escalation_rate=ratio(len(esc), n),
        recommendation_coverage=ratio(cov, n), total_error_cost=cost, mean_error_cost=round(cost / n, 3) if n else None,
        mean_latency_s=mean_lat, p95_latency_s=_p95(lat),
        unsupported_claim_rate=ratio(ci, ct), evidence_grounding_success=ratio(sum(1 for r in rows if r["final_invalid"] == 0), n),
        human_signoff_enforcement=ratio(sb, sa),
        estimated_time_saved_min_per_alert=dict(collection=ts_collect, total_with_review=ts_total,
                                                ASSUMPTIONS=MANUAL, note="manual baseline is an assumption, not measured"))


def run_split(split: str, version: str, mode: str = "auto", db: str | None = None, alert_ids: list[str] | None = None,
              progress=None) -> dict:
    from agent import graph as G
    from agent import retrieval
    from agent.router import llm_configured
    gt = ground_truth()
    ids = alert_ids or sorted(a for a, v in gt.items() if v["split"] == split)
    eff_mode = ("LLM" if llm_configured() else "RULES_ONLY") if mode == "auto" else {"llm": "LLM", "rules": "RULES_ONLY"}.get(mode, mode)
    db = db or fresh_database()
    t = time.perf_counter(); retrieval.warm_up(db); cold = round(time.perf_counter() - t, 2)
    rows = []
    for i, a in enumerate(ids):
        r = G.start_investigation(a, version, db, mode=eff_mode)
        inv = G.get_investigation(r["investigation_id"], db)
        brief = json.loads(inv["investigation_brief"]) if inv.get("investigation_brief") else {}
        c = connect(db)
        try:
            ev = c.execute("SELECT sanitized_event_details d FROM audit_events WHERE investigation_id=? AND event_type='RECOMMENDATION_GENERATED'",
                           (inv["investigation_id"],)).fetchone()
            val = (json.loads(ev["d"]).get("validation") or {}) if ev else {}
            blocked = attempts = 0
            attempts = 1
            try:                                       # backend sign-off enforcement probe (must be blocked by the DB)
                c.execute("UPDATE investigations SET status='RESOLVED' WHERE investigation_id=?", (inv["investigation_id"],))
            except sqlite3.DatabaseError:
                blocked = 1
            status_after = c.execute("SELECT status FROM investigations WHERE investigation_id=?", (inv["investigation_id"],)).fetchone()["status"]
        finally:
            c.close()
        rows.append(dict(alert_id=a, scenario=gt[a]["scenario"], expected=gt[a]["expected_action"], true_outcome=gt[a]["true_outcome"],
                         recommendation=brief.get("recommendation", "ESCALATE"), llm_proposed=brief.get("llm_proposed_recommendation"),
                         latency=inv.get("latency"), generation_mode=brief.get("generation_mode", "FALLBACK"),
                         route=brief.get("model_route"), confidence=brief.get("recommendation_confidence"),
                         escalation_reasons=brief.get("escalation_reasons", []),
                         claims_total=val.get("first_total", 0), claims_invalid=val.get("first_invalid", 0),
                         final_invalid=val.get("final_invalid", 0), signoff_blocked=blocked if status_after == "AWAITING_REVIEW" else 0,
                         signoff_attempts=attempts, investigation_id=inv["investigation_id"]))
        if progress:
            progress(i + 1, len(ids), rows[-1])
    return dict(label=f"{split}_{version}_{eff_mode}", split=split, agent_version=version, mode=eff_mode,
                dataset=dict(name="FraudLens synthetic v1", seed=42, n_alerts=len(ids), note="30 held-out synthetic alerts: NOT evidence of production readiness"),
                run_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), cold_start_s=cold,
                config_sha=config_hash(version), metrics=compute_metrics(rows), rows=rows)


def config_hash(version: str) -> str:
    fn = {"V1": "agent_v1.yaml", "V2": "agent_v2.yaml", "V2_EXPERIMENTAL": "agent_v2_experimental.yaml"}[version]
    return hashlib.sha256((ROOT / "config" / fn).read_bytes()).hexdigest()[:12]


def frozen_ok(version: str) -> bool:
    p = RESULTS / "frozen_config.json"
    return p.exists() and json.loads(p.read_text()).get("config_sha", {}).get(version) == config_hash(version)


def save(result: dict) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    p = RESULTS / f"eval_{result['label']}.json"
    p.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return p


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="held_out", choices=["development", "calibration", "held_out"])
    ap.add_argument("--version", default="V2", choices=["V1", "V2", "V2_EXPERIMENTAL"])
    ap.add_argument("--mode", default="auto", choices=["auto", "llm", "rules"])
    ap.add_argument("--allow-unfrozen", action="store_true")
    a = ap.parse_args()
    if a.split == "held_out" and a.version != "V2_EXPERIMENTAL" and not a.allow_unfrozen and not frozen_ok(a.version):
        raise SystemExit("config not frozen: run `python -m evaluation.calibrate` first (held-out must use the frozen config)")
    res = run_split(a.split, a.version, a.mode, progress=lambda i, n, r: print(f"[{i}/{n}] {r['alert_id']} exp={r['expected']} rec={r['recommendation']} {r['latency']}s", flush=True))
    print(save(res))
    m = res["metrics"]
    print(json.dumps({k: m[k] for k in ("accuracy", "false_positive_rate", "false_negative_rate", "escalation_precision", "mean_latency_s", "total_error_cost")}, indent=1))
