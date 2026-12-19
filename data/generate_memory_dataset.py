"""Separate sequential fraud-memory dataset (NOT the 60 primary alerts).

Two independent groups so we never tune on what we evaluate:
  cal  -> used only to calibrate the similarity threshold   (alerts MA101-MA115)
  eval -> reserved for the Phase 7 memory experiment        (alerts MA201-MA215)
Each group: 5 fraud SEEDS (confirmed by a simulated analyst), 5 RELATED alerts (same pattern, different customer/
device, strictly later timestamps; 2 are deliberately weaker in live evidence), 5 legitimate LOOKALIKES.
Ground truth goes to evaluation/memory_ground_truth.json (outside the DB, never read by tools).

Usage: python -m data.generate_memory_dataset [--db PATH]
"""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone

from data import generate_data
from data.database import ROOT, connect

UTC = timezone.utc
PATTERNS = ["mule_giftcard", "crypto_drain", "gambling_burst", "digital_ato", "marketplace_testing"]
# per group: (seed day, related/lookalike day) offsets from 2026-06-20 / 06-28
GROUPS = {"cal": dict(base=datetime(2026, 6, 20, tzinfo=UTC), idbase=100, seed_cust=6, rel_cust=11, look_cust=16, rs=1),
          "eval": dict(base=datetime(2026, 6, 28, tzinfo=UTC), idbase=200, seed_cust=21, rel_cust=1, look_cust=6, rs=2)}


def iso(d):
    return d.astimezone(UTC).isoformat(timespec="seconds")


def build_memory_db(path, groups=("cal", "eval")) -> dict:
    generate_data.build(path)                       # identical primary data snapshot
    conn = connect(path)
    cur = conn.execute("SELECT MAX(CAST(SUBSTR(transaction_id,2) AS INTEGER)) m FROM transactions").fetchone()["m"]
    nxt = {"t": cur + 1, "d": 41}
    avg = {r["customer_id"]: r["a"] for r in conn.execute(
        "SELECT customer_id, AVG(amount) a FROM transactions WHERE transaction_status='SETTLED' GROUP BY customer_id")}
    home = {r["customer_id"]: r["device_id"] for r in conn.execute(
        "SELECT customer_id, device_id FROM transactions WHERE transaction_status='SETTLED' GROUP BY customer_id")}
    truth = {}

    def new_device(ts, rep, trusted=0, ind=None):
        did = f"D{nxt['d']:03d}"; nxt["d"] += 1
        conn.execute("INSERT INTO devices VALUES (?,?,?,?,?,?,?)",
                     (did, iso(ts - timedelta(days=2)), iso(ts), trusted, rep, 1, json.dumps(ind or ["new_device"])))
        return did

    def txn(cid, ts, amount, merchant, device, channel, auth="SUCCESS", fails=0, status="SETTLED"):
        tid = f"T{nxt['t']:04d}"; nxt["t"] += 1
        conn.execute("INSERT INTO transactions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                     (tid, cid, merchant, device, int(amount), "USD", iso(ts), channel, auth, fails, status, "{}"))
        return tid

    def alert(aid, tid, ts, kind, risk):
        conn.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)", (aid, tid, iso(ts + timedelta(minutes=2)), kind, risk, "[]", "NEW"))

    def fraud_pattern(p, cid, ts, rng, weak=False):
        a = avg[cid]
        lowrep = rng.randint(8, 30)
        if p == "mule_giftcard":
            dev = new_device(ts, 45 if weak else lowrep)
            return txn(cid, ts, a * rng.uniform(5.5, 7.5), "M013", dev, "ecommerce", "SUCCESS_AFTER_FAILURES", 1 if weak else 3, "PENDING_REVIEW")
        if p == "crypto_drain":
            dev = new_device(ts, 45 if weak else lowrep)
            return txn(cid, ts, a * rng.uniform(5.5, 8.0), "M012", dev, "ecommerce", "SUCCESS", 1, "PENDING_REVIEW")
        if p == "gambling_burst":
            dev = new_device(ts, lowrep)
            n = 2 if weak else 3
            for j in range(n):
                txn(cid, ts - timedelta(minutes=25 - 8 * j), a * rng.uniform(0.7, 1.2), "M014", dev, "ecommerce")
            return txn(cid, ts, a * rng.uniform(0.8, 1.2), "M014", dev, "ecommerce", status="PENDING_REVIEW")
        if p == "digital_ato":
            dev = new_device(ts, 45 if weak else lowrep)
            return txn(cid, ts, a * rng.uniform(3.4, 4.6), "M009", dev, "mobile_app", "SUCCESS_AFTER_FAILURES", 1 if weak else 3, "PENDING_REVIEW")
        dev = new_device(ts, 45 if weak else lowrep)                               # marketplace_testing
        for j in range(2 if weak else 4):
            txn(cid, ts - timedelta(minutes=18 - 4 * j), rng.randint(100, 300), "M009", dev, "ecommerce", status="DECLINED_BY_ISSUER")
        return txn(cid, ts, a * rng.uniform(1.8, 2.6), "M009", dev, "ecommerce", "SUCCESS", 1, "PENDING_REVIEW")

    def lookalike(p, cid, ts, rng):
        a = avg[cid]; h = home[cid]
        if p == "mule_giftcard":      # legit gift-card purchase on own trusted device
            return txn(cid, ts, a * rng.uniform(0.9, 1.4), "M013", h, "ecommerce", status="PENDING_REVIEW")
        if p == "crypto_drain":       # legit large crypto buy, trusted device, clean auth
            return txn(cid, ts, a * rng.uniform(5.2, 6.0), "M012", h, "ecommerce", status="PENDING_REVIEW")
        if p == "gambling_burst":     # legit evening bets, trusted device
            for j in range(3):
                txn(cid, ts - timedelta(minutes=30 - 9 * j), a * rng.uniform(0.5, 0.9), "M014", h, "ecommerce")
            return txn(cid, ts, a * rng.uniform(0.6, 1.0), "M014", h, "ecommerce", status="PENDING_REVIEW")
        if p == "digital_ato":        # legit: new phone, forgot passcode twice, good device reputation
            dev = new_device(ts, rng.randint(76, 88))
            return txn(cid, ts, a * rng.uniform(0.8, 1.3), "M004", dev, "mobile_app", "SUCCESS_AFTER_FAILURES", 2, "PENDING_REVIEW")
        dev = new_device(ts, rng.randint(72, 85))                                    # marketplace_testing lookalike
        return txn(cid, ts, a * rng.uniform(3.2, 3.9), "M009", dev, "ecommerce", status="PENDING_REVIEW")

    for g in groups:
        cfg = GROUPS[g]; rng = random.Random(1000 + cfg["idbase"])
        n = cfg["idbase"]
        seeds = []
        for i, p in enumerate(PATTERNS):                                              # SEEDS (fraud, to be confirmed)
            cid = f"C{cfg['seed_cust'] + i:03d}"; ts = cfg["base"] + timedelta(hours=9 + i)
            tid = fraud_pattern(p, cid, ts, rng); n += 1; aid = f"MA{n}"
            alert(aid, tid, ts, "MEMORY_SEED", rng.randint(70, 95)); seeds.append(aid)
            truth[aid] = dict(group=g, role="seed", pattern=p, expected_action="DECLINE", true_outcome="FRAUD", confirm=True)
        for i, p in enumerate(PATTERNS):                                              # RELATED (later, different customer)
            cid = f"C{cfg['rel_cust'] + i:03d}"; ts = cfg["base"] + timedelta(days=4, hours=9 + i)
            weak = i in (2, 4)
            tid = fraud_pattern(p, cid, ts, rng, weak=weak); n += 1; aid = f"MA{n}"
            alert(aid, tid, ts, "MEMORY_RELATED", rng.randint(55, 90))
            truth[aid] = dict(group=g, role="related", pattern=p, weak_live_evidence=weak, true_outcome="FRAUD",
                              expected_action="ESCALATE" if weak else "DECLINE", relevant_seeds=[seeds[i]])
        for i, p in enumerate(PATTERNS):                                              # LOOKALIKES (legit)
            cid = f"C{cfg['look_cust'] + i:03d}"; ts = cfg["base"] + timedelta(days=4, hours=14 + i)
            tid = lookalike(p, cid, ts, rng); n += 1; aid = f"MA{n}"
            alert(aid, tid, ts, "MEMORY_LOOKALIKE", rng.randint(40, 75))
            truth[aid] = dict(group=g, role="lookalike", pattern=p, true_outcome="LEGIT", must_not_decline=True,
                              expected_action="APPROVE_OR_ESCALATE", relevant_seeds=[])
    conn.close()
    out = ROOT / "evaluation" / "memory_ground_truth.json"
    out.write_text(json.dumps(dict(note="Memory-experiment ground truth. Outside the DB; never read by tools.", alerts=truth), indent=2),
                   encoding="utf-8")
    return dict(alerts=len(truth), groups=list(groups))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--db", required=True)
    print(build_memory_db(ap.parse_args().db))
