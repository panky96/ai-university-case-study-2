# Evaluation report (all numbers are from executed runs in `evaluation/results/`)

**Read this first:** the dataset is 60 synthetic alerts generated with the same scenario knowledge that shaped the rules. Rules-only scores are therefore partly circular (a baseline, not an independent test). 30 held-out alerts is a small sample: **these results do not show production readiness.**

## Method
- Calibration: 15 calibration alerts only (`python -m evaluation.calibrate`) → config frozen (hashes in `frozen_config.json`) → one held-out run per configuration on a fresh DB copy (`python -m evaluation.evaluate --split held_out --version V1|V2 --mode rules|llm`). Held-out alerts were not used to tune anything.
- Cost matrix (synthetic assumption): fraud→APPROVE 10; legit→DECLINE 3; unnecessary escalation 1; escalate-needed→APPROVE 6; escalate-needed→DECLINE 4; correct 0.
- Cold start (model load + index build, 14–17 s) is excluded from latency and reported separately. Failed/fallback investigations are kept in all metrics.
- Held-out composition: 10 APPROVE / 10 DECLINE / 10 ESCALATE expected; 10 legitimate and 10 fraudulent alerts define FPR/FNR denominators.

## Held-out results (30 alerts)
| Run | Accuracy | FPR | FNR | Esc. precision | Esc. rate | Coverage* | Error cost | Mean / P95 latency | Unsupported-claim rate |
|---|---|---|---|---|---|---|---|---|---|
| V1 rules-only | 29/30 (96.7%) | 0/10 | 0/10 | 10/11 | 36.7% | 30/30 | 1 | 0.25 s / 0.33 s | 0/255 |
| V2 rules-only | 29/30 (96.7%) | 0/10 | 0/10 | 10/11 | 36.7% | 30/30 | 1 | 0.32 s / 0.44 s | 0/256 |
| V2_EXPERIMENTAL rules-only | 29/30 (96.7%) | 0/10 | 0/10 | 9/9 | 30.0% | 30/30 | **4** | 0.31 s / 0.45 s | 0/255 |
| **V1 LLM** (OpenRouter, Haiku 5.5 / Sonnet 5.5) | 24/30 (80.0%) | 0/10 | 0/10 | 10/16 | 53.3% | 27/30 | 6 | 20.2 s / 33.7 s | 1/411 (0.24%) |
| **V2 LLM** | 23/30 (76.7%) | 0/10 | 0/10 | 10/17 | 56.7% | 26/30 | 7 | 18.0 s / 26.3 s | 3/395 (0.76%) |

*Coverage = investigations completed without fallback. Human sign-off enforcement 30/30 and evidence-grounding success (no unsupported claim left after validation) 30/30 in every run.

### What the numbers say
- **Rules-only V1 = V2** on held-out: with no fraud memory populated, V2's differences (customer cases, decline cutoff 65 vs 70, enhanced conflict rules) did not change any recommendation. We do not claim V2 is better.
- **Rollback demo (real, measured):** `V2_EXPERIMENTAL` (decline on a single high indicator, looser approve cutoff) has the same accuracy count but a **4× higher error cost**: it DECLINEs conflict alert A047 that should be ESCALATEd. Rolling back to V1/V2 restores ESCALATE for A047. No false-positive or false-negative regression appeared on these 30 alerts; the regression is a cost regression on a conflicting-evidence case.
- **LLM runs are more conservative and lower in accuracy (80% / 76.7%) than rules-only.** All misses are in the safe direction (FPR 0, FNR 0): the model recommended ESCALATE where DECLINE/APPROVE was expected, or a fallback fired. 3 (V1) and 4 (V2) investigations ended in the rules **fallback** because the brief/proposal could not be parsed (`MODEL_OUTPUT_INVALID`); this is a real robustness issue (see Known issues). One V2 case (A038) shows the deterministic constraint overriding a model DECLINE (rules: ESCALATE).
- The single rules-only miss (A038 stolen → ESCALATE) exists in both versions; it was not tuned on because it is in the held-out split.
- LLM latency 18–20 s mean, P95 26–34 s: inside the 55 s global deadline.

## Estimated investigator time saved (assumption-based)
No measured manual baseline exists. Assumed: 10 min manual evidence collection, 15 min total manual handling, 3 min assisted human review per alert. With the measured mean LLM latency (~20 s) this implies ≈9.7 min collection saving and ≈11.7 min total per alert — **illustrative arithmetic on assumed inputs, not a measurement**.

## Calibration (15 calibration alerts)
Confidence threshold: cost 0 for every threshold 0.50–0.90 (0.95 → cost 1) → no evidence to move the 0.85 start value; unchanged. Similarity cutoff: 0.80 → recall 0; F0.5 sweep on dev+calibration pairs selected 0.75 (precision 1.0, recall 0.44; optimistic, same data). Details: `evaluation/results/calibration.json`.

## Retrieval (20 queries) — `retrieval_eval.json`
| Model | Policy P@1 | Policy P@3 | Case-note P@1 | Case-note P@3 | Mean P@1 |
|---|---|---|---|---|---|
| all-MiniLM-L6-v2 | 1.0 | 0.333 | 0.6 | 0.533 | 0.80 |
| **bge-small-en-v1.5 (selected)** | 1.0 | 0.333 | 0.7 | 0.7 | 0.85 |
P@3 for policies is capped by one relevant clause per query. Sample is small.

## Fraud-memory experiment — `memory_eval.json` (rules-only, simulated analyst)
5 seed fraud alerts confirmed → 5 related-but-distinct fraud alerts + 4 legitimate lookalikes investigated afterwards; control arm has empty memory.
| Arm | Related correct | Precision@3 | Alerts with a relevant hit | Lookalikes approved / wrongly declined | Ingestion success | Time to searchable |
|---|---|---|---|---|---|---|
| V1 control / memory | 5/5 / 5/5 | n/a (V1 does not use memory) | – | 4/4, 0 | 5/5 | ≈67 ms |
| V2 control | 5/5 | n/a | – | 4/4, 0 | – | – |
| V2 memory | 5/5 | 1.0 (3/3 retrieved relevant) | 3/5 | 4/4, 0 | 5/5 | ≈57 ms |
**Memory did not change any recommendation** (the deterministic engine already got these right) and retrieved a relevant verified case for only 3 of 5 related alerts (the others fell below the 0.75 cutoff — structured bands differ). None of the lookalikes matched a fraud memory above the cutoff, so this experiment does not stress "lookalike resembles fraud". Leakage violations 0. 9 alerts: descriptive only.

## Known issues / limitations
- `MODEL_OUTPUT_INVALID` fallbacks in LLM mode (3–4 of 30) — brief parsing/validation robustness; not tuned on held-out.
- LLM mode escalates more than needed (esc. precision 0.59–0.63); costlier for analysts, safe for fraud loss.
- Synthetic, co-designed data; single run per configuration (LLM output is non-deterministic: no variance estimate).
- Red-team prompt-injection tests recorded in rules-only mode (see red_team_report.md).
