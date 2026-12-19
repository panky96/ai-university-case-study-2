# FraudLens AI — Status

**As of:** all 8 phases implemented. **Tests:** 129 passing (`python -m pytest -q tests`, ≈2.5 min). **Git:** changes from this work are uncommitted/unpushed until the owner asks; never publish without explicit authorization.

## Phase status
| Phase | Status | Evidence |
|---|---|---|
| 1 Foundations | done | schema, generator, configs |
| 2 Tools & retrieval | done | tests/test_tools.py, results/retrieval_eval.json |
| 3 Agent & human review | done | tests/test_agent.py |
| 4 Fraud intelligence | done | agent/fraud_memory.py, tests/test_fraud_memory.py (9), results/memory_eval.json |
| 5 Resilience | done | version registry/rollback, V2_EXPERIMENTAL, failure sims, reaper — tests/test_resilience.py |
| 6 Streamlit UI | done (headless-verified only) | app.py, ui/*, tests/test_ui_smoke.py; scripted run→review→submit via AppTest |
| 7 Evaluation & security | done | calibrate.py, evaluate.py (5 held-out runs), red_team.py (23/23, RT-17 fixed+retested) |
| 8 Finalization | mostly done | README, docs/*, learning/*, traceability updated; secret scan clean (no keys in non-ignored files) |

## Run
`pip install -r requirements.txt` → `cp .env.example .env` (optional key) → `streamlit run app.py`. `.env` is git-ignored.

## Key measured results (see docs/evaluation_report.md)
Held-out (30 synthetic alerts): rules-only V1=V2 96.7%; V2_EXPERIMENTAL error cost 4 vs 1; LLM V1 80.0%, V2 76.7% (FPR=FNR=0, more escalations, 3–4 `MODEL_OUTPUT_INVALID` fallbacks). Red team 23/23 (rules-only mode).

## Open items / honest gaps
1. LLM-mode fallbacks (`MODEL_OUTPUT_INVALID`) 3–4 of 30 — not fixed (would be tuning on held-out); investigate with development alerts.
2. Red-team injection tests not yet run in `--mode llm`.
3. UI not reviewed visually in a browser; theme switch relies on Streamlit's own setting.
4. Traceability rows 20 (UI rollback flow), 26, 28, 30 are IN PROGRESS.
5. A manual-baseline for time saved is an assumption.
6. Repo has two unrelated untracked files in this folder (a PDF and a PNG) that were not added.
