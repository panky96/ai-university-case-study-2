# FraudLens AI — Development Status Report

**Purpose:** hand-off so development can resume in a new session. Read this, then `CLAUDE.md` (project rules), `prompt.txt` (authoritative spec) and `docs/traceability.md` (per-requirement status).
**As of:** end of Phase 3 of 8. **Tests:** 84 passing (`python -m pytest -q tests`, ~27 s). **Git:** nothing committed (user has not asked); never publish without explicit authorization + repo details.

## 1. What this is
Local agentic fraud-investigation copilot over **synthetic** card data. Agent gathers evidence via a secure tool gateway, retrieves policies/precedents (FAISS), scores risk deterministically, drafts an APPROVE/DECLINE/ESCALATE brief, then **pauses for a human analyst**. Confirmed fraud will feed a searchable memory (Phase 4). Stack: Python 3.14, Streamlit, LangGraph, SQLite, FAISS, sentence-transformers, Pydantic, Plotly, OpenRouter (Claude models).

## 2. Phase progress
| Phase | Scope | Status |
|---|---|---|
| 1 Foundations | schema, synthetic data, configs, traceability | **DONE** |
| 2 Tools & retrieval | gateway, 8 tools, FAISS, embedding comparison | **DONE** |
| 3 Agent & human review | LangGraph, risk engine, validation, escalation, checkpoint, fallback (basic), router (basic) | **DONE** |
| 4 Fraud intelligence | memory ingestion, similarity, invalidation, rebuild, memory test dataset | NOT STARTED |
| 5 Resilience | V1/V2 registry + rollback, experimental regression config, router polish, failure-sim wiring | NOT STARTED (parts pre-built, see §6) |
| 6 Streamlit UI | `app.py`, `ui/*` (6 pages) | NOT STARTED |
| 7 Evaluation & security | calibrate, held-out eval, memory eval, red-team suite, remediate/retest | NOT STARTED |
| 8 Finalization | README, docs, learning, demo script, secret scan, E2E | NOT STARTED |

## 3. Environment / how to run
- venv already active at `/home/labuser/venv` (Python 3.14.4). Installed: streamlit, langgraph(+checkpoint-sqlite), faiss-cpu, sentence-transformers, plotly, openai, python-dotenv, pydantic, pandas, scikit-learn, pytest. `requirements.txt` exists.
- `.env` (gitignored, **contains a live OpenRouter key — never print/commit**) is configured: `LLM_PROVIDER=openrouter`, endpoint `https://openrouter.ai/api/v1`, `LLM_MODEL`/`ADVANCED_MODEL=anthropic/claude-sonnet-5.5`, `LIGHTWEIGHT_MODEL=anthropic/claude-haiku-5.5`, `EMBEDDING_MODEL=BAAI/bge-small-en-v1.5`. OpenRouter slugs use **dots**. Both models verified live with tool-calling and are distinct (real A/B routing, `ROUTER_SIMULATION=false`).
- Generate data: `python -m data.generate_data` (writes `data/fraud.db`, `data/precedents.json`, `evaluation/ground_truth.json`; deterministic, seed 42). Real DB already generated.
- Tests: `python -m pytest -q tests`. Scripts run from `/tmp` need `PYTHONPATH=.`. `load_dotenv()` needs an explicit path when run via stdin.
- Not yet runnable: `streamlit run app.py` (no UI yet).

## 4. What exists (file map)
```
config/   settings.yaml (limits, router, retrieval thresholds), agent_v1.yaml, agent_v2.yaml
data/     database.py (schema, triggers, connect/transaction/audit, load_settings, load_agent_config, active_version)
          generate_data.py, policies.json (10 whole clauses), precedents.json (30), fraud.db (generated)
agent/    schemas.py (Scope, ToolResult, Claim/LLMBrief/Brief/SimilarCase)
          security.py (Gateway: ALL validation/authz/minimization/timeouts/retries/deadline/sim flags/logging; build_scope)
          tools.py (8 tool handlers + param models)      retrieval.py (embeddings, VectorIndex, policy/precedent indexes, warm_up)
          risk_engine.py (indicators, conflicts, eligibility, confidence)   validation.py (evidence validation, claim catalog)
          router.py (select_route, LLMClient w/ logging)  prompts.py   fallback.py (deterministic brief builders)
          graph.py (LangGraph workflow, start_investigation, submit_review, get_investigation)
evaluation/ evaluate_retrieval.py, ground_truth.json (outside DB), results/retrieval_eval.json
tests/    conftest.py, test_data.py (8), test_tools.py (34), test_agent.py (42)
docs/     traceability.md (30 acceptance rows), STATUS.md      learning/mistakes.md (7 entries)
```
Missing vs target structure: `ui/*` (empty package), `app.py`, `agent/fraud_memory.py`, `evaluation/{evaluate,calibrate,evaluate_memory}.py`, `tests/{test_red_team,test_fraud_memory,test_resilience}.py`, `config/agent_v2_experimental.yaml`, README.md (still 1 line), `docs/{architecture,design_decisions,evaluation_report,red_team_report,demo_script}.md`, `learning/{engineering_decisions,improvements}.md`.

## 5. Key design decisions (keep consistent)
- **Gateway is the only path to data.** Entity IDs come from `Scope` (resolved from alert in Python); LLM-supplied IDs must equal scope or the call is rejected + audited (`SCOPE_VIOLATION`). Rejections: UNKNOWN_TOOL, TOOL_NOT_AVAILABLE (version feature flags), UNJUSTIFIED_CALL (budget 25 total / 4 per tool), INVALID_PARAMS, LIMIT_EXCEEDED. Responses pass a field allowlist; untrusted text is only returned under `*_untrusted` names. History is strictly `< as_of`. Logs: `logs/tool_calls.jsonl`, `logs/llm_calls.jsonl`; audit in SQLite `audit_events`.
- **Python decides eligibility; LLM proposes.** `risk_engine.assess()` → APPROVE/DECLINE eligibility (live evidence only: `base_score`; memory never counts). Final = LLM proposal only if it equals the eligible action; otherwise ESCALATE. Mandatory escalation: missing/stale evidence, conflicts, unvalidated claims, SCOPE_VIOLATION, no supporting policy, confidence < threshold. LLM is **not told** the rules verdict.
- **Separate concepts:** risk_score (ordinal, not probability), deterministic confidence (`0.4*completeness+0.4*agreement+0.2*policy_support`, uncalibrated), similarity (V2, Phase 4), human fraud outcome.
- **Modes:** `LLM` (OpenRouter), `RULES_ONLY` (no credentials; labeled, never an LLM result), `FALLBACK` (failure → ESCALATE, evidence preserved, human review still required). `start_investigation(alert, version, db, mode)`; `submit_review(...)` is the only finalize path.
- **Backend enforcement:** SQLite triggers block `RESOLVED` without a decision and make decisions immutable; `UNIQUE(investigation_id)`; duplicate start returns the existing running/awaiting investigation.
- **Durability:** LangGraph `SqliteSaver` at `<db>.checkpoints` (thread_id = investigation_id). Runtime objects live in in-process `_RUNS`; post-review nodes need only serialized state. A process restart mid-run loses `_RUNS` (investigation would need reaping → not implemented, see §7).
- **Cold start:** `retrieval.warm_up()` runs before the investigation clock starts (reported separately in eval).
- **Embedding choice:** bge-small selected (mean P@1 0.85 vs MiniLM 0.80; 20 hand-written queries; small sample). Thresholds: policy 0.74, precedent 0.61 (tuned on same queries → optimistic; precedent retrieval is weak, P@1 0.7).
- **Eval discipline:** only the 15 **development** alerts have been used to check behaviour (rules-only 15/15 on both versions — circular, since scenarios and rules were co-designed; treat as a baseline, not a result). **Calibration and held-out alerts have not been inspected.** Do not tune on held-out.

## 6. Measured evidence so far (real, executed)
- Retrieval comparison: `evaluation/results/retrieval_eval.json`.
- Live LLM spot checks (2 development alerts, not part of pytest): A004 (ato, V1) → DECLINE, route B (Sonnet 5.5), 24.7 s, 0/23 claims invalid; A033 (conflict, V2) → ESCALATE, 11.4 s, 0/17 invalid. Brief call once hit the token cap (fixed: prompt bounds + cap 3000). **No KPIs have been computed** — there is no evaluation run yet.

## 7. Known gaps / TODO hand-offs
1. **Phase 4:** create `agent/fraud_memory.py` with `save_confirmed_fraud_case(investigation_id, db=...)` (graph's `n_update_memory` already imports it; currently audits `MEMORY_UPDATE_DEFERRED`), register tool `search_similar_fraud_cases` in `security.TOOLS` (feature `fraud_memory`; `n_memory` already calls it when registered and parses `records` with `case_id`, `verified_outcome`, `combined`), hybrid similarity (0.6/0.4, cutoff 0.80, max 3), templated sanitized summary (no LLM), embed + add to precedent index (`source: "dynamic"`, filter by SQLite `verification_status`), invalidate/correct, rebuild index, failed-index recovery, extend `get_fraud_pattern_statistics` with memory counts, build the separate sequential memory dataset (5 fraud → confirm → 5 related → lookalikes), `tests/test_fraud_memory.py`. `retrieval.precedent_index(refresh=True)` / `clear_cache()` exist for invalidation.
2. **Phase 5:** version registry helpers (activate/rollback with confirmation; only `active_version()` exists), `config/agent_v2_experimental.yaml` (labeled regression config; `load_agent_config` already maps `V2_EXPERIMENTAL`), failure-sim controls (flags live in `sim_flags` table, honored by gateway/router; `tool_latency` and `malformed_tool_response` verified at gateway level only), stale-RUNNING reaper for restarts, `tests/test_resilience.py`. V1 vs V2 currently differ in: customer cases, memory flag, enhanced conflict rules, decline thresholds (V1 70/2, V2 65/2), prompt version.
3. **Phase 6:** all UI. Plan: `st.navigation`, 6 pages, `st.status` fed by `audit_events` NODE_START/END (investigation currently runs synchronously in `start_investigation`; UI needs a background thread or polling), `st.cache_resource` for embedding model/policy index only.
4. **Phase 7:** `calibrate.py` (15 calibration alerts; cost matrix FN=10, FP=3, unneeded escalation=1, missed-needed-escalation=6, should-escalate→decline=4, fraud→escalate=1, legit→escalate=1), freeze config, single held-out run per version on a **temp copy of the DB**, KPIs with N/A on zero denominators, red-team suite (17 tests, RT-01…RT-17 in plan), LLM-mode injection tests need the real model. Cost of a full LLM eval ≈ 60 alerts × ~25 s × 2 versions.
5. Confidence threshold 0.85 is still the **start value**; thresholds/weights/decline settings are uncalibrated.
6. Observed risks: LLM-mode latency is ~11–25 s (budget 55 s); per-test DB isolation matters (unique investigation IDs); `MAX_CALLS_PER_TOOL=4` limits policy queries per investigation.

## 8. Ground rules to keep (from CLAUDE.md)
Simulated only; human always decides (enforced in backend); never fabricate metrics/results; Python escalation overrides LLM; keep it small; update `docs/traceability.md` only with executed evidence; keep `learning/` notes actionable; run tests after each phase; no publishing to GitHub without explicit authorization; scan for secrets before any publish (`.env` is gitignored).

## 9. Suggested next step
Start **Phase 4**: implement `agent/fraud_memory.py` + similarity + tool registration, then `tests/test_fraud_memory.py`; re-run the full suite.
