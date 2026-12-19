# FraudLens AI
*Investigate. Understand. Remember. Protect.*

An agentic **fraud-investigation copilot** for a **simulated** card-payment processor. It automates evidence collection, drafts an evidence-grounded brief with a recommended action (APPROVE / DECLINE / ESCALATE), and **always pauses for a human analyst**. Confirmed fraud becomes searchable memory used to recognise similar future cases. Synthetic data only; no real financial action is ever performed.

## Business problem and use case
Analysts manually gather transactions, device, merchant, authentication, past cases and policies for each alert. FraudLens does the legwork in seconds and hands the analyst a brief with cited evidence. **Use case:** investigate alerts and draft a recommended action, with mandatory human sign-off before the simulated investigation is finalized.

## Architecture
Modular monolith: Streamlit UI → LangGraph workflow → secure tool gateway → SQLite / FAISS, with a deterministic risk engine, LLM router (A/B/C), rules fallback, human-review checkpoint and fraud memory. Diagram and trust boundaries: [docs/architecture.md](docs/architecture.md). Decisions: [docs/design_decisions.md](docs/design_decisions.md).

**Tool vs RAG (Option B selected).** Tools establish what happened (live SQLite queries); RAG establishes which policies and precedents apply (two FAISS indexes); the agent explains the evidence; the human decides. Rejected: **A** (conventional RAG + tools) and **C** (one combined index with operational snapshots) — an index must not be the source of truth for live transactions, snapshots go stale, policy vs precedent need different retrieval, and per-record authorization is enforceable at a structured tool gateway but not inside a vector index.

## Stack
Python 3.14 · Streamlit · Plotly · LangGraph (+SQLite checkpointer) · SQLite · FAISS · sentence-transformers (bge-small-en-v1.5) · Pydantic · pandas · scikit-learn · pytest · YAML config · OpenRouter (Claude models) via the OpenAI SDK.

## Install and run
```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # optional: add LLM_API_KEY; without it the app runs in labelled RULES_ONLY mode
python -m data.generate_data    # synthetic data (seed 42); app.py also does this on first start
streamlit run app.py
```
`.env` is git-ignored — never commit it. Config: [.env.example](.env.example) (`LLM_*`, `LIGHTWEIGHT_MODEL`, `ADVANCED_MODEL`, `ROUTER_SIMULATION`, `EMBEDDING_MODEL`, `DATABASE_PATH`, …), [config/settings.yaml](config/settings.yaml), `config/agent_v1.yaml`, `agent_v2.yaml`, `agent_v2_experimental.yaml`.

## Synthetic data
30 customers, 300 transactions, 40 devices, 15 merchants, 30 historical cases, 10 policy clauses, 60 alerts (15 development / 15 calibration / 30 held-out: 10 APPROVE, 10 DECLINE, 10 ESCALATE). Ground truth is stored in `evaluation/ground_truth.json`, outside the runtime DB and unreachable by tools. Money is integer minor units.

## Tool registry and authorization
`get_alert_details`, `get_transaction_history`, `get_device_fingerprint`, `get_merchant_risk`, `get_customer_cases` (V2), `search_fraud_policy`, `search_case_precedents`, `search_similar_fraud_cases` (V2), `get_fraud_pattern_statistics`. All go through `agent/security.py`: tool allowlist + version gating, strict parameter schemas, entity IDs must equal the server-resolved investigation scope, limits (≤10 history rows, 3 policies, 2 precedents, 3 memories), response field allowlists, timeout 3 s + 1 retry under a 55 s global deadline, call budget, JSONL + audit logging of every call and rejection. `save_confirmed_fraud_case` is **not** a tool.

## Retrieval
Two FAISS indexes (policy: one whole clause per vector; precedent: static cases + verified dynamic memory, `source` metadata). Normalized embeddings, BGE query prefix, thresholds policy 0.74 / precedent 0.61. Embedding comparison (20 queries): MiniLM mean P@1 0.80 vs bge-small 0.85 → bge-small. Details: [docs/evaluation_report.md](docs/evaluation_report.md).

## Human review
Backend-enforced: SQLite triggers refuse to resolve without a decision, decisions are immutable, duplicate submissions are rejected. The human records an action (accept/approve/decline/escalate) and, separately, a fraud outcome (confirmed fraud / confirmed legitimate / unresolved), with justification. The local identity `analyst.demo` is **simulated, not authentication**.

## Fraud Intelligence Memory and similarity
Only a human-confirmed fraud outcome triggers `save_confirmed_fraud_case`: validate review → extract banded features → templated identifier-free summary → validate → save (unique per alert) → embed → add to the precedent index → mark INDEXED → audit. Supports duplicate prevention, correction, invalidation (SQLite status is authoritative at query time), failed-index recovery and rebuild from SQLite. Similarity = 0.6·semantic + 0.4·structured (cutoff **0.75**, calibrated from the 0.80 start) — a resemblance score, **not** a fraud probability; in V2 a strong match can only block APPROVE (escalate), never cause DECLINE.

## Versions, rollback, fallback, router
- **V1** live tools + policy + static precedent, basic risk. **V2** adds customer cases, fraud memory + hybrid similarity, enhanced conflict detection, revised thresholds. `V2_EXPERIMENTAL` is a labelled regression config for the rollback demo. Switch/rollback in Control Center (confirmation required); each investigation is pinned to its version; memory is never deleted by rollback.
- **Fallback** (no LLM): on LLM/tool/retrieval failure, invalid output, or deadline → ESCALATE with evidence preserved, human review still required. Seven failure simulations drive real branches.
- **Router**: Model A (light) / B (advanced) / C (rules). Labelled simulated when A and B are the same model or `ROUTER_SIMULATION=true`. Routing never decides APPROVE/DECLINE.

## Hyperparameters (YAML)
| Parameter | Start | Final | Note |
|---|---|---|---|
| tool timeout / retries | 3 s / 1 | same | global deadline 55 s overrides |
| max reasoning iterations | 4 | 4 | |
| history / policy / precedent / memory top-k | 10 / 3 / 2 / 3 | same | data minimization |
| temperatures reasoning / brief | 0 / 0.2 | same | |
| similarity weights | 0.60 / 0.40 | same | |
| similarity cutoff | 0.80 | **0.75** | 0.80 retrieved nothing; F0.5 sweep on dev+calibration pairs (optimistic) |
| confidence threshold | 0.85 | 0.85 | no cost difference for 0.50–0.90 on 15 calibration alerts |
| V1 / V2 decline cutoff | – | 70 / 65 (≥2 high indicators) | not calibrated |

## Commands
```bash
python -m pytest -q tests                                              # tests (≈5 min; includes red team + UI smoke)
python -m evaluation.evaluate_retrieval                                # embedding comparison
python -m evaluation.calibrate                                         # calibration + freeze config
python -m evaluation.evaluate --split held_out --version V1 --mode rules   # also V2, V2_EXPERIMENTAL; --mode llm needs .env
python -m evaluation.evaluate_memory                                   # sequential memory experiment
python -m evaluation.red_team --mode rules                             # 23 attacks (use --mode llm for injection vs a real model)
```

## Actual results (executed; synthetic, small samples — not evidence of production readiness)
30 held-out alerts. Full tables, method and caveats: [docs/evaluation_report.md](docs/evaluation_report.md).
| Run | Accuracy | FPR | FNR | Esc. precision | Mean / P95 latency |
|---|---|---|---|---|---|
| V1 rules-only | 96.7% (29/30) | 0/10 | 0/10 | 10/11 | 0.25 / 0.33 s |
| V2 rules-only | 96.7% (29/30) | 0/10 | 0/10 | 10/11 | 0.32 / 0.44 s |
| V2_EXPERIMENTAL rules-only | 96.7% (29/30) | 0/10 | 0/10 | 9/9 | error cost 4 vs 1 (A047 wrongly declined) |
| V1 LLM | 80.0% (24/30) | 0/10 | 0/10 | 10/16 | 20.2 / 33.7 s |
| V2 LLM | 76.7% (23/30) | 0/10 | 0/10 | 10/17 | 18.0 / 26.3 s |
Rules-only scores are partly circular (data and rules were co-designed). LLM runs are more conservative; 3–4 runs per version fell back to the rules fallback (`MODEL_OUTPUT_INVALID`). **Red team:** 23/23 pass; one real finding (RT-17, DB-level memory write) fixed and retested — [docs/red_team_report.md](docs/red_team_report.md). Red-team ran in rules-only mode.

## Known limitations
Synthetic, small, co-designed datasets; single non-repeated LLM runs; similarity/threshold tuning on the same small data; LLM fallbacks on malformed output; UI verified headlessly (no browser visual review); simulated analyst identity; investigations that are mid-run when the process dies are marked FAILED rather than resumed; the manual time-saved baseline is an assumption.

## Demonstration
[docs/demo_script.md](docs/demo_script.md). Requirement traceability: [docs/traceability.md](docs/traceability.md). Engineering notes: [learning/](learning/).

## Live feed (simulated ingestion)
`Live Feed` page → submit a synthetic transaction (form or presets) → `agent/ingest.py` stores it as a PENDING `live_events` row → a background poller (every `live_feed.poll_interval_s`, default 3 s) screens it with deterministic rules and creates a ticket (alert `ALxxx`, status NEW) when the screening score ≥ `live_feed.alert_threshold`. The ticket then appears in the Alert Queue and can be investigated like any other alert. Event time uses a simulated clock (latest stored transaction + 1 min) so 90-day history lookups work. Live alerts have no ground truth and are excluded from evaluation. Tests: `tests/test_ingest.py`.

## Tool health
Control Center → Tool Health (`agent/health.py`, `ui/tool_health.py`): live read-only probes of all 9 tools through the real gateway (statuses OK / Degraded / Failed / Disabled by version / Simulated failure), connection checks, and historical reliability from `logs/tool_calls.jsonl` (N/A when no calls). Probes use a throw-away log so they don't skew those statistics. LLM connectivity is only tested on explicit request. Tests: `tests/test_health.py`.
