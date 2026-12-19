# Requirement Traceability Matrix

Status values: NOT STARTED / IN PROGRESS / COMPLETE (only with executed evidence). Last updated after Phase 3 (84 tests passing).

| # | Acceptance item (prompt §41) | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1 | Runs locally with Streamlit | app.py, ui/ | – | NOT STARTED |
| 2 | Tools perform actual queries | agent/tools.py | tests/test_tools.py: 9 tools' handlers run real SQL (8 registered; search_similar_fraud_cases in Phase 4) – passing | IN PROGRESS |
| 3 | Tool calls observable | agent/security.py, logs/tool_calls.jsonl | log-record fields test passing; UI trace pending | IN PROGRESS |
| 4 | Separate policy/history indexes | agent/retrieval.py | separate VectorIndex objects; dynamic memory pending Phase 4 | IN PROGRESS |
| 5 | Whole-clause policy chunks | data/policies.json, retrieval.py | test_policy_search_returns_whole_clause... passing | COMPLETE |
| 6 | Measured embedding comparison | evaluation/evaluate_retrieval.py | evaluation/results/retrieval_eval.json: MiniLM mean P@1 0.80 vs bge-small 0.85 -> bge selected (20 queries, small sample) | COMPLETE |
| 7 | Current evidence outranks precedent | agent/graph.py, risk_engine.py (eligibility uses live evidence only: base_score) | test_similarity_alone_cannot_justify_decline passing | COMPLETE |
| 8 | Structured briefs | agent/schemas.py, fallback.py | Brief pydantic model produced in rules-only tests + 2 live LLM runs (dev alerts, spot check) | IN PROGRESS |
| 9 | Claims cite evidence | agent/validation.py | tests/test_agent.py validation unit tests (fabricated/foreign ref, value mismatch, policy/precedent, unknown IDs) passing; unsupported-claim RATE not yet measured on held-out | IN PROGRESS |
| 10 | APPROVE/DECLINE/ESCALATE | agent/risk_engine.py, graph.py | rules-only dev-split tests pass for all 3 actions; LLM mode spot-checked on 2 dev alerts | IN PROGRESS |
| 11 | Mandatory escalation enforced | graph.py n_constraints, risk_engine.py | test_deterministic_rules_override_incompatible_proposal (4 cases), missing/conflict/insufficient/stale tests passing | COMPLETE |
| 12 | Human approval not bypassable | graph.py submit_review, DB trigger trg_resolve_requires_decision | test_cannot_resolve_without_human_decision, duplicate/immutable decision tests passing | COMPLETE |
| 13 | Human decision separate from AI rec | analyst_decisions table, graph.py | test_decision_saved_separately_and_duplicate_blocked passing | COMPLETE |
| 14 | Confirmed fraud → memory | agent/fraud_memory.py | – | NOT STARTED |
| 15 | Memory searchable | fraud_memory.py | – | NOT STARTED |
| 16 | Unverified can't enter memory | fraud_memory.py | – | NOT STARTED |
| 17 | Invalidated excluded | fraud_memory.py | – | NOT STARTED |
| 18 | Matching/differing indicators | similarity in fraud_memory.py | – | NOT STARTED |
| 19 | Two real versions | config/agent_v1.yaml, agent_v2.yaml | configs exist; behavior pending | IN PROGRESS |
| 20 | Rollback changes behavior | version registry | – | NOT STARTED |
| 21 | Simulated failures → fallback | agent/fallback.py, security.py sim flags | tests: 4 tool/retrieval flags + llm_outage -> FALLBACK, ESCALATE, human review still required. Latency/malformed flags verified at gateway level only | IN PROGRESS |
| 22 | Model routing demonstrable | agent/router.py | test_router_rules passing; live: A004/A033 routed to B (Sonnet 5.5) with distinct A/B models (not simulated). UI demo pending | IN PROGRESS |
| 23 | Actual KPI results | evaluation/evaluate.py | – | NOT STARTED |
| 24 | Five red-team categories executed | tests/test_red_team.py | – | NOT STARTED |
| 25 | Findings/fixes/retests documented | docs/red_team_report.md | – | NOT STARTED |
| 26 | Consistent professional UI | ui/ | – | NOT STARTED |
| 27 | Logs/audit available | audit_events, logs/tool_calls.jsonl, logs/llm_calls.jsonl | NODE_START/END, route, recommendation, fallback, human decision events written (tests); Developer Console UI pending | IN PROGRESS |
| 28 | README reproducible | README.md | – | NOT STARTED |
| 29 | No real data | data/generate_data.py | tests/test_data.py (no PII columns, synthetic IDs) – passing | IN PROGRESS |
| 30 | No secrets in repo | .gitignore, .env.example | scan pending (Phase 8) | IN PROGRESS |
