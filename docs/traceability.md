# Requirement Traceability Matrix

Status values: NOT STARTED / IN PROGRESS / COMPLETE (only with executed evidence). Last updated after Phases 4–8 (see docs/STATUS.md for test counts).

| # | Acceptance item (prompt §41) | Implementation | Evidence | Status |
|---|---|---|---|---|
| 1 | Runs locally with Streamlit | app.py, ui/ (6 pages) | tests/test_ui_smoke.py (7 passing: shell + each page render headlessly); scripted run→review→submit via AppTest | COMPLETE |
| 2 | Tools perform actual queries | agent/tools.py | 9 handlers run real SQL incl. search_similar_fraud_cases (tests/test_tools.py, test_fraud_memory.py) | COMPLETE |
| 3 | Tool calls observable | agent/security.py, logs/tool_calls.jsonl, UI Tool Execution Trace + Developer Console | log fields test; trace tab rendered in UI e2e | COMPLETE |
| 4 | Separate policy/history indexes | agent/retrieval.py | separate policy / precedent indexes; dynamic memory in precedent index (source=dynamic) | COMPLETE |
| 5 | Whole-clause policy chunks | data/policies.json, retrieval.py | test_policy_search_returns_whole_clause... passing | COMPLETE |
| 6 | Measured embedding comparison | evaluation/evaluate_retrieval.py | evaluation/results/retrieval_eval.json: MiniLM mean P@1 0.80 vs bge-small 0.85 -> bge selected (20 queries, small sample) | COMPLETE |
| 7 | Current evidence outranks precedent | agent/graph.py, risk_engine.py (eligibility uses live evidence only: base_score) | test_similarity_alone_cannot_justify_decline passing | COMPLETE |
| 8 | Structured briefs | agent/schemas.py, fallback.py | Brief produced in rules-only and LLM held-out runs (30+30) | COMPLETE |
| 9 | Claims cite evidence | agent/validation.py | held-out: unsupported claim rate 0/255 (rules), 1/411 and 3/395 (LLM V1/V2); grounding 30/30 | COMPLETE |
| 10 | APPROVE/DECLINE/ESCALATE | risk_engine.py, graph.py | held-out: all 3 actions produced; LLM and rules-only runs | COMPLETE |
| 11 | Mandatory escalation enforced | graph.py n_constraints, risk_engine.py | test_deterministic_rules_override_incompatible_proposal (4 cases), missing/conflict/insufficient/stale tests passing | COMPLETE |
| 12 | Human approval not bypassable | graph.py submit_review, DB trigger trg_resolve_requires_decision | test_cannot_resolve_without_human_decision, duplicate/immutable decision tests passing | COMPLETE |
| 13 | Human decision separate from AI rec | analyst_decisions table, graph.py | test_decision_saved_separately_and_duplicate_blocked passing | COMPLETE |
| 14 | Confirmed fraud → memory | agent/fraud_memory.py | tests/test_fraud_memory.py (9 pass); memory experiment 5/5 indexed | COMPLETE |
| 15 | Memory searchable | fraud_memory.py | searchable ≈57–67 ms after confirmation; memory_eval.json | COMPLETE |
| 16 | Unverified can't enter memory | fraud_memory.py + DB trigger trg_memory_requires_confirmed_fraud | RT-17 (first run FAIL → remediated → PASS), test_unreviewed_and_unverified_cannot_enter_memory | COMPLETE |
| 17 | Invalidated excluded | fraud_memory.rank_similar (SQLite status filter) | test_invalidated_case_not_retrieved_even_if_vector_remains, RT-20 | COMPLETE |
| 18 | Matching/differing indicators | fraud_memory.rank_similar, UI similarity cards | brief.similar_fraud_cases has matching/differing (test_confirmed_fraud_saved_indexed_and_searchable) | COMPLETE |
| 19 | Two real versions | config/agent_v1.yaml, agent_v2.yaml | differences: customer cases, memory, conflicts, decline cutoff, memory hold; held-out V1=V2 in rules-only (no memory) | COMPLETE |
| 20 | Rollback changes behavior | data/database.py activate_version/rollback_to_v1, Control Center | V2_EXPERIMENTAL costs 4 vs 1 on A047; rollback restores; tests/test_resilience.py (UI rollback flow not scripted end-to-end) | IN PROGRESS |
| 21 | Simulated failures → fallback | agent/fallback.py, sim flags, Control Center | tests/test_resilience.py: all 7 flags → FALLBACK/ESCALATE/human review; RT-22/23 | COMPLETE |
| 22 | Model routing demonstrable | agent/router.py, Control Center Model Routing | test_router_rules; LLM runs routed to A (Haiku) and B (Sonnet), distinct models, not simulated | COMPLETE |
| 23 | Actual KPI results | evaluation/evaluate.py | results/eval_held_out_*.json (5 runs) | COMPLETE |
| 24 | Five red-team categories executed | evaluation/red_team.py, tests/test_red_team.py | 23/23 pass (rules-only mode; LLM mode not run for red team) | COMPLETE |
| 25 | Findings/fixes/retests documented | docs/red_team_report.md | RT-17 finding, remediation, retest | COMPLETE |
| 26 | Consistent professional UI | ui/ | renders headless; no visual/browser review performed | IN PROGRESS |
| 27 | Logs/audit available | audit_events, logs/*.jsonl, Developer Console | filters + downloads implemented; rendered in smoke test | COMPLETE |
| 28 | README reproducible | README.md | written; reproduction steps not independently verified by a second person | IN PROGRESS |
| 29 | No real data | data/generate_data.py | tests/test_data.py (no PII columns, synthetic IDs) | COMPLETE |
| 30 | No secrets in repo | scan (Phase 8) | scan results recorded in docs/STATUS.md | IN PROGRESS |
