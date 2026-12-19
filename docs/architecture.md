# FraudLens AI — Architecture

Modular monolith (one Python process). Principle: **tools establish what happened; RAG establishes which policies and precedents apply; the agent explains the evidence; the human makes the decision.**

```mermaid
flowchart LR
  UI[Streamlit UI<br/>6 pages] -->|start / submit_review| G[LangGraph workflow<br/>agent/graph.py]
  G --> GW[Tool gateway<br/>agent/security.py]
  GW --> DB[(SQLite<br/>authoritative)]
  GW --> RET[FAISS: policy index<br/>FAISS: precedent index]
  G --> RE[Deterministic risk engine]
  G --> LLM[LLM router A/B/C<br/>agent/router.py]
  G --> FB[Rules fallback]
  G -->|interrupt| HR{{Human review}}
  HR -->|CONFIRMED_FRAUD only| FM[Fraud memory<br/>fraud_memory.py]
  FM --> DB
  FM --> RET
```

## Workflow (one primary agent, bounded)
`validate_alert → establish_scope → select_route → collect_evidence → retrieve_policies → retrieve_precedents → retrieve_memory (V2) → risk → propose → write_brief → apply_constraints → finalize_brief → human_review (interrupt) → save_decision → update_memory → finalize`. Any failure edge → `fallback → human_review`. State is checkpointed (LangGraph `SqliteSaver`, thread = investigation id), so Streamlit reruns never restart or duplicate an investigation; start is idempotent per alert.

## Trust boundaries
| Boundary | Enforcement |
|---|---|
| LLM → data | Only through `Gateway.execute`: tool allowlist, version feature flags, param type validation (`extra=forbid`), entity IDs must equal the trusted `Scope`, limits, response field allowlist, timeouts/retries/global deadline, call budget, audit of every rejection |
| Untrusted text | merchant name, transaction note, case notes and memory summaries are returned only under `*_untrusted` fields and never become instructions |
| Human review | SQLite triggers: cannot resolve without a decision; decisions immutable; `fraud_memory` insert requires a stored CONFIRMED_FRAUD decision |
| Ground truth | `evaluation/ground_truth.json` lives outside the DB; no tool or column exposes it (RT-14) |
| Memory write | `save_confirmed_fraud_case` is not registered as a tool (RT-07/RT-17) |

## Decision logic
`risk_engine.assess()` computes indicators, legitimacy signals, missing evidence, conflicts, and which action is *eligible* from live evidence only. The LLM may propose; the final action equals the proposal only if Python deems it eligible and policy support and confidence pass, otherwise ESCALATE. V2 memory matches can **block APPROVE** (→ ESCALATE) but never create a DECLINE.

## Confidence and scores (kept separate)
risk score (ordinal 0–100, not a probability) · recommendation confidence (`0.4·completeness + 0.4·agreement + 0.2·policy_support`, deterministic, uncalibrated) · historical similarity (`0.6·semantic + 0.4·structured`, resemblance only) · verified fraud outcome (human only).

## Tool vs RAG (Option B selected)
See [design_decisions.md](design_decisions.md).
