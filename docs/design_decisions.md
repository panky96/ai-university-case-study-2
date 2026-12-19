# Design decisions

## D1. Option B — tool calling with selective RAG
Alternatives: **A** conventional RAG + tool calls; **B** primarily tool calls, RAG only for policies and precedent; **C** one combined index of policies and operational snapshots.
Chosen **B** because: live transaction facts must be current (an index is not the source of truth); snapshots in a vector index go stale; policies and precedents have different retrieval needs (whole-clause vs short case notes → two indexes); authorization is simple and auditable at a structured tool gateway but impossible to enforce per-record inside a vector index.

## D2. Deterministic eligibility, LLM proposes
Python decides which action is eligible; the LLM cannot widen it. LLM is not told the rules verdict (avoids anchoring). Result: a model outage degrades to the rules fallback instead of failing.

## D3. Embedding model
Compared MiniLM-L6 and bge-small on 10 policy + 10 case-note queries (`evaluation/results/retrieval_eval.json`): mean P@1 0.80 vs 0.85 → **bge-small** (BGE query prefix applied, normalized vectors, inner product). 20 hand-written queries: small sample; thresholds (policy 0.74, precedent 0.61) were tuned on the same queries and are optimistic.

## D4. Hybrid similarity calibration
Start cutoff 0.80 retrieved nothing on dev/calibration relevance pairs (recall 0). Sweep (F0.5, precision favoured) selected **0.75** (precision 1.0, recall 0.44, 290 pairs/18 relevant). Semantic cosine is rescaled `(cos−0.5)/0.5` because bge cosines are compressed (templated summaries share most words, so the semantic channel discriminates weakly; the structured channel carries much of the signal). Optimistic: tuned and scored on the same alerts.

## D5. Confidence threshold
Start 0.85. On the 15 calibration alerts every threshold 0.50–0.90 gave the same cost (0), so there is no evidence to move it; kept at 0.85 (0.95 cost 1). The mandatory rules, not the threshold, drive outcomes at this sample size.

## D6. Memory design
Templated, identifier-free summaries (no LLM-written text enters the index); SQLite is authoritative and re-checked at query time (`verification_status`, `index_status`, `confirmed_at ≤ investigation start`); simple rebuild instead of incremental sync.

## D7. V2 "memory hold"
A strong match to verified fraud only blocks APPROVE (human review). It must not turn an evidence-backed DECLINE into ESCALATE — a bug found during the memory experiment and fixed (see learning/mistakes.md #8).

## D8. UI
Native Streamlit components; minimal CSS with our own classes only; theme via Streamlit's own settings (light/dark), Plotly template follows `st.context.theme`. Investigation runs in a daemon thread with a `st.fragment(run_every=1)` progress view fed by real audit events.

## D9. Simulated identity
`analyst.demo` is a labelled local identity, **not** authentication.
