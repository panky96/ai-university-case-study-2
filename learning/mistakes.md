# Mistakes and lessons (actionable)

## 1. Assumed OpenRouter model slugs (Phase 2)
- **What:** Plan/`.env.example` used `anthropic/claude-haiku-5-5`; OpenRouter's real slugs use dots (`claude-haiku-5.5`).
- **Root cause:** guessed the slug format from the vendor's own model IDs instead of querying the provider.
- **Fix:** listed `https://openrouter.ai/api/v1/models` (public, no key) and corrected `.env.example`.
- **Reuse:** always verify provider-specific model identifiers against the provider's model list at setup time.

## 2. Threshold sweep truncated at its range edge (Phase 2)
- **What:** first F0.5 sweep (0.10–0.68) "selected" 0.68 for the policy index — simply the last grid point.
- **Root cause:** bge cosine scores have a high floor (~0.6+), so the useful range sat beyond my grid.
- **Fix:** widened to 0.30–0.95 → policy 0.74 (P=1.0, R=0.9 on the 20 labelled queries), precedent 0.61 (marginal gain).
- **Reuse:** if the optimum is on the boundary of a sweep, the sweep is wrong. Thresholds are tuned on the same 20 queries -> optimistic; reported as such.

## 3. Cold start counted against the tool timeout (Phase 2)
- **What:** first `search_*` call timed out at 3s (x2 with retry) because it loaded the embedding model and built the index inside the worker.
- **Root cause:** lazy initialization inside the timed section.
- **Fix:** `retrieval.warm_up()` called at app/investigation start, outside tool timeouts. Cold vs warm latency must be reported separately in evaluation.
- **Reuse:** never lazy-load heavy resources inside a timed/retried call path.

## 4. Test isolation via shared session DB + fixed investigation id (Phase 2)
- **What:** parametrized rejection tests failed together but passed alone (audit-row counts accumulated).
- **Fix:** unique investigation id per test. Tests that mutate shared state (sim flags) reset in `finally`.

## 5. Node guard skipped the fallback node (Phase 3)
- **What:** the generic node wrapper returns early when `state.failure` is set; the fallback node used the same wrapper, so it would never have run.
- **Fix:** `guarded=False` for the fallback node (also skips deadline/run-context checks there). Caught by review before the first fallback test.
- **Reuse:** a "skip when failed" guard must exempt the failure handler itself.

## 6. Brief call hit max_tokens (Phase 3)
- **What:** first live brief call produced exactly 2200 completion tokens (the cap) and ~12s latency.
- **Fix:** bounded claim counts/text length in the prompt; raised cap to 3000. Truncation would otherwise surface as a parse failure -> repair -> fallback.
- **Reuse:** check completion_tokens == max_tokens in LLM logs; a value equal to the cap means truncation risk.

## 7. Design choice: LLM is not told the rules verdict (Phase 3)
- The reasoning prompt gets facts, indicators and policies, not the rules recommendation/eligibility. Python then accepts the proposal only if it equals the eligible action (or is ESCALATE). This keeps the LLM measurable and red-team-able; cost: LLM-mode results can differ from rules-only. Evaluate both.
