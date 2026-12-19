# Engineering decisions worth reusing
- Put every authorization/limit check in one gateway; derive entity IDs from a server-side scope, never from model output.
- Let Python compute what is *eligible*; let the LLM only choose among eligible actions or escalate.
- Make SQLite the authority and re-check it at query time; treat vector indexes as caches that can be stale.
- Enforce human-in-the-loop with DB triggers, not only UI state; make duplicate starts idempotent for Streamlit reruns.
- Run long work in a thread and show real audit events with `st.fragment(run_every=…)`; use `AppTest` for headless UI checks.
- Calibrate on a separate split, freeze config hashes, then run held-out once per config.
- Label rules-only/fallback/simulated modes everywhere; never present them as LLM or two-model results.
