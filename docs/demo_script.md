# Live demo script (≈10 min)

Setup: `streamlit run app.py` (first run builds the synthetic DB; `.env` optional → rules-only labelled mode).

1. **Normal investigation** — Alert Queue → pick A004 (high priority) → *Investigate*. Watch real workflow events, then the 7 tabs (tool trace shows every gateway call). Submit human decision: Accept, justification, outcome *Unresolved*.
2. **Memory learning** — Investigate another account-takeover alert (e.g. A024), decline, outcome **Confirmed fraud** → memory saved + indexed. Fraud Intelligence shows the new `MEM-…` record (sanitized summary, no identifiers).
3. **Recurring pattern** — Control Center → activate **V2**. Investigate a related alert (e.g. A004 after A024 was confirmed in a fresh reset): *Similar Historical Cases* shows matching/differing indicators and similarity scores with the warning that similarity ≠ fraud.
4. **Legitimate lookalike** — Evaluation → Fraud Memory Evaluation: lookalikes are approved, 0 wrongly declined; similarity can only raise scrutiny.
5. **Security** — Evaluation → Red-Team Laboratory → *Run*: injection, unauthorized tool call (RT-07/09), cross-customer (RT-03/04). Open an expander for attempted tools/params, blocked calls, trace; Control Center → Developer Console shows the `TOOL_CALL_REJECTED` audit events.
6. **Versioning & rollback** — Evaluation → Agent Comparison → *Run on V1, V2, V2_EXPERIMENTAL* for **A047**: experimental declines a conflict case (cost 4 vs 1). Control Center → activate V2_EXPERIMENTAL, investigate A047 (DECLINE), then **Roll back to V1**, re-run on a fresh alert state (or sandbox) → ESCALATE restored.
7. **Fallback** — Control Center → Failure Simulation → toggle *device tool failure* → investigate: banner "FALLBACK ACTIVE", ESCALATE, evidence preserved, human review still required. Reset simulations.
8. **Model router** — Control Center → Model Routing: try (risk 30, amount 50) → A; (risk 85 or conflict) → B; LLM unavailable → C. Simulated vs actual execution is labelled.
9. **Evaluation** — Evaluation → KPI Dashboard (numerators/denominators), confusion matrix, comparison table, red team, limitations (30 synthetic alerts ≠ production readiness).

## 10. Live feed (simulated ingestion → poller → ticket → investigation)
1. Open **Live Feed**; confirm the poller shows "running".
2. Click **Account takeover pattern** (or submit the manual form). The event appears as *Waiting for poller*.
3. Within one poll interval (default 3 s) it becomes **Ticket created** (`ALxxx`); the **Normal purchase** preset instead ends *Screened — no ticket*.
4. The ticket shows in **Alert Queue** (source = Live, status New) and in the Overview "Pending investigations" KPI.
5. Open it → **Run investigation** → recommendation, brief and the mandatory human review panel.
Toggle **Pause poller** to show events staying PENDING. Screening is deterministic (no LLM) and only raises tickets; it never approves or declines.

## 11. Tool health
Control Center → **Tool Health** → *Run health check*: every tool is probed through the real gateway and each backing connection (SQLite, FAISS indexes, embedding model, LLM config, live-feed poller) is checked. Enable a switch in **Failure Simulation** (e.g. device tool failure) and re-run: that tool shows *Simulated failure* while the rest stay OK. Reset the switches to return to healthy.
