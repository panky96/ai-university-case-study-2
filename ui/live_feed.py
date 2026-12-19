"""Live Feed: simulate incoming transactions, watch the poller screen them and raise tickets."""
import json

import streamlit as st

from agent import ingest as I
from ui import components as C

EV_LABEL = {"PENDING": "⏳ Waiting for poller", "SCREENING": "🔵 Screening", "SCREENED_NO_ALERT": "✅ Screened — no ticket",
            "ALERT_CREATED": "🎫 Ticket created", "ERROR": "🔴 Screening error"}


def _customers():
    c = C.conn()
    try:
        return [r[0] for r in c.execute("SELECT customer_id FROM customers ORDER BY 1")]
    finally:
        c.close()


def _submit(fn, *a, **k):
    try:
        r = fn(*a, **k)
        st.toast(f"Live event submitted ({r['transaction_id']}). The poller will pick it up shortly.", icon="📡")
    except Exception as e:
        st.error(f"Could not submit event: {e}")


@st.fragment(run_every=2.0)
def _events():
    d = C.df("""SELECT e.event_id, e.status, e.source_preset AS preset, t.customer_id, t.amount/100.0 AS amount, t.merchant_id, t.device_id,
                t.authentication_failure_count AS auth_fail, e.screening_score AS score, e.screening_signals AS signals,
                e.alert_id, a.investigation_status AS ticket_status, t.transaction_timestamp AS simulated_event_time
                FROM live_events e JOIN transactions t USING(transaction_id) LEFT JOIN alerts a USING(alert_id)
                ORDER BY e.event_id DESC LIMIT 25""")
    if d.empty:
        C.empty("No live events yet.", "Submit a preset or the manual form above.")
        return
    d["status"] = d["status"].map(lambda s: EV_LABEL.get(s, s))
    d["signals"] = d["signals"].map(lambda s: ", ".join(json.loads(s)))
    d["ticket_status"] = d["ticket_status"].map(lambda s: C.LABEL.get(s, s) if s else "")
    st.dataframe(d, hide_index=True, width="stretch",
                 column_config={"amount": st.column_config.NumberColumn("Amount", format="%.2f"),
                                "score": st.column_config.ProgressColumn("Screening score", min_value=0, max_value=100, format="%d")})
    tickets = d[d.alert_id.notna()]
    if not tickets.empty:
        pick = st.selectbox("Ticket", tickets.alert_id.tolist(), key="lf_pick")
        if st.button(f"Open {pick} for investigation", type="primary"):
            st.session_state["alert_id"] = pick
            st.switch_page(C.PAGES["investigation"])


def render():
    C.page_header("Live Feed", "Simulate incoming card transactions. A background poller screens them with deterministic rules and "
                  "raises a ticket (alert) when something looks suspicious. Screening never approves or declines anything.")
    ps = I.poller_status()
    a, b, c = st.columns([2, 2, 2])
    a.markdown(f"**Poller:** {'🟢 running' if ps['running'] and not ps['paused'] else '🟠 paused' if ps['paused'] else '🔴 stopped'} · every {ps['interval_s']}s")
    b.caption(f"Last poll: {ps['last_poll'] or '—'} · polls: {ps['polls']}" + (f" · last error: {ps['last_error']}" if ps["last_error"] else ""))
    paused = c.toggle("Pause poller", value=ps["paused"], help="While paused, submitted events stay PENDING.")
    if paused != ps["paused"]:
        I.set_paused(paused); st.rerun()
    if not ps["running"]:
        I.start_poller()
    st.caption("Event time is a simulated clock (just after the latest stored transaction) so history lookback behaves like the seeded data. Synthetic data only.")

    st.markdown("#### Quick scenarios")
    cust = st.selectbox("Customer", _customers(), help="Presets are built from this customer's own history.", key="lf_cust")
    cols = st.columns(4)
    for i, (k, (title, desc)) in enumerate(I.PRESETS.items()):
        with cols[i % 4]:
            if st.button(title, key=f"lf_{k}", help=desc, width="stretch"):
                _submit(I.submit_preset, k, cust)
            st.caption(desc)

    with st.expander("Manual transaction"):
        c = C.conn()
        mer = [r[0] for r in c.execute("SELECT merchant_id FROM merchants ORDER BY 1")]
        dev = [None] + [r[0] for r in c.execute("SELECT device_id FROM devices ORDER BY 1")]
        c.close()
        with st.form("lf_manual"):
            f1, f2, f3 = st.columns(3)
            cu = f1.selectbox("Customer", _customers(), key="lf_m_c"); me = f2.selectbox("Merchant", mer)
            de = f3.selectbox("Device", dev, format_func=lambda x: "— none (missing) —" if x is None else x)
            g1, g2, g3, g4 = st.columns(4)
            amt = g1.number_input("Amount (major units)", min_value=0.01, value=50.0, step=10.0)
            ch = g2.selectbox("Channel", I.CHANNELS); au = g3.selectbox("Auth status", I.AUTH_STATUSES)
            af = g4.number_input("Auth failures", 0, 20, 0)
            note = st.text_input("Transaction note (untrusted free text)", max_chars=200)
            if st.form_submit_button("Submit live transaction", type="primary"):
                try:
                    t = I.LiveTxn(customer_id=cu, merchant_id=me, device_id=de, amount=int(round(amt * 100)), channel=ch,
                                  auth_status=au, auth_failures=int(af), note=note)
                    _submit(I.submit_live_transaction, t)
                except Exception as e:
                    st.error(f"Invalid input: {e}")

    st.markdown("#### Live events")
    _events()
