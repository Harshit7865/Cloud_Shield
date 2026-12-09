import streamlit as st

import config
from database import db
from services import alert_service, auth


def render():
    st.title("📋 Alert Management")
    c = st.columns(3)
    sev = c[0].selectbox("Severity", ["All"] + config.SEVERITIES[::-1])
    status = c[1].selectbox("Status", ["All"] + config.STATUSES)
    kind = c[2].selectbox("Type", ["All", "rule", "anomaly"])
    alerts = db.get_alerts(None if sev == "All" else sev, None if status == "All" else status,
                           None if kind == "All" else kind)
    m = st.columns(3)
    allal = db.get_alerts()
    for col, s in zip(m, config.STATUSES):
        col.metric(f"{s} alerts", int((allal["status"] == s).sum()) if not allal.empty else 0)
    if alerts.empty:
        st.info("No alerts match the filters.")
        return
    st.dataframe(alerts[["id", "severity", "title", "user_name", "event_time", "status"]], width="stretch", hide_index=True)

    st.subheader("Investigate")
    options = {f"#{r.id} [{r.status}] {r.severity} - {r.title} ({r.user_name})": r for r in alerts.itertuples()}
    a = options[st.selectbox("Select alert", list(options))]
    st.write(f"**Reason:** {a.reason}")
    st.caption(f"Alert time: {a.event_time} | Source IP: {a.source_ip or 'n/a'} | Created: {a.created_at}")

    if not auth.is_admin():
        st.warning("Log in as admin (sidebar) to change status or add notes.")
    else:
        b = st.columns(3)
        if b[0].button("Mark Reviewed", disabled=a.status != "New"):
            alert_service.set_status(a.id, "Reviewed"); st.rerun()
        if b[1].button("Mark Resolved", disabled=a.status == "Resolved"):
            alert_service.set_status(a.id, "Resolved"); st.rerun()
        if b[2].button("Re-open", disabled=a.status == "New"):
            alert_service.set_status(a.id, "New"); st.rerun()
        note = st.text_area("Investigation note", key=f"note_{a.id}")
        if st.button("Add note") and note.strip():
            db.add_note(a.id, note); st.rerun()
        st.caption("CloudShield only alerts. Blocking an IP or changing IAM must be done manually by an administrator.")
    notes = db.get_notes(a.id)
    if not notes.empty:
        st.dataframe(notes, width="stretch", hide_index=True)
