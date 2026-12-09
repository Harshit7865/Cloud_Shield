import pandas as pd
import plotly.express as px
import streamlit as st

from database import db
from views.common import SEV_COLORS, SEV_ORDER


def render():
    st.title("🚨 Threat Detection")
    alerts = db.get_alerts()
    if alerts.empty:
        st.info("No alerts yet.")
        return
    left, right = st.columns([1, 2])
    counts = alerts.groupby(["alert_type", "severity"]).size().reset_index(name="count")
    left.plotly_chart(px.bar(counts, x="alert_type", y="count", color="severity", color_discrete_map=SEV_COLORS,
                             category_orders={"severity": SEV_ORDER}, title="Severity distribution"), width="stretch")
    with right:
        tab1, tab2 = st.tabs(["Rule-based alerts", "ML anomalies"])
        with tab1:
            rules = alerts[alerts["alert_type"] == "rule"]
            st.dataframe(rules[["severity", "rule_id", "title", "user_name", "source_ip", "event_time", "reason"]],
                         width="stretch", hide_index=True)
        with tab2:
            st.caption("Unsupervised Isolation Forest: no labels, so it flags 'unusual', not 'attack'. Expect false positives.")
            an = db.get_anomalies(only_anomalies=True)
            st.dataframe(an[["user", "window_start", "anomaly_score", "reason"]]
                         .sort_values("anomaly_score", ascending=False), width="stretch", hide_index=True)

    st.subheader("Related events for an alert")
    options = {f"#{r.id} {r.severity} - {r.title} ({r.user_name})": r for r in alerts.itertuples()}
    pick = options[st.selectbox("Select alert", list(options))]
    st.write(f"**Reason:** {pick.reason}")
    ids = [i for i in (pick.related_event_ids or "").split(",") if i]
    ev = db.get_events()
    if ids:
        st.dataframe(ev[ev["event_id"].isin(ids)][["timestamp", "user", "source_ip", "event_name", "outcome", "details"]],
                     width="stretch", hide_index=True)
    else:
        st.caption("Anomaly alerts cover a whole 1-hour window of the user's activity.")
        start = pd.Timestamp(pick.event_time)
        win = ev[(ev["user"] == pick.user_name) & (ev["timestamp"] >= start) & (ev["timestamp"] < start + pd.Timedelta(hours=1))]
        st.dataframe(win[["timestamp", "user", "source_ip", "event_name", "outcome"]], width="stretch", hide_index=True)
