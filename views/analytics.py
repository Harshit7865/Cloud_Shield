import plotly.express as px
import streamlit as st

from database import db
from views.common import SEV_COLORS, SEV_ORDER


def render():
    st.title("📈 Analytics")
    ev = db.get_events()
    if ev.empty:
        st.info("No events loaded yet.")
        return
    logins = ev[ev["event_name"] == "ConsoleLogin"].copy()
    logins["day"] = logins["timestamp"].dt.strftime("%Y-%m-%d")
    c1, c2 = st.columns(2)
    daily = logins.groupby(["day", "outcome"]).size().reset_index(name="count")
    c1.plotly_chart(px.bar(daily, x="day", y="count", color="outcome", barmode="group", title="Login activity per day"),
                    width="stretch")
    fails = logins[logins["outcome"] == "Failure"].copy()
    if fails.empty:
        c2.info("No failed logins.")
    else:
        fails["hour"] = fails["timestamp"].dt.floor("h")
        c2.plotly_chart(px.line(fails.groupby("hour").size().reset_index(name="failed"), x="hour", y="failed",
                                markers=True, title="Failed logins per hour"), width="stretch")
    c3, c4 = st.columns(2)
    c3.plotly_chart(px.bar(ev.groupby(["user", "outcome"]).size().reset_index(name="count"), x="user", y="count",
                           color="outcome", title="User activity"), width="stretch")
    top = ev["event_name"].value_counts().head(12).reset_index()
    top.columns = ["event_name", "count"]
    c4.plotly_chart(px.bar(top, x="count", y="event_name", orientation="h", title="Event frequency"), width="stretch")

    an = db.get_anomalies()
    c5, c6 = st.columns(2)
    if an.empty:
        c5.info("No anomaly results (need at least 20 user-hour windows).")
    else:
        an["label"] = an["is_anomaly"].map({1: "Anomalous", 0: "Normal"})
        c5.plotly_chart(px.scatter(an, x="window_start", y="anomaly_score", color="label", hover_data=["user"],
                                   title="Anomaly score per user-hour (higher = more unusual)"), width="stretch")
    al = db.get_alerts()
    if not al.empty:
        sev = al["severity"].value_counts().reindex(SEV_ORDER, fill_value=0).reset_index()
        sev.columns = ["severity", "count"]
        c6.plotly_chart(px.pie(sev, names="severity", values="count", color="severity", color_discrete_map=SEV_COLORS,
                               title="Severity distribution"), width="stretch")
