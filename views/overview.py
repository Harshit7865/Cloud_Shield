import plotly.express as px
import streamlit as st

from database import db
from views.common import SEV_COLORS, SEV_ORDER, origin_banner


def render():
    st.title("🛡️ Overview")
    origin_banner(db.get_events())
    s = db.get_summary()
    c = st.columns(4)
    c[0].metric("Events analysed", s["total_events"])
    c[1].metric("Security alerts", s["total_alerts"])
    c[2].metric("High alerts", s["high_alerts"])
    c[3].metric("Critical alerts", s["critical_alerts"])
    c = st.columns(3)
    c[0].metric("ML anomalies", s["anomalies"])
    c[1].metric("Successful logins", s["successful_logins"])
    c[2].metric("Failed logins", s["failed_logins"])

    alerts = db.get_alerts()
    if not alerts.empty:
        st.subheader("Alerts by severity")
        counts = alerts["severity"].value_counts().reindex(SEV_ORDER, fill_value=0).reset_index()
        counts.columns = ["severity", "count"]
        st.plotly_chart(px.bar(counts, x="severity", y="count", color="severity", color_discrete_map=SEV_COLORS),
                        width="stretch")
        st.subheader("Latest critical / high alerts")
        top = alerts[alerts["severity"].isin(["Critical", "High"])].head(8)
        st.dataframe(top[["severity", "title", "user_name", "event_time", "status"]], width="stretch", hide_index=True)
