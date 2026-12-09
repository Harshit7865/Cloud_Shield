import streamlit as st

from database import db


def render():
    st.title("☁️ Cloud Activity")
    ev = db.get_events()
    if ev.empty:
        st.info("No events loaded yet.")
        return
    c = st.columns(4)
    users = c[0].multiselect("User", sorted(ev["user"].unique()))
    names = c[1].multiselect("Event name", sorted(ev["event_name"].unique()))
    outs = c[2].multiselect("Outcome", sorted(ev["outcome"].unique()))
    ip = c[3].text_input("Source IP contains")
    if users:
        ev = ev[ev["user"].isin(users)]
    if names:
        ev = ev[ev["event_name"].isin(names)]
    if outs:
        ev = ev[ev["outcome"].isin(outs)]
    if ip:
        ev = ev[ev["source_ip"].str.contains(ip, regex=False)]
    st.caption(f"{len(ev)} events")
    st.dataframe(ev[["timestamp", "user", "source_ip", "event_name", "outcome", "error_code", "details", "data_origin"]]
                 .sort_values("timestamp", ascending=False), width="stretch", hide_index=True)
    st.subheader("Activity per user")
    st.bar_chart(ev["user"].value_counts())
