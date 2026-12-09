"""Small helpers shared by dashboard pages."""
import streamlit as st

SEV_COLORS = {"Low": "#4CAF50", "Medium": "#FFC107", "High": "#FF7043", "Critical": "#D32F2F"}
SEV_ORDER = ["Low", "Medium", "High", "Critical"]


def origin_banner(events):
    if events.empty:
        st.info("No events loaded yet. Go to Settings > Data source and load logs.")
        return
    origins = set(events["data_origin"])
    if "simulated" in origins:
        st.warning("Data source: SIMULATED sample logs (not real AWS activity).")
    if "aws" in origins:
        st.success("Data source: REAL AWS logs.")
