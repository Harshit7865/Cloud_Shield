"""CloudShield dashboard. Run:  streamlit run app.py"""
import streamlit as st

from database import db
from detection.rule_engine import RULES
from services import auth, pipeline
from views import alerts, analytics, cloud_activity, overview, settings, threat_detection

st.set_page_config(page_title="CloudShield", page_icon="🛡️", layout="wide")

db.init_db()
db.upsert_rules(RULES)
if db.count_events() == 0:                       # first run: load simulated sample logs
    with st.spinner("Loading simulated sample logs..."):
        pipeline.run_pipeline("sample_json", notify=False)

PAGES = {
    "Overview": overview, "Cloud Activity": cloud_activity, "Threat Detection": threat_detection,
    "Alert Management": alerts, "Analytics": analytics, "Settings": settings,
}
st.sidebar.title("🛡️ CloudShield")
choice = st.sidebar.radio("Navigation", list(PAGES))
auth.sidebar_login()
PAGES[choice].render()
