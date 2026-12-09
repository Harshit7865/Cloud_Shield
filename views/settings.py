import os

import streamlit as st

import config
from database import db
from services import auth, pipeline


def render():
    st.title("⚙️ Settings")
    admin = auth.is_admin()
    if not admin:
        st.warning("Log in as admin (sidebar) to change settings.")
    th = db.get_settings()

    st.subheader("Detection thresholds")
    with st.form("thresholds"):
        c = st.columns(3)
        new = {
            "failed_login_count": c[0].number_input("Failed logins to alert", 2, 100, int(th["failed_login_count"])),
            "failed_login_window_min": c[1].number_input("Failed-login window (min)", 1, 120, int(th["failed_login_window_min"])),
            "access_denied_count": c[2].number_input("Access-denied count", 2, 100, int(th["access_denied_count"])),
            "access_denied_window_min": c[0].number_input("Access-denied window (min)", 1, 120, int(th["access_denied_window_min"])),
            "modify_count": c[1].number_input("Modify/delete actions", 2, 100, int(th["modify_count"])),
            "modify_window_min": c[2].number_input("Modify window (min)", 1, 120, int(th["modify_window_min"])),
            "api_burst_count": c[0].number_input("API burst count", 5, 1000, int(th["api_burst_count"])),
            "api_burst_window_min": c[1].number_input("API burst window (min)", 1, 60, int(th["api_burst_window_min"])),
            "business_hours_start": c[2].number_input("Business hours start (UTC)", 0, 23, int(th["business_hours_start"])),
            "business_hours_end": c[0].number_input("Business hours end (UTC)", 1, 24, int(th["business_hours_end"])),
            "anomaly_contamination": c[1].slider("ML expected anomaly share", 0.01, 0.20, float(th["anomaly_contamination"]), 0.01),
            "notify_min_severity": c[2].selectbox("Notify from severity", config.SEVERITIES[1:],
                                                  index=config.SEVERITIES[1:].index(th["notify_min_severity"])),
        }
        if st.form_submit_button("Save thresholds", disabled=not admin) and admin:
            for k, v in new.items():
                db.set_setting(k, v if isinstance(v, (str, float)) else int(v))
            st.success("Saved. Re-run analysis for new thresholds to apply.")

    st.subheader("Data source")
    source = st.selectbox("Load logs from", list(pipeline.SOURCES), format_func=pipeline.SOURCES.get, disabled=not admin)
    hours = st.slider("AWS look-back (hours)", 1, 90 * 24, 24) if source.startswith("aws") else 24
    if source.startswith("aws"):
        st.caption("Needs AWS profile + IAM permissions (see README). Real AWS data replaces the current data.")
    if st.button("Load & analyze", disabled=not admin):
        try:
            with st.spinner("Processing..."):
                res = pipeline.run_pipeline(source, hours=hours)
            st.success(f"Done: {res['log_stats']['valid']} valid events, {res['rule_alerts']} rule alerts, "
                       f"{res['anomaly_alerts']} anomaly alerts. Bad records: {res['log_stats']['invalid']}, "
                       f"duplicates removed: {res['log_stats']['duplicates']}.")
        except Exception as exc:
            st.error(f"Could not load logs: {type(exc).__name__}: {exc}")

    st.subheader("Alert preferences")
    st.write(f"Local alert log: `{config.ALERT_LOG.name}` (always on)")
    sns_on = os.getenv("ENABLE_SNS", "false").lower() == "true"
    st.write(f"AWS SNS email: **{'enabled' if sns_on and os.getenv('SNS_TOPIC_ARN') else 'disabled'}** (set in .env)")
    if admin and st.button("Delete all events/alerts"):
        db.reset_data()
        st.success("Data deleted.")
