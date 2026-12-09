"""Turn events into numbers: one row per (user, 1-hour window)."""
import pandas as pd

from detection.rule_engine import IAM_CHANGE_EVENTS, MODIFY_EVENTS

FEATURE_COLS = ["total_events", "failed_logins", "successful_logins", "access_denied",
                "unique_ips", "unique_event_names", "iam_events", "modify_events", "off_hours_events"]


def extract_features(df, th):
    if df is None or df.empty:
        return pd.DataFrame(columns=["user", "window_start"] + FEATURE_COLS)
    d = df.copy()
    d["window_start"] = d["timestamp"].dt.floor("h")
    is_login = d["event_name"] == "ConsoleLogin"
    d["failed_logins"] = (is_login & (d["outcome"] == "Failure")).astype(int)
    d["successful_logins"] = (is_login & (d["outcome"] == "Success")).astype(int)
    d["access_denied"] = (d["outcome"] == "AccessDenied").astype(int)
    d["iam_events"] = d["event_name"].isin(IAM_CHANGE_EVENTS).astype(int)
    d["modify_events"] = d["event_name"].isin(MODIFY_EVENTS).astype(int)
    hour = d["timestamp"].dt.hour
    d["off_hours_events"] = ((hour < th["business_hours_start"]) | (hour >= th["business_hours_end"])).astype(int)
    feats = d.groupby(["user", "window_start"]).agg(
        total_events=("event_id", "count"), failed_logins=("failed_logins", "sum"),
        successful_logins=("successful_logins", "sum"), access_denied=("access_denied", "sum"),
        unique_ips=("source_ip", "nunique"), unique_event_names=("event_name", "nunique"),
        iam_events=("iam_events", "sum"), modify_events=("modify_events", "sum"),
        off_hours_events=("off_hours_events", "sum"),
    ).reset_index()
    return feats.sort_values("window_start").reset_index(drop=True)
