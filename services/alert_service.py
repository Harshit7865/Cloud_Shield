"""Create, store and manage alerts. CloudShield never blocks IPs or changes AWS permissions by itself."""
import hashlib

import pandas as pd

import config
from database import db
from services import notification_service


def build_anomaly_alerts(anomalies, rule_alerts):
    """Anomaly -> alert. Severity is Medium, or High if a rule alert exists for the same user in that hour."""
    alerts = []
    if anomalies is None or anomalies.empty:
        return alerts
    for r in anomalies[anomalies["is_anomaly"]].itertuples():
        end = r.window_start + pd.Timedelta(hours=1)
        corroborated = any(a["user"] == r.user and r.window_start <= pd.Timestamp(a["event_time"]) < end
                           for a in rule_alerts)
        key = hashlib.sha1(f"ANOM|{r.user}|{r.window_start.isoformat()}".encode()).hexdigest()[:20]
        alerts.append({
            "alert_key": key, "alert_type": "anomaly", "rule_id": None,
            "title": "ML anomaly: unusual activity window", "severity": "High" if corroborated else "Medium",
            "user": r.user, "source_ip": "", "event_time": r.window_start.isoformat(),
            "reason": f"Isolation Forest score {r.anomaly_score:.2f}. {r.reason}"
                      + (" (also matched a detection rule)" if corroborated else ""),
            "related_event_ids": ""})
    return alerts


def save_and_notify(alerts, min_severity="High"):
    new = db.insert_alerts(alerts)
    if min_severity:
        for a in new:
            notification_service.notify(a, min_severity)
    return new


def set_status(alert_id, status):
    if status not in config.STATUSES:
        raise ValueError("Invalid status")
    db.update_alert_status(alert_id, status)
