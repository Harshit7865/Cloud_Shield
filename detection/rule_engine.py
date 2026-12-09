"""Rule-based threat detection. Every rule uses thresholds + context to avoid false positives."""
import hashlib

import pandas as pd

RULES = [
    {"rule_id": "R001", "name": "Repeated failed console logins", "default_severity": "Medium",
     "description": "Many failed ConsoleLogin attempts for the same user in a short time (possible brute force).",
     "condition_text": "failed ConsoleLogin count per user >= failed_login_count within failed_login_window_min minutes (High if >= 2x)"},
    {"rule_id": "R002", "name": "Possible account takeover (failures then success)", "default_severity": "Critical",
     "description": "A brute-force burst (R001) was followed by a successful login for the same user.",
     "condition_text": "successful ConsoleLogin within 10 minutes after an R001 burst"},
    {"rule_id": "R003", "name": "Unusual login (off-hours from new IP)", "default_severity": "Medium",
     "description": "Successful login outside business hours from an IP this user has never used before.",
     "condition_text": "login hour outside business hours AND source IP not seen in user's earlier history (needs min_history_events)"},
    {"rule_id": "R004", "name": "Repeated access-denied events", "default_severity": "Medium",
     "description": "A user keeps trying actions they are not allowed to do (permission probing).",
     "condition_text": "AccessDenied count per user >= access_denied_count within access_denied_window_min minutes (High if >= 2x)"},
    {"rule_id": "R005", "name": "IAM permission change", "default_severity": "Medium",
     "description": "Sensitive IAM change (policy attach, access key creation, user creation...).",
     "condition_text": "event in IAM change list; High if outside business hours; Critical if AdministratorAccess is involved"},
    {"rule_id": "R006", "name": "Burst of resource modification/deletion", "default_severity": "High",
     "description": "Many destructive/modify actions by one user in a short time.",
     "condition_text": "modify/delete events per user >= modify_count within modify_window_min minutes"},
    {"rule_id": "R007", "name": "Unusual API call burst", "default_severity": "Medium",
     "description": "Very high API request rate from one user (possible stolen key or automation abuse).",
     "condition_text": "API calls per user >= api_burst_count within api_burst_window_min minutes (High if >= 3x)"},
]
RULE_BY_ID = {r["rule_id"]: r for r in RULES}

IAM_CHANGE_EVENTS = {"AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy",
                     "CreateAccessKey", "CreateUser", "DeleteUser", "CreateLoginProfile",
                     "UpdateAssumeRolePolicy", "AddUserToGroup", "CreatePolicyVersion"}
MODIFY_EVENTS = {"TerminateInstances", "StopInstances", "DeleteBucket", "DeleteSecurityGroup",
                 "AuthorizeSecurityGroupIngress", "PutBucketPolicy", "DeleteVolume",
                 "ModifyInstanceAttribute", "DeleteDBInstance"}


def find_bursts(times, window, threshold):
    """times: sorted list of Timestamps. Return list of (start_idx, end_idx) where
    at least `threshold` events happen within `window`. Overlapping bursts are not repeated."""
    bursts, i, n = [], 0, len(times)
    while i < n:
        j = i
        while j + 1 < n and times[j + 1] - times[i] <= window:
            j += 1
        if j - i + 1 >= threshold:
            bursts.append((i, j))
            i = j + 1
        else:
            i += 1
    return bursts


def _bursts_per_user(df, window_min, threshold):
    window = pd.Timedelta(minutes=window_min)
    for user, g in df.groupby("user"):
        g = g.sort_values("timestamp")
        for i, j in find_bursts(g["timestamp"].tolist(), window, threshold):
            yield user, g.iloc[i:j + 1]


def _off_hours(ts, th):
    return ts.hour < th["business_hours_start"] or ts.hour >= th["business_hours_end"]


def _alert(rule_id, severity, user, ip, when, reason, event_ids):
    key = hashlib.sha1(f"{rule_id}|{user}|{when.isoformat()}".encode()).hexdigest()[:20]
    return {"alert_key": key, "alert_type": "rule", "rule_id": rule_id,
            "title": RULE_BY_ID[rule_id]["name"], "severity": severity, "user": user,
            "source_ip": ip, "event_time": when.isoformat(), "reason": reason,
            "related_event_ids": ",".join(event_ids[:50])}


def _ips(sub):
    return ", ".join(sorted(sub["source_ip"].unique())[:3])


def rule_failed_logins(df, th):
    """R001 + R002."""
    alerts = []
    fails = df[(df["event_name"] == "ConsoleLogin") & (df["outcome"] == "Failure")]
    T = th["failed_login_count"]
    for user, sub in _bursts_per_user(fails, th["failed_login_window_min"], T):
        n, start, end = len(sub), sub["timestamp"].min(), sub["timestamp"].max()
        sev = "High" if n >= 2 * T else "Medium"
        alerts.append(_alert("R001", sev, user, _ips(sub), start,
                             f"{n} failed console logins for '{user}' within {th['failed_login_window_min']} min "
                             f"(threshold {T}) from IP(s): {_ips(sub)}", sub["event_id"].tolist()))
        later = df[(df["user"] == user) & (df["event_name"] == "ConsoleLogin") & (df["outcome"] == "Success")
                   & (df["timestamp"] > end) & (df["timestamp"] <= end + pd.Timedelta(minutes=10))]
        if not later.empty:
            first = later.iloc[0]
            alerts.append(_alert("R002", "Critical", user, first["source_ip"], first["timestamp"],
                                 f"Successful login for '{user}' from {first['source_ip']} right after {n} failed attempts "
                                 f"- possible account takeover", sub["event_id"].tolist() + [first["event_id"]]))
    return alerts


def rule_unusual_login(df, th):
    """R003."""
    alerts = []
    logins = df[(df["event_name"] == "ConsoleLogin") & (df["outcome"] == "Success")]
    for _, row in logins.iterrows():
        if not _off_hours(row["timestamp"], th):
            continue
        history = df[(df["user"] == row["user"]) & (df["timestamp"] < row["timestamp"])]
        if len(history) < th["min_history_events"] or row["source_ip"] in set(history["source_ip"]):
            continue
        alerts.append(_alert("R003", "Medium", row["user"], row["source_ip"], row["timestamp"],
                             f"Login by '{row['user']}' at {row['timestamp'].strftime('%H:%M')} UTC (outside business hours) "
                             f"from new IP {row['source_ip']}", [row["event_id"]]))
    return alerts


def rule_access_denied(df, th):
    """R004."""
    alerts, T = [], th["access_denied_count"]
    for user, sub in _bursts_per_user(df[df["outcome"] == "AccessDenied"], th["access_denied_window_min"], T):
        n = len(sub)
        names = ", ".join(sorted(sub["event_name"].unique())[:4])
        alerts.append(_alert("R004", "High" if n >= 2 * T else "Medium", user, _ips(sub), sub["timestamp"].min(),
                             f"{n} access-denied events for '{user}' within {th['access_denied_window_min']} min "
                             f"(threshold {T}); actions tried: {names}", sub["event_id"].tolist()))
    return alerts


def rule_iam_change(df, th):
    """R005."""
    alerts = []
    iam = df[df["event_name"].isin(IAM_CHANGE_EVENTS) & (df["outcome"] == "Success")]
    for _, row in iam.iterrows():
        sev, why = "Medium", "IAM change"
        if _off_hours(row["timestamp"], th):
            sev, why = "High", "IAM change outside business hours"
        if "AdministratorAccess" in str(row["details"]):
            sev, why = "Critical", "IAM change involving AdministratorAccess"
        alerts.append(_alert("R005", sev, row["user"], row["source_ip"], row["timestamp"],
                             f"{why}: {row['event_name']} by '{row['user']}' from {row['source_ip']}. Details: {row['details']}",
                             [row["event_id"]]))
    return alerts


def rule_resource_modification(df, th):
    """R006."""
    alerts, T = [], th["modify_count"]
    mods = df[df["event_name"].isin(MODIFY_EVENTS) & (df["outcome"] == "Success")]
    for user, sub in _bursts_per_user(mods, th["modify_window_min"], T):
        alerts.append(_alert("R006", "High", user, _ips(sub), sub["timestamp"].min(),
                             f"{len(sub)} modify/delete actions by '{user}' within {th['modify_window_min']} min "
                             f"(threshold {T}): {', '.join(sorted(sub['event_name'].unique()))}", sub["event_id"].tolist()))
    return alerts


def rule_api_burst(df, th):
    """R007."""
    alerts, T = [], th["api_burst_count"]
    for user, sub in _bursts_per_user(df, th["api_burst_window_min"], T):
        n = len(sub)
        alerts.append(_alert("R007", "High" if n >= 3 * T else "Medium", user, _ips(sub), sub["timestamp"].min(),
                             f"{n} API calls by '{user}' within {th['api_burst_window_min']} min (threshold {T}) "
                             f"from IP(s): {_ips(sub)}", sub["event_id"].tolist()))
    return alerts


def run_all_rules(df, th):
    if df is None or df.empty:
        return []
    alerts = []
    for rule in (rule_failed_logins, rule_unusual_login, rule_access_denied,
                 rule_iam_change, rule_resource_modification, rule_api_burst):
        alerts.extend(rule(df, th))
    return sorted(alerts, key=lambda a: a["event_time"])
