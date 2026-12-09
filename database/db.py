"""All SQLite access. Every query uses ? placeholders (no string-built SQL from user input)."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

import pandas as pd

import config
from database.models import SCHEMA

SEV_ORDER = "CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END"


def _now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_conn():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_conn() as c:
        c.executescript(SCHEMA)


def upsert_rules(rules):
    with get_conn() as c:
        for r in rules:
            c.execute("""INSERT INTO detection_rules(rule_id,name,description,condition_text,default_severity)
                         VALUES(?,?,?,?,?) ON CONFLICT(rule_id) DO UPDATE SET name=excluded.name,
                         description=excluded.description, condition_text=excluded.condition_text,
                         default_severity=excluded.default_severity""",
                      (r["rule_id"], r["name"], r["description"], r["condition_text"], r["default_severity"]))


# ---------- settings ----------
def get_settings():
    settings = dict(config.DEFAULT_SETTINGS)
    with get_conn() as c:
        for row in c.execute("SELECT key, value FROM settings"):
            if row["key"] in settings:
                settings[row["key"]] = json.loads(row["value"])
    return settings


def set_setting(key, value):
    if key not in config.DEFAULT_SETTINGS:
        raise ValueError(f"Unknown setting: {key}")
    with get_conn() as c:
        c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, json.dumps(value)))


# ---------- events ----------
def insert_events(df):
    """Insert clean events. Returns number of NEW rows (duplicates are ignored)."""
    if df is None or df.empty:
        return 0
    with get_conn() as c:
        for user, g in df.groupby("user"):
            c.execute("""INSERT INTO users(username,first_seen,last_seen) VALUES(?,?,?)
                         ON CONFLICT(username) DO UPDATE SET first_seen=MIN(first_seen,excluded.first_seen),
                         last_seen=MAX(last_seen,excluded.last_seen)""",
                      (user, g["timestamp"].min().isoformat(), g["timestamp"].max().isoformat()))
        ids = {r["username"]: r["id"] for r in c.execute("SELECT id, username FROM users")}
        rows = [(r.event_id, r.timestamp.isoformat(), ids[r.user], r.source_ip, r.event_name, r.event_source,
                 r.outcome, r.error_code, r.aws_region, r.details, r.data_origin) for r in df.itertuples()]
        before = c.total_changes
        c.executemany("""INSERT OR IGNORE INTO security_events(event_id,timestamp,user_id,source_ip,event_name,
                         event_source,outcome,error_code,aws_region,details,data_origin) VALUES(?,?,?,?,?,?,?,?,?,?,?)""", rows)
        return c.total_changes - before


def get_events(origin=None):
    sql = """SELECT e.event_id, e.timestamp, u.username AS user, e.source_ip, e.event_name, e.event_source,
             e.outcome, e.error_code, e.aws_region, e.details, e.data_origin
             FROM security_events e JOIN users u ON u.id = e.user_id"""
    params = ()
    if origin:
        sql += " WHERE e.data_origin = ?"
        params = (origin,)
    with get_conn() as c:
        df = pd.read_sql_query(sql + " ORDER BY e.timestamp", c, params=params)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


def count_events():
    with get_conn() as c:
        return c.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]


# ---------- alerts ----------
def insert_alerts(alerts):
    """Insert alerts, ignoring ones already stored. Returns the list of NEW alerts."""
    new = []
    now = _now()
    with get_conn() as c:
        for a in alerts:
            cur = c.execute("""INSERT OR IGNORE INTO security_alerts(alert_key,alert_type,rule_id,title,severity,
                               user_name,source_ip,event_time,reason,related_event_ids,status,created_at,updated_at)
                               VALUES(?,?,?,?,?,?,?,?,?,?,'New',?,?)""",
                            (a["alert_key"], a["alert_type"], a.get("rule_id"), a["title"], a["severity"], a.get("user"),
                             a.get("source_ip"), a.get("event_time"), a.get("reason"), a.get("related_event_ids"), now, now))
            if cur.rowcount == 1:
                new.append(a)
    return new


def get_alerts(severity=None, status=None, alert_type=None):
    sql, params, where = "SELECT * FROM security_alerts", [], []
    for col, val in (("severity", severity), ("status", status), ("alert_type", alert_type)):
        if val:
            where.append(f"{col} = ?")
            params.append(val)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += f" ORDER BY {SEV_ORDER} DESC, event_time DESC"
    with get_conn() as c:
        return pd.read_sql_query(sql, c, params=params)


def update_alert_status(alert_id, status):
    if status not in config.STATUSES:
        raise ValueError("Invalid status")
    with get_conn() as c:
        c.execute("UPDATE security_alerts SET status=?, updated_at=? WHERE id=?", (status, _now(), int(alert_id)))


def add_note(alert_id, note, author="admin"):
    note = (note or "").strip()
    if not note:
        raise ValueError("Note is empty")
    with get_conn() as c:
        c.execute("INSERT INTO investigation_notes(alert_id,note,author,created_at) VALUES(?,?,?,?)",
                  (int(alert_id), note[:2000], author, _now()))


def get_notes(alert_id):
    with get_conn() as c:
        return pd.read_sql_query("SELECT note, author, created_at FROM investigation_notes WHERE alert_id=? ORDER BY id DESC",
                                 c, params=(int(alert_id),))


# ---------- anomalies ----------
def save_anomalies(df):
    if df is None or df.empty:
        return 0
    with get_conn() as c:
        ids = {r["username"]: r["id"] for r in c.execute("SELECT id, username FROM users")}
        for r in df.itertuples():
            feats = {k: float(getattr(r, k)) for k in
                     ("total_events", "failed_logins", "successful_logins", "access_denied", "unique_ips",
                      "unique_event_names", "iam_events", "modify_events", "off_hours_events")}
            c.execute("""INSERT OR REPLACE INTO anomaly_results(user_id,window_start,features_json,anomaly_score,
                         is_anomaly,in_training_period,reason) VALUES(?,?,?,?,?,?,?)""",
                      (ids[r.user], r.window_start.isoformat(), json.dumps(feats), float(r.anomaly_score),
                       int(r.is_anomaly), int(r.in_training_period), r.reason))
    return len(df)


def get_anomalies(only_anomalies=False):
    sql = """SELECT u.username AS user, a.window_start, a.anomaly_score, a.is_anomaly, a.in_training_period,
             a.reason, a.features_json FROM anomaly_results a JOIN users u ON u.id = a.user_id"""
    if only_anomalies:
        sql += " WHERE a.is_anomaly = 1"
    with get_conn() as c:
        df = pd.read_sql_query(sql + " ORDER BY a.window_start", c)
    df["window_start"] = pd.to_datetime(df["window_start"], utc=True)
    return df


# ---------- summary / maintenance ----------
def get_summary():
    with get_conn() as c:
        q = lambda sql: c.execute(sql).fetchone()[0]
        return {
            "total_events": q("SELECT COUNT(*) FROM security_events"),
            "total_alerts": q("SELECT COUNT(*) FROM security_alerts"),
            "high_alerts": q("SELECT COUNT(*) FROM security_alerts WHERE severity='High'"),
            "critical_alerts": q("SELECT COUNT(*) FROM security_alerts WHERE severity='Critical'"),
            "anomalies": q("SELECT COUNT(*) FROM anomaly_results WHERE is_anomaly=1"),
            "successful_logins": q("SELECT COUNT(*) FROM security_events WHERE event_name='ConsoleLogin' AND outcome='Success'"),
            "failed_logins": q("SELECT COUNT(*) FROM security_events WHERE event_name='ConsoleLogin' AND outcome='Failure'"),
        }


def reset_data():
    """Delete events/alerts/anomalies (keeps rules and settings)."""
    with get_conn() as c:
        for t in ("investigation_notes", "security_alerts", "anomaly_results", "security_events", "users"):
            c.execute(f"DELETE FROM {t}")
