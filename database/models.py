"""SQLite table definitions (schema)."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    first_seen TEXT,
    last_seen TEXT
);
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    source_ip TEXT,
    event_name TEXT NOT NULL,
    event_source TEXT,
    outcome TEXT,
    error_code TEXT,
    aws_region TEXT,
    details TEXT,
    data_origin TEXT NOT NULL DEFAULT 'simulated'
);
CREATE INDEX IF NOT EXISTS idx_events_time ON security_events(timestamp);
CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    condition_text TEXT,
    default_severity TEXT,
    enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_key TEXT NOT NULL UNIQUE,
    alert_type TEXT NOT NULL,              -- 'rule' or 'anomaly'
    rule_id TEXT REFERENCES detection_rules(rule_id),
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    user_name TEXT,
    source_ip TEXT,
    event_time TEXT,
    reason TEXT,
    related_event_ids TEXT,
    status TEXT NOT NULL DEFAULT 'New',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anomaly_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    window_start TEXT NOT NULL,
    features_json TEXT,
    anomaly_score REAL,
    is_anomaly INTEGER NOT NULL,
    in_training_period INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    UNIQUE(user_id, window_start)
);
CREATE TABLE IF NOT EXISTS investigation_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES security_alerts(id) ON DELETE CASCADE,
    note TEXT NOT NULL,
    author TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""
