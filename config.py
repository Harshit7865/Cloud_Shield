"""Central settings for CloudShield (paths + default thresholds)."""
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DB_PATH = Path(os.getenv("CLOUDSHIELD_DB", BASE_DIR / "cloudshield.db"))
SAMPLE_JSON = BASE_DIR / "data" / "sample_logs.json"
SAMPLE_CSV = BASE_DIR / "data" / "sample_logs.csv"
MODEL_PATH = BASE_DIR / "models" / "anomaly_model.pkl"
ALERT_LOG = BASE_DIR / "data" / "local_alerts.log"

SEVERITIES = ["Low", "Medium", "High", "Critical"]
STATUSES = ["New", "Reviewed", "Resolved"]

# These can be changed from the Settings page (stored in SQLite).
DEFAULT_SETTINGS = {
    "failed_login_count": 5,       # failed logins needed to raise R001
    "failed_login_window_min": 10,
    "access_denied_count": 5,
    "access_denied_window_min": 10,
    "modify_count": 5,             # destructive/modify actions in window (R006)
    "modify_window_min": 10,
    "api_burst_count": 40,         # API calls by one user in window (R007)
    "api_burst_window_min": 5,
    "business_hours_start": 7,     # UTC hour
    "business_hours_end": 20,      # UTC hour
    "min_history_events": 5,       # history needed before "new IP" means something
    "anomaly_contamination": 0.05, # expected share of unusual windows
    "notify_min_severity": "High",
}
