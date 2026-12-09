"""Read raw CloudTrail-style logs (JSON / CSV) and turn them into a clean table.

All log content is UNTRUSTED text: we only read values, never execute anything.
"""
import hashlib
import json
import re
from pathlib import Path

import pandas as pd

COLUMNS = ["event_id", "timestamp", "user", "source_ip", "event_name", "event_source",
           "outcome", "error_code", "aws_region", "details", "data_origin"]

DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                "Client.UnauthorizedOperation", "AuthFailure"}
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def sanitize(value, max_len=200):
    """Make a value safe to store/show: text only, no control characters, limited length."""
    if value is None:
        return ""
    return _CONTROL_CHARS.sub(" ", str(value)).strip()[:max_len]


def _outcome(raw, event_name, error_code):
    if event_name == "ConsoleLogin":
        resp = raw.get("responseElements")
        result = resp.get("ConsoleLogin") if isinstance(resp, dict) else None
        return "Success" if result == "Success" else "Failure"
    if error_code in DENIED_CODES:
        return "AccessDenied"
    if error_code:
        return "Error"
    return "Success"


def parse_record(raw, origin="simulated"):
    """Convert ONE raw log record (dict) into a clean row dict. Return None if invalid."""
    if not isinstance(raw, dict):
        return None
    when = raw.get("eventTime")
    if not isinstance(when, str):
        return None
    ts = pd.to_datetime(when, utc=True, errors="coerce")
    name = sanitize(raw.get("eventName"))
    if pd.isna(ts) or not name:
        return None

    identity = raw.get("userIdentity")
    identity = identity if isinstance(identity, dict) else {}
    user = sanitize(identity.get("userName") or identity.get("arn")
                    or identity.get("principalId") or identity.get("type")) or "unknown"
    ip = sanitize(raw.get("sourceIPAddress")) or "unknown"
    error_code = sanitize(raw.get("errorCode"))

    params = raw.get("requestParameters")
    details = json.dumps(params, sort_keys=True)[:300] if isinstance(params, dict) else sanitize(params, 300)
    event_id = sanitize(raw.get("eventID")) or hashlib.sha1(
        f"{when}|{user}|{ip}|{name}".encode()).hexdigest()[:20]

    return {
        "event_id": event_id, "timestamp": ts, "user": user, "source_ip": ip,
        "event_name": name, "event_source": sanitize(raw.get("eventSource")) or "unknown",
        "outcome": _outcome(raw, name, error_code), "error_code": error_code,
        "aws_region": sanitize(raw.get("awsRegion")) or "unknown",
        "details": details, "data_origin": origin,
    }


def process_records(raws, origin="simulated"):
    """List of raw records -> (clean DataFrame, stats dict). Handles invalid + duplicate records."""
    rows, invalid = [], 0
    for raw in raws:
        row = parse_record(raw, origin)
        if row is None:
            invalid += 1
        else:
            rows.append(row)
    df = pd.DataFrame(rows, columns=COLUMNS)
    before = len(df)
    df = df.drop_duplicates(subset="event_id", keep="first")
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df, {"total": len(raws), "valid": len(df), "invalid": invalid,
                "duplicates": before - len(df)}


def read_json_file(path):
    """Read a JSON file: {"Records":[...]}, a list, or JSON-lines. Returns (records, bad_lines)."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        records, bad = [], 0
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                bad += 1
        return records, bad
    if isinstance(data, dict):
        data = data.get("Records", [data])
    return (data if isinstance(data, list) else []), 0


def load_json_logs(path, origin="simulated"):
    raws, bad = read_json_file(path)
    df, stats = process_records(raws, origin)
    stats["invalid"] += bad
    stats["total"] += bad
    return df, stats


def load_csv_logs(path, origin="simulated"):
    """Flat CSV (event_id,timestamp,user,source_ip,event_name,...) -> clean DataFrame."""
    table = pd.read_csv(path, dtype=str)
    raws = []
    for rec in table.to_dict("records"):
        rec = {k: (None if pd.isna(v) else v) for k, v in rec.items()}
        raw = {
            "eventID": rec.get("event_id"), "eventTime": rec.get("timestamp"),
            "eventName": rec.get("event_name"), "eventSource": rec.get("event_source"),
            "sourceIPAddress": rec.get("source_ip"), "awsRegion": rec.get("aws_region"),
            "errorCode": rec.get("error_code"), "requestParameters": rec.get("details"),
            "userIdentity": {"userName": rec.get("user")} if rec.get("user") else None,
        }
        if rec.get("event_name") == "ConsoleLogin":
            raw["responseElements"] = {"ConsoleLogin": "Success" if rec.get("outcome") == "Success" else "Failure"}
        raws.append(raw)
    return process_records(raws, origin)
