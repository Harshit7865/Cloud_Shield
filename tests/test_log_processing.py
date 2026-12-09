import json

import pandas as pd

from services import log_processor as lp

GOOD = {"eventID": "1", "eventTime": "2026-12-01T10:00:00Z", "eventName": "ConsoleLogin", "sourceIPAddress": "1.2.3.4",
        "userIdentity": {"userName": "alice"}, "responseElements": {"ConsoleLogin": "Failure"}}


def test_valid_record_parsed_and_failed_login_detected():
    row = lp.parse_record(GOOD)
    assert row["user"] == "alice" and row["outcome"] == "Failure" and row["source_ip"] == "1.2.3.4"


def test_missing_fields_get_defaults():
    row = lp.parse_record({"eventTime": "2026-12-01T10:00:00Z", "eventName": "ListBuckets"})
    assert row["user"] == "unknown" and row["source_ip"] == "unknown" and row["outcome"] == "Success"


def test_access_denied_outcome():
    rec = {**GOOD, "eventName": "ListUsers", "errorCode": "AccessDenied", "eventID": "2"}
    rec.pop("responseElements")
    assert lp.parse_record(rec)["outcome"] == "AccessDenied"


def test_invalid_records_rejected():
    for bad in ["text", None, 5, {}, {"eventName": "X"}, {"eventTime": "nope", "eventName": "X"},
                {"eventTime": "2026-12-01T10:00:00Z"}]:
        assert lp.parse_record(bad) is None


def test_duplicates_removed_and_stats():
    df, stats = lp.process_records([GOOD, GOOD, "junk"])
    assert len(df) == 1 and stats == {"total": 3, "valid": 1, "invalid": 1, "duplicates": 1}


def test_control_characters_sanitized():
    row = lp.parse_record({**GOOD, "userIdentity": {"userName": "ali\x00ce\n; rm -rf /"}})
    assert "\x00" not in row["user"] and "\n" not in row["user"]


def test_invalid_json_lines_counted(tmp_path):
    f = tmp_path / "x.jsonl"
    f.write_text(json.dumps(GOOD) + "\n{broken json\n")
    df, stats = lp.load_json_logs(f)
    assert len(df) == 1 and stats["invalid"] == 1


def test_records_wrapper_and_csv_roundtrip(tmp_path):
    f = tmp_path / "x.json"
    f.write_text(json.dumps({"Records": [GOOD]}))
    df, _ = lp.load_json_logs(f)
    assert len(df) == 1
    csv = tmp_path / "x.csv"
    pd.DataFrame([{"event_id": "9", "timestamp": "2026-12-01T10:00:00Z", "user": "bob", "source_ip": "5.5.5.5",
                   "event_name": "ConsoleLogin", "outcome": "Failure"},
                  {"event_id": "10", "timestamp": "garbage", "user": "bob", "source_ip": "5.5.5.5",
                   "event_name": "X", "outcome": "Success"}]).to_csv(csv, index=False)
    df, stats = lp.load_csv_logs(csv)
    assert len(df) == 1 and df.iloc[0]["outcome"] == "Failure" and stats["invalid"] == 1
