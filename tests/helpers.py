import pandas as pd

from services.log_processor import COLUMNS

BASE = pd.Timestamp("2026-12-01 10:00", tz="UTC")   # inside business hours
_counter = [0]


def make_event(minutes=0, user="alice", name="ListBuckets", outcome="Success", ip="198.51.100.11",
               details="", seconds=0, base=BASE):
    _counter[0] += 1
    return {"event_id": f"e{_counter[0]}", "timestamp": base + pd.Timedelta(minutes=minutes, seconds=seconds),
            "user": user, "source_ip": ip, "event_name": name, "event_source": "test", "outcome": outcome,
            "error_code": "", "aws_region": "ap-south-1", "details": details, "data_origin": "simulated"}


def make_df(events):
    return pd.DataFrame(events, columns=COLUMNS).sort_values("timestamp").reset_index(drop=True)
