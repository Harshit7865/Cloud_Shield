"""Fetch REAL events from CloudTrail Event History (needs IAM permission cloudtrail:LookupEvents)."""
import json
from datetime import datetime, timedelta, timezone

from aws.aws_config import get_session


def fetch_events(hours=24, max_events=1000):
    """Return a list of raw CloudTrail records (dicts). Raises on AWS errors."""
    client = get_session().client("cloudtrail")
    end = datetime.now(timezone.utc)
    pages = client.get_paginator("lookup_events").paginate(
        StartTime=end - timedelta(hours=hours), EndTime=end, PaginationConfig={"MaxItems": max_events})
    records = []
    for page in pages:
        for ev in page.get("Events", []):
            try:
                records.append(json.loads(ev["CloudTrailEvent"]))   # JSON text -> dict (data only)
            except (KeyError, json.JSONDecodeError):
                records.append(None)                               # counted as invalid later
    return records
