"""Fetch CloudTrail records that CloudTrail delivers into a CloudWatch Logs group
(needs logs:FilterLogEvents on that log group)."""
import json
import os
from datetime import datetime, timedelta, timezone

from aws.aws_config import get_session


def fetch_log_events(log_group=None, hours=24, max_events=1000):
    log_group = log_group or os.getenv("CLOUDWATCH_LOG_GROUP", "cloudtrail-logs")
    client = get_session().client("logs")
    start_ms = int((datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp() * 1000)
    records = []
    for page in client.get_paginator("filter_log_events").paginate(
            logGroupName=log_group, startTime=start_ms, PaginationConfig={"MaxItems": max_events}):
        for ev in page.get("events", []):
            try:
                records.append(json.loads(ev["message"]))
            except (KeyError, json.JSONDecodeError):
                records.append(None)
    return records
