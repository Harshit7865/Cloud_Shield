"""Create SIMULATED CloudTrail-style logs (data/sample_logs.json + .csv).
These are NOT real AWS events. Run:  python generate_sample_data.py"""
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

from services.log_processor import COLUMNS, process_records

random.seed(42)
START = datetime(2026, 11, 30, tzinfo=timezone.utc)
NORMAL_IP = {"alice": "198.51.100.11", "bob": "198.51.100.12", "carol": "198.51.100.13",
             "dave": "198.51.100.14", "eve-contractor": "198.51.100.15"}
SOURCE = {"ConsoleLogin": "signin.amazonaws.com", "ListBuckets": "s3.amazonaws.com", "GetObject": "s3.amazonaws.com",
          "PutObject": "s3.amazonaws.com", "DeleteBucket": "s3.amazonaws.com"}
records = []


def ev(ts, user, ip, name, error=None, login=None, params=None):
    rec = {"eventVersion": "1.08", "eventID": str(uuid.UUID(int=random.getrandbits(128))),
           "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
           "eventSource": SOURCE.get(name, "iam.amazonaws.com" if name.startswith(("Attach", "Create", "List")) and name in
                                     ("AttachUserPolicy", "CreateUser", "CreateAccessKey", "ListUsers", "GetUser") else "ec2.amazonaws.com"),
           "eventName": name, "awsRegion": "ap-south-1", "sourceIPAddress": ip,
           "userIdentity": {"type": "IAMUser", "userName": user}}
    if login:
        rec["responseElements"] = {"ConsoleLogin": login}
    if error:
        rec["errorCode"] = error
    if params:
        rec["requestParameters"] = params
    records.append(rec)


def at(day, hour, minute=0, second=0):
    return START + timedelta(days=day, hours=hour, minutes=minute, seconds=second)


# ---- normal behaviour ----
for day in range(7):
    for user, ip in NORMAL_IP.items():
        if user == "eve-contractor" and day < 3:
            continue
        t = at(day, 9, random.randint(0, 90))
        if random.random() < 0.2:                       # harmless typo before login
            ev(t - timedelta(seconds=30), user, ip, "ConsoleLogin", login="Failure", error="Failed authentication")
        ev(t, user, ip, "ConsoleLogin", login="Success")
        for _ in range(random.randint(8, 14)):
            t += timedelta(minutes=random.randint(5, 50))
            ev(t, user, ip, random.choice(["DescribeInstances", "ListBuckets", "GetObject", "PutObject", "DescribeVolumes"]))
        if user == "dave" and day == 1:
            ev(at(1, 10, 0), "dave", ip, "CreateUser", params={"userName": "new-intern"})
        if user == "bob" and day == 4:
            ev(at(4, 13, 0), "bob", ip, "ListUsers", error="AccessDenied")   # single denial = normal

# ---- simulated attacks / suspicious activity ----
t = at(2, 2, 10)                                         # 1) brute force on carol, then success
for _ in range(14):
    ev(t, "carol", "203.0.113.50", "ConsoleLogin", login="Failure", error="Failed authentication")
    t += timedelta(seconds=random.randint(25, 35))
ev(t + timedelta(minutes=2), "carol", "203.0.113.50", "ConsoleLogin", login="Success")

t = at(3, 14, 20)                                        # 2) access-denied probing by bob
for name in ["ListUsers", "GetUser", "ListRoles", "ListPolicies", "CreateUser", "ListAccessKeys", "GetAccountSummary",
             "ListGroups", "ListMFADevices"]:
    ev(t, "bob", NORMAL_IP["bob"], name, error="AccessDenied")
    t += timedelta(seconds=random.randint(15, 30))

ev(at(4, 3, 12), "alice", "192.0.2.77", "ConsoleLogin", login="Success")   # 3) off-hours login, new IP
ev(at(4, 3, 25), "alice", "192.0.2.77", "CreateAccessKey", params={"userName": "alice"})  # 4) IAM change at night

ev(at(5, 11, 0), "dave", NORMAL_IP["dave"], "AttachUserPolicy",            # 5) admin policy attached
   params={"userName": "eve-contractor", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})

t = at(5, 15, 0)                                         # 6) mass termination
for i in range(6):
    ev(t, "eve-contractor", NORMAL_IP["eve-contractor"], "TerminateInstances", params={"instancesSet": f"i-0abc{i}"})
    t += timedelta(seconds=random.randint(20, 40))

t = at(6, 10, 0)                                         # 7) API burst from a new IP
for _ in range(100):
    ev(t, "bob", "203.0.113.99", "DescribeInstances")
    t += timedelta(seconds=2)

# ---- deliberately bad records (to test cleaning) ----
raw_records = sorted(records, key=lambda r: r["eventTime"])
bad = ["this is not a log record", {"eventName": "ConsoleLogin"}, {"eventTime": "not-a-date", "eventName": "X"},
       raw_records[0],                                                     # duplicate
       {"eventID": "missing-fields-1", "eventTime": "2026-12-01T12:00:00Z", "eventName": "ListBuckets"}]  # no user/ip
all_records = raw_records + bad

Path("data").mkdir(exist_ok=True)
Path("data/sample_logs.json").write_text(json.dumps({"Records": all_records}, indent=1), encoding="utf-8")

df, stats = process_records(all_records, "simulated")
csv_df = df[[c for c in COLUMNS if c != "data_origin"]].copy()
csv_df["timestamp"] = csv_df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
csv_df.to_csv("data/sample_logs.csv", index=False)
print("Wrote data/sample_logs.json and data/sample_logs.csv", stats)
