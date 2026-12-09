import config
from detection import rule_engine as re_
from helpers import make_df, make_event

TH = dict(config.DEFAULT_SETTINGS)


def run(events):
    return re_.run_all_rules(make_df(events), TH)


def ids(alerts):
    return [a["rule_id"] for a in alerts]


def failed(n, user="carol", gap_min=1):
    return [make_event(i * gap_min, user, "ConsoleLogin", "Failure", "203.0.113.5") for i in range(n)]


def test_single_and_few_failed_logins_are_not_alerts():
    assert run(failed(1)) == []
    assert "R001" not in ids(run(failed(4)))        # below threshold = no false positive


def test_repeated_failed_logins_alert():
    alerts = run(failed(5))
    assert ids(alerts) == ["R001"] and alerts[0]["severity"] == "Medium"
    assert run(failed(10))[0]["severity"] == "High"


def test_slow_failures_outside_window_not_alerted():
    assert run(failed(6, gap_min=30)) == []


def test_failures_then_success_is_critical():
    ev = failed(6) + [make_event(8, "carol", "ConsoleLogin", "Success", "203.0.113.5")]
    alerts = run(ev)
    assert "R002" in ids(alerts) and [a for a in alerts if a["rule_id"] == "R002"][0]["severity"] == "Critical"


def test_access_denied_burst():
    denied = [make_event(i, "bob", "ListUsers", "AccessDenied") for i in range(5)]
    assert ids(run(denied)) == ["R004"]
    assert run(denied[:2]) == []


def test_iam_change_severity_levels():
    normal = run([make_event(0, "dave", "CreateUser")])
    night = run([make_event(0, "dave", "CreateUser", base=make_event()["timestamp"].replace(hour=3))])
    admin = run([make_event(0, "dave", "AttachUserPolicy", details='{"policyArn": "...AdministratorAccess"}')])
    assert (normal[0]["severity"], night[0]["severity"], admin[0]["severity"]) == ("Medium", "High", "Critical")


def test_failed_iam_attempt_is_not_r005():
    assert "R005" not in ids(run([make_event(0, "dave", "CreateUser", "AccessDenied")]))


def test_resource_modification_burst():
    kills = [make_event(i * 0.5, "eve", "TerminateInstances") for i in range(5)]
    assert ids(run(kills)) == ["R006"]
    assert run(kills[:3]) == []


def test_api_burst():
    calls = [make_event(0, "bob", "DescribeInstances", seconds=i) for i in range(45)]
    assert ids(run(calls)) == ["R007"]
    assert run(calls[:20]) == []


def test_unusual_login_needs_off_hours_and_new_ip():
    history = [make_event(-600 + i, "alice", "ListBuckets") for i in range(6)]
    night = make_event(0).get("timestamp").replace(hour=3)
    new_ip = make_event(0, "alice", "ConsoleLogin", ip="192.0.2.9", base=night)
    same_ip = make_event(5, "alice", "ConsoleLogin", ip="198.51.100.11", base=night)
    day_new_ip = make_event(30, "alice", "ConsoleLogin", ip="192.0.2.9")
    assert ids(run(history + [new_ip])) == ["R003"]
    assert run(history + [same_ip]) == []
    assert run(history + [day_new_ip]) == []                      # new IP but normal hours
    assert run([new_ip]) == []                                    # no history yet


def test_alert_has_required_fields():
    a = run(failed(5))[0]
    for k in ("alert_key", "rule_id", "title", "severity", "user", "event_time", "reason", "related_event_ids"):
        assert a[k]


def test_empty_input():
    assert re_.run_all_rules(make_df([]), TH) == []
