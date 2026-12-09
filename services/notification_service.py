"""Alert notifications: local log file always works; AWS SNS email is optional."""
import os
import sys

import config
from services.log_processor import sanitize

ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def format_message(alert):
    return sanitize(f"[{alert['severity']}] {alert['title']} | user={alert.get('user')} "
                    f"ip={alert.get('source_ip')} time={alert.get('event_time')} | {alert.get('reason')}", 500)


def write_local(message):
    config.ALERT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(config.ALERT_LOG, "a", encoding="utf-8") as f:
        f.write(message + "\n")


def send_sns(subject, message):
    topic = os.getenv("SNS_TOPIC_ARN", "")
    if not topic:
        return False
    try:
        from aws.aws_config import get_session
        get_session().client("sns").publish(TopicArn=topic, Subject=sanitize(subject, 90), Message=message)
        return True
    except Exception as exc:   # notification failure must never crash the app
        print(f"SNS failed: {exc}", file=sys.stderr)
        return False


def notify(alert, min_severity="High"):
    """Send notification if alert severity >= min_severity. Returns True if sent."""
    if ORDER.get(alert["severity"], 1) < ORDER.get(min_severity, 3):
        return False
    msg = format_message(alert)
    write_local(msg)
    if os.getenv("ENABLE_SNS", "false").lower() == "true":
        send_sns(f"CloudShield {alert['severity']} alert", msg)
    return True
