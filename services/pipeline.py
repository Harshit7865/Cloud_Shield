"""Glue code: load logs -> store -> rules -> ML -> alerts."""
import config
from database import db
from detection import anomaly_detection, feature_extraction, rule_engine
from services import alert_service, log_processor

SOURCES = {
    "sample_json": "Sample JSON (simulated)",
    "sample_csv": "Sample CSV (simulated)",
    "aws_cloudtrail": "AWS CloudTrail (real)",
    "aws_cloudwatch": "AWS CloudWatch Logs (real)",
}


def run_pipeline(source="sample_json", notify=True, clear_first=True, hours=24):
    db.init_db()
    db.upsert_rules(rule_engine.RULES)
    if clear_first:
        db.reset_data()
    th = db.get_settings()

    if source == "sample_json":
        df, stats = log_processor.load_json_logs(config.SAMPLE_JSON, "simulated")
    elif source == "sample_csv":
        df, stats = log_processor.load_csv_logs(config.SAMPLE_CSV, "simulated")
    elif source == "aws_cloudtrail":
        from aws import cloudtrail_collector
        df, stats = log_processor.process_records(cloudtrail_collector.fetch_events(hours), "aws")
    elif source == "aws_cloudwatch":
        from aws import cloudwatch_collector
        df, stats = log_processor.process_records(cloudwatch_collector.fetch_log_events(hours=hours), "aws")
    else:
        raise ValueError("Unknown source")

    origin = "aws" if source.startswith("aws") else "simulated"
    new_events = db.insert_events(df)
    events = db.get_events(origin)

    rule_alerts = rule_engine.run_all_rules(events, th)
    features = feature_extraction.extract_features(events, th)
    anomalies = anomaly_detection.train_and_score(features, th["anomaly_contamination"], save_path=config.MODEL_PATH)
    db.save_anomalies(anomalies)
    anomaly_alerts = alert_service.build_anomaly_alerts(anomalies, rule_alerts)
    new_alerts = alert_service.save_and_notify(rule_alerts + anomaly_alerts, th["notify_min_severity"] if notify else None)

    return {"source": source, "log_stats": stats, "new_events": new_events, "rule_alerts": len(rule_alerts),
            "anomaly_alerts": len(anomaly_alerts), "new_alerts": len(new_alerts),
            "windows_scored": len(anomalies)}
