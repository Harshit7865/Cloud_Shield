import pytest

import config
from database import db
from detection import rule_engine
from helpers import make_df, make_event
from services import alert_service


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(config, "ALERT_LOG", tmp_path / "alerts.log")
    db.init_db()
    db.upsert_rules(rule_engine.RULES)


def load_burst():
    df = make_df([make_event(i, "carol", "ConsoleLogin", "Failure", "203.0.113.5") for i in range(12)])
    db.insert_events(df)
    return rule_engine.run_all_rules(db.get_events(), config.DEFAULT_SETTINGS)


def test_events_stored_and_duplicates_ignored():
    df = make_df([make_event(0), make_event(1)])
    assert db.insert_events(df) == 2
    assert db.insert_events(df) == 0
    assert db.count_events() == 2 and len(db.get_events()) == 2


def test_alert_stored_once_and_summary_correct():
    alerts = load_burst()
    assert len(alert_service.save_and_notify(alerts, "High")) == len(alerts)
    assert alert_service.save_and_notify(alerts, "High") == []          # same alerts again -> nothing new
    s = db.get_summary()
    assert s["total_events"] == 12 and s["failed_logins"] == 12 and s["high_alerts"] == 1


def test_status_notes_and_filters():
    alert_service.save_and_notify(load_burst())
    aid = int(db.get_alerts().iloc[0]["id"])
    alert_service.set_status(aid, "Reviewed")
    assert len(db.get_alerts(status="Reviewed")) == 1 and db.get_alerts(status="New").empty
    db.add_note(aid, "Checked with user, looks like brute force")
    assert len(db.get_notes(aid)) == 1
    with pytest.raises(ValueError):
        alert_service.set_status(aid, "Hacked")
    with pytest.raises(ValueError):
        db.add_note(aid, "   ")
    assert db.get_alerts(severity="Critical").empty


def test_local_notification_written_only_for_high(tmp_path):
    alert_service.save_and_notify(load_burst(), "High")
    assert "Repeated failed console logins" in config.ALERT_LOG.read_text()


def test_foreign_key_enforced():
    with pytest.raises(Exception):
        with db.get_conn() as c:
            c.execute("INSERT INTO investigation_notes(alert_id,note,created_at) VALUES(999,'x','now')")


def test_sql_injection_text_is_stored_as_data():
    df = make_df([make_event(0, user="x'; DROP TABLE users;--")])
    db.insert_events(df)
    assert db.count_events() == 1
