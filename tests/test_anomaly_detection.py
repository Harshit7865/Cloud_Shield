import numpy as np
import pandas as pd

import config
from detection.anomaly_detection import train_and_score
from detection.feature_extraction import FEATURE_COLS, extract_features
from helpers import make_df, make_event


# NOTE: Isolation Forest cannot split on a feature that is constant in training data,
# so normal data needs a little natural variation (like real logs have).
def normal_features(n=80, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(n):
        rows.append({"user": f"u{i % 4}", "window_start": pd.Timestamp("2026-12-01", tz="UTC") + pd.Timedelta(hours=i),
                     "total_events": rng.integers(1, 5), "failed_logins": rng.integers(0, 2), "successful_logins": rng.integers(0, 2),
                     "access_denied": rng.integers(0, 2), "unique_ips": rng.integers(1, 3), "unique_event_names": rng.integers(1, 4),
                     "iam_events": 0, "modify_events": 0, "off_hours_events": 0})
    return pd.DataFrame(rows)


def test_extreme_window_is_flagged():
    f = normal_features()
    f.loc[len(f)] = {"user": "u0", "window_start": f["window_start"].max() + pd.Timedelta(hours=1), "total_events": 60,
                     "failed_logins": 25, "successful_logins": 1, "access_denied": 5, "unique_ips": 4,
                     "unique_event_names": 8, "iam_events": 2, "modify_events": 0, "off_hours_events": 20}
    out = train_and_score(f, contamination=0.05)
    last = out.iloc[-1]
    assert bool(last["is_anomaly"])
    assert last["anomaly_score"] == out["anomaly_score"].max()
    assert "std above" in last["reason"]


def test_optional_time_split_fits_only_on_earlier_windows():
    out = train_and_score(normal_features(), train_fraction=0.7)
    n_train = int(out["in_training_period"].sum())
    assert n_train == int(len(out) * 0.7)
    assert out[out["in_training_period"]]["window_start"].max() <= out[~out["in_training_period"]]["window_start"].min()


def test_too_little_data_returns_empty():
    assert train_and_score(normal_features(10)).empty


def test_model_file_saved(tmp_path):
    p = tmp_path / "m.pkl"
    train_and_score(normal_features(), save_path=p)
    assert p.exists()


def test_feature_extraction_counts():
    ev = [make_event(0, "alice", "ConsoleLogin", "Failure"), make_event(1, "alice", "ConsoleLogin", "Success"),
          make_event(2, "alice", "ListUsers", "AccessDenied", ip="9.9.9.9")]
    f = extract_features(make_df(ev), config.DEFAULT_SETTINGS).iloc[0]
    assert (f["total_events"], f["failed_logins"], f["successful_logins"], f["access_denied"], f["unique_ips"]) == (3, 1, 1, 1, 2)
    assert set(FEATURE_COLS) <= set(f.index)
