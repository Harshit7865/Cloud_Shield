"""Unsupervised anomaly detection with Isolation Forest (NO labels are used).

By default the model learns "what is typical" from ALL windows in the loaded logs and then
ranks every window. There is no labelled test set and no accuracy is reported, so there is
nothing to leak. (Isolation Forest cannot extrapolate: a value far beyond the training range
is only as "edge-like" as the largest training value, so fitting on a period that excludes an
attack makes the attack harder to see.)

Optional: train_fraction < 1 fits scaler + model ONLY on the earlier part of the timeline and
scores later windows with the already-fitted model (useful to test how it behaves on new data).
"""
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from detection.feature_extraction import FEATURE_COLS

MIN_WINDOWS = 20


def _explain(z_row, raw_row):
    top = z_row[z_row > 0].sort_values(ascending=False).head(2)
    if top.empty:
        return "Unusual combination of activity features"
    return "; ".join(f"{c}={raw_row[c]:g} ({z:.1f} std above training average)" for c, z in top.items())


def train_and_score(features, contamination=0.05, train_fraction=1.0, save_path=None):
    """Return the features table + anomaly_score (higher = more unusual), is_anomaly, reason."""
    cols = list(features.columns) + ["anomaly_score", "is_anomaly", "in_training_period", "reason"]
    if features is None or len(features) < MIN_WINDOWS:
        return pd.DataFrame(columns=cols)

    f = features.sort_values("window_start").reset_index(drop=True)
    X = f[FEATURE_COLS].astype(float)
    split = max(int(len(f) * train_fraction), 10)

    scaler = StandardScaler().fit(X.iloc[:split])              # fit on training period only
    Xs = scaler.transform(X)
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42)
    model.fit(Xs[:split])                                       # fit on training period only

    f["anomaly_score"] = -model.decision_function(Xs)           # flip so higher = more anomalous
    f["is_anomaly"] = model.predict(Xs) == -1
    f["in_training_period"] = f.index < split
    z = pd.DataFrame(Xs, columns=FEATURE_COLS)
    f["reason"] = [_explain(z.iloc[i], X.iloc[i]) if f.loc[i, "is_anomaly"] else "" for i in range(len(f))]

    if save_path:
        Path(save_path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": model, "scaler": scaler, "features": FEATURE_COLS}, save_path)
    return f
