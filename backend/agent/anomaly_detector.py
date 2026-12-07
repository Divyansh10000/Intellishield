"""Anomaly Detection Engine using Isolation Forest.

Isolation Forest isolates anomalies by recursively partitioning the feature
space. Anomalous points are isolated faster (shorter path lengths) than normal
points. It is unsupervised, so it does not require labeled training data.

Strengths:
- Detects novel / previously unseen attack patterns (zero-day style).
- No labels required; works on live streams.

Limitations:
- Can flag rare-but-legitimate behaviour as anomalous (false positives).
- Sensitive to feature scaling and contamination parameter.
- Does not tell you *what* the threat is, only that it is unusual.
"""

from __future__ import annotations

import json
import os
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .perception import NUMERIC_FEATURES

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
MODEL_PATH = os.path.join(MODEL_DIR, "isolation_forest.joblib")


class AnomalyDetector:
    def __init__(self, contamination: float = 0.1, n_estimators: int = 100,
                 random_state: int = 42) -> None:
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.model: IsolationForest | None = None
        self.feature_means: dict[str, float] = {}
        self.feature_stds: dict[str, float] = {}
        self.is_trained = False

    # ------------------------------------------------------------------ #
    # Training
    # ------------------------------------------------------------------ #
    def train(self, df: pd.DataFrame) -> dict[str, Any]:
        """Train on normal-ish data. Uses all available numeric features."""
        features = [f for f in NUMERIC_FEATURES if f in df.columns]
        if not features:
            raise ValueError("No numeric feature columns available for training")
        X = df[features].astype(float).fillna(0.0).values

        self.feature_means = {f: float(X[:, i].mean()) for i, f in enumerate(features)}
        self.feature_stds = {f: float(X[:, i].std()) for i, f in enumerate(features)}

        # Standardize to give Isolation Forest stable boundaries
        Xs = (X - np.array([self.feature_means[f] for f in features])) / (
            np.array([self.feature_stds[f] if self.feature_stds[f] > 0 else 1.0
                      for f in features]) + 1e-9
        )

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(Xs)
        self.is_trained = True
        return {
            "features": features,
            "n_samples": int(len(X)),
            "contamination": self.contamination,
        }

    def save(self, path: str = MODEL_PATH) -> None:
        if not self.is_trained or self.model is None:
            raise ValueError("Model is not trained")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(
            {
                "model": self.model,
                "feature_means": self.feature_means,
                "feature_stds": self.feature_stds,
                "contamination": self.contamination,
            },
            path,
        )

    def load(self, path: str = MODEL_PATH) -> bool:
        if not os.path.exists(path):
            return False
        data = joblib.load(path)
        self.model = data["model"]
        self.feature_means = data["feature_means"]
        self.feature_stds = data["feature_stds"]
        self.contamination = data.get("contamination", self.contamination)
        self.is_trained = True
        return True

    # ------------------------------------------------------------------ #
    # Inference
    # ------------------------------------------------------------------ #
    def score(self, df: pd.DataFrame) -> pd.DataFrame:
        """Return anomaly scores. Higher = more anomalous (0..1 roughly)."""
        if self.model is None:
            raise ValueError("Model not trained/loaded")
        features = [f for f in NUMERIC_FEATURES if f in df.columns]
        X = df[features].astype(float).fillna(0.0).values
        Xs = (X - np.array([self.feature_means.get(f, 0.0) for f in features])) / (
            np.array([self.feature_stds.get(f, 1.0) if self.feature_stds.get(f, 1.0) > 0 else 1.0
                      for f in features]) + 1e-9
        )
        # decision_function: higher = more normal. score_samples: higher = normal.
        raw = self.model.score_samples(Xs)  # higher = more normal
        # Convert to anomaly score where higher = more anomalous
        anomaly_score = 1.0 / (1.0 + np.exp(raw))  # sigmoid-inverted-ish, in (0,1)
        preds = self.model.predict(Xs)  # 1 normal, -1 anomaly
        out = df.copy()
        out["anomaly_score"] = anomaly_score
        out["anomaly_prediction"] = preds
        out["is_anomaly"] = (preds == -1).astype(int)
        return out

    def explain(self, row: pd.Series) -> list[str]:
        """Human-readable explanation of why a row looks anomalous."""
        reasons: list[str] = []
        for f in NUMERIC_FEATURES:
            if f not in row:
                continue
            val = float(row[f])
            mean = self.feature_means.get(f, 0.0)
            std = self.feature_stds.get(f, 1.0) or 1.0
            z = abs((val - mean) / std)
            if z > 2.5:
                reasons.append(f"{f}={val:.1f} is {z:.1f} std deviations from mean ({mean:.1f})")
        if not reasons:
            reasons.append("Multivariate pattern is isolated relative to training baseline")
        return reasons
