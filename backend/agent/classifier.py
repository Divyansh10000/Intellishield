"""Threat Classification Engine.

Trains a supervised RandomForest classifier to categorize security events into
threat categories (e.g. brute_force, port_scan, data_exfiltration, ...).

Uses a label derived from the dataset (normal/suspicious/malicious) mapped to
threat_category. Includes train/test split, evaluation (precision/recall/F1,
confusion matrix, ROC-AUC where applicable), and model persistence.

Strengths:
- Fast, interpretable feature importances; handles mixed categorical/numeric.
- Good baseline for known threat categories.

Limitations:
- Requires labeled data; synthetic labels limit real-world fidelity.
- Can overfit to synthetic patterns; performance on real logs may vary.
"""

from __future__ import annotations

import json
import os
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report, confusion_matrix, precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from .perception import CATEGORICAL_FEATURES, NUMERIC_FEATURES

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
MODEL_PATH = os.path.join(MODEL_DIR, "threat_classifier.joblib")

THREAT_CATEGORIES = [
    "none", "brute_force", "port_scan", "data_exfiltration",
    "privilege_escalation", "c2_beacon", "impossible_travel",
    "anomalous_behavior",
]


class ThreatClassifier:
    def __init__(self, random_state: int = 42) -> None:
        self.random_state = random_state
        self.pipeline: Pipeline | None = None
        self.feature_names: list[str] = []
        self.classes_: list[str] = []
        self.is_trained = False
        self.metrics: dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    # Training
    # ------------------------------------------------------------------ #
    def train(self, df: pd.DataFrame) -> dict[str, Any]:
        feature_cols = [c for c in NUMERIC_FEATURES + CATEGORICAL_FEATURES if c in df.columns]
        if "threat_category" not in df.columns:
            raise ValueError("DataFrame must contain 'threat_category' for training")
        df = df.dropna(subset=["threat_category"]).copy()
        if len(df) < 10:
            raise ValueError("Not enough labeled samples to train")

        X = df[feature_cols]
        y = df["threat_category"].astype(str)

        self.classes_ = sorted(y.unique().tolist())
        self.feature_names = feature_cols

        numeric = [c for c in NUMERIC_FEATURES if c in feature_cols]
        categorical = [c for c in CATEGORICAL_FEATURES if c in feature_cols]

        preprocess = ColumnTransformer(
            transformers=[
                ("num", StandardScaler(), numeric),
                ("cat", OneHotEncoder(handle_unknown="ignore"), categorical),
            ],
            remainder="drop",
        )

        self.pipeline = Pipeline(
            steps=[
                ("preprocess", preprocess),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=200,
                        max_depth=None,
                        min_samples_leaf=2,
                        class_weight="balanced",
                        random_state=self.random_state,
                        n_jobs=-1,
                    ),
                ),
            ]
        )

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=self.random_state, stratify=y
        )

        self.pipeline.fit(X_train, y_train)
        self.is_trained = True

        # ---- Evaluation ----
        y_pred = self.pipeline.predict(X_test)
        y_proba = self.pipeline.predict_proba(X_test)
        prec, rec, f1, _ = precision_recall_fscore_support(
            y_test, y_pred, average="weighted", zero_division=0
        )
        report = classification_report(y_test, y_pred, zero_division=0, output_dict=True)
        cm = confusion_matrix(y_test, y_pred, labels=self.classes_)

        # ROC-AUC (one-vs-rest, macro) if more than one class
        auc = None
        try:
            if len(self.classes_) > 1:
                auc = float(
                    roc_auc_score(
                        pd.get_dummies(y_test)[self.classes_],
                        y_proba,
                        multi_class="ovr",
                        average="macro",
                    )
                )
        except Exception:
            auc = None

        self.metrics = {
            "precision_weighted": round(float(prec), 4),
            "recall_weighted": float(rec),
            "f1_weighted": round(float(f1), 4),
            "roc_auc_ovr_macro": round(auc, 4) if auc is not None else None,
            "n_train": int(len(X_train)),
            "n_test": int(len(X_test)),
            "classes": self.classes_,
            "report": report,
            "confusion_matrix": cm.tolist(),
        }
        return self.metrics

    def save(self, path: str = MODEL_PATH) -> None:
        if not self.is_trained or self.pipeline is None:
            raise ValueError("Model is not trained")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(
            {
                "pipeline": self.pipeline,
                "feature_names": self.feature_names,
                "classes_": self.classes_,
                "metrics": self.metrics,
            },
            path,
        )

    def load(self, path: str = MODEL_PATH) -> bool:
        if not os.path.exists(path):
            return False
        data = joblib.load(path)
        self.pipeline = data["pipeline"]
        self.feature_names = data["feature_names"]
        self.classes_ = data["classes_"]
        self.metrics = data.get("metrics", {})
        self.is_trained = True
        return True

    # ------------------------------------------------------------------ #
    # Inference
    # ------------------------------------------------------------------ #
    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        if self.pipeline is None:
            raise ValueError("Model not trained/loaded")
        missing = [c for c in self.feature_names if c not in df.columns]
        if missing:
            raise ValueError(f"Missing feature columns: {missing}")
        X = df[self.feature_names].copy()
        for c in X.columns:
            X[c] = X[c].fillna(0 if X[c].dtype.kind in "biufc" else "unknown")
        pred = self.pipeline.predict(X)
        proba = self.pipeline.predict_proba(X)
        max_proba = proba.max(axis=1)
        out = df.copy()
        out["predicted_threat_category"] = pred
        out["classifier_confidence"] = max_proba
        for i, cls in enumerate(self.classes_):
            out[f"proba_{cls}"] = proba[:, i]
        return out

    def feature_importance(self) -> dict[str, float] | None:
        if self.pipeline is None:
            return None
        clf = self.pipeline.named_steps["clf"]
        pre = self.pipeline.named_steps["preprocess"]
        try:
            feature_names_out = list(pre.get_feature_names_out())
        except Exception:
            feature_names_out = self.feature_names
        importances = clf.feature_importances_
        return {name: float(imp) for name, imp in zip(feature_names_out, importances)}
