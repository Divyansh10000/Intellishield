"""Perception Engine.

Ingests security events from CSV uploads, manually entered events, and
simulated real-time streams. Normalizes records, extracts features, and
exposes a clean event representation for the detection engines.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd

NUMERIC_FEATURES = [
    "bytes_in", "bytes_out", "duration", "failed_attempts",
    "login_hour", "day_of_week", "port",
]
CATEGORICAL_FEATURES = ["event_type", "category", "protocol", "source_ip", "user"]

REQUIRED_COLUMNS = [
    "event_id", "timestamp", "source_ip", "dest_ip", "event_type", "category",
    "threat_category", "label", "bytes_in", "bytes_out", "duration",
    "failed_attempts", "login_hour", "day_of_week", "port", "protocol", "user",
]

DEFAULT_EVENT_TEMPLATE = {
    "event_id": "",
    "timestamp": "",
    "source_ip": "",
    "dest_ip": "",
    "event_type": "network",
    "category": "connection",
    "threat_category": "none",
    "label": "unknown",
    "bytes_in": 0,
    "bytes_out": 0,
    "duration": 0.0,
    "failed_attempts": 0,
    "login_hour": 12,
    "day_of_week": 1,
    "port": 80,
    "protocol": "tcp",
    "user": "unknown",
}


class PerceptionEngine:
    """Normalizes raw security events into a standardized feature frame."""

    def __init__(self) -> None:
        self.last_summary: dict[str, Any] = {}

    # ------------------------------------------------------------------ #
    # Public ingestion
    # ------------------------------------------------------------------ #
    def parse_uploaded_csv(self, file_path: str) -> pd.DataFrame:
        """Parse an uploaded CSV into normalized events.

        Validates file type/size is handled upstream; here we perform safe
        parsing and schema normalization.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        df = pd.read_csv(file_path)
        return self.normalize(df)

    def parse_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        return self.normalize(df)

    def create_manual_event(self, fields: dict[str, Any]) -> dict[str, Any]:
        event = dict(DEFAULT_EVENT_TEMPLATE)
        event.update(fields)
        if not event.get("event_id"):
            event["event_id"] = f"MAN-{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}"
        if not event.get("timestamp"):
            event["timestamp"] = datetime.utcnow().isoformat()
        event = _coerce_types(event)
        return event

    def create_stream_event(self, fields: dict[str, Any]) -> dict[str, Any]:
        """Alias for simulated real-time event creation."""
        return self.create_manual_event(fields)

    # ------------------------------------------------------------------ #
    # Normalization
    # ------------------------------------------------------------------ #
    def normalize(self, df: pd.DataFrame) -> pd.DataFrame:
        df = df.copy()

        # Ensure required columns exist
        for col in REQUIRED_COLUMNS:
            if col not in df.columns:
                df[col] = DEFAULT_EVENT_TEMPLATE.get(col, "")

        df = df[REQUIRED_COLUMNS].copy()

        # Coerce types
        df = df.apply(self._coerce_row, axis=1)
        df = pd.DataFrame(df.tolist(), columns=REQUIRED_COLUMNS)

        # Derived features
        df["bytes_total"] = df["bytes_in"].astype(float) + df["bytes_out"].astype(float)
        df["bytes_ratio"] = np_safe_divide(
            df["bytes_out"].astype(float), df["bytes_in"].astype(float)
        )
        df["is_off_hours"] = ((df["login_hour"] < 8) | (df["login_hour"] > 18)).astype(int)
        df["is_weekend"] = (df["day_of_week"] >= 5).astype(int)

        # Fill missing
        df = df.fillna({
            "source_ip": "0.0.0.0", "dest_ip": "0.0.0.0", "user": "unknown",
            "protocol": "tcp", "category": "connection",
            "threat_category": "none", "label": "unknown",
        })

        # Re-derive timestamp ordering
        df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df = df.sort_values("_ts").drop(columns="_ts").reset_index(drop=True)

        self.last_summary = {
            "rows": int(len(df)),
            "columns": list(df.columns),
            "labels": df["label"].value_counts().to_dict(),
            "categories": df["category"].value_counts().to_dict(),
            "unique_source_ips": int(df["source_ip"].nunique()),
        }
        return df

    def _coerce_row(self, row: pd.Series) -> dict:
        return _coerce_types(row.to_dict())

    def summary(self) -> dict[str, Any]:
        return dict(self.last_summary)


def _coerce_types(event: dict[str, Any]) -> dict[str, Any]:
    """Coerce a single event dict to expected types without mutating input."""
    out = dict(event)
    numeric = ["bytes_in", "bytes_out", "duration", "failed_attempts",
               "login_hour", "day_of_week", "port"]
    for k in numeric:
        try:
            out[k] = float(out[k]) if k == "duration" else int(out[k])
        except (TypeError, ValueError):
            out[k] = 0.0 if k == "duration" else 0
    for k in REQUIRED_COLUMNS:
        if k not in out or out[k] is None:
            out[k] = DEFAULT_EVENT_TEMPLATE.get(k, "")
    return out


def np_safe_divide(a: pd.Series, b: pd.Series) -> pd.Series:
    b = b.replace(0, np.nan)
    out = a / b
    return out.fillna(0.0)



