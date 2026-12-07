"""Synthetic security event dataset generator for IntelliShield.

Generates a realistic, locally available synthetic dataset so the application
can run immediately without downloading massive external datasets.

The generator produces events representing:
- Normal authentication
- Repeated failed login attempts (brute force)
- Unusual login patterns (impossible travel / odd hours)
- Suspicious network connections (C2-like beacons)
- Port-scan-like log patterns
- Unusual data transfer volumes (exfiltration)
- Privilege escalation indicators
"""

from __future__ import annotations

import argparse
import os
import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

DATA_DIR = os.path.join(os.path.dirname(__file__))
OUTPUT_PATH = os.path.join(DATA_DIR, "sample_events.csv")

NORMAL_EVENTS = 600
SUSPICIOUS_EVENTS = 250
MALICIOUS_EVENTS = 150

SOURCE_IPS_NORMAL = [
    "192.168.1.10", "192.168.1.15", "192.168.1.20", "10.0.0.5",
    "10.0.0.12", "172.16.0.8", "172.16.0.15",
]
SOURCE_IPS_SUSPICIOUS = [
    "45.9.148.120", "185.220.101.4", "203.0.113.66", "198.51.100.23",
    "91.218.234.11", "46.229.168.135",
]
SOURCE_IPS_MALICIOUS = [
    "103.21.244.101", "146.70.128.200", "185.220.101.170",
    "45.142.212.12", "203.0.113.10",
]

DEST_PORTS = [22, 23, 25, 53, 80, 443, 3306, 3389, 5432, 8080, 8443]
EVENT_TYPES = ["auth", "network", "system"]
CATEGORIES = [
    "login", "failed_login", "logout", "connection", "port_scan",
    "data_transfer", "privilege_escalation", "anomalous_behavior",
]
THREAT_CATEGORIES = [
    "none", "brute_force", "port_scan", "data_exfiltration",
    "privilege_escalation", "c2_beacon", "impossible_travel",
    "anomalous_behavior",
]

RNG = np.random.default_rng(42)
random.seed(42)


def _rand_ip(pool: list[str]) -> str:
    return random.choice(pool)


def _rand_time(base: datetime, days_back: int) -> datetime:
    offset = timedelta(
        days=int(RNG.integers(0, days_back)),
        hours=int(RNG.integers(0, 24)),
        minutes=int(RNG.integers(0, 60)),
        seconds=int(RNG.integers(0, 60)),
    )
    return base - offset


def _feature_row(
    event_id: str,
    timestamp: datetime,
    source_ip: str,
    dest_ip: str,
    event_type: str,
    category: str,
    threat_category: str,
    label: str,
    bytes_in: int,
    bytes_out: int,
    duration: float,
    failed_attempts: int,
    login_hour: int,
    day_of_week: int,
    port: int,
    protocol: str,
    user: str,
    anomaly_score: float,
    confidence: float,
) -> dict:
    return {
        "event_id": event_id,
        "timestamp": timestamp.isoformat(),
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "event_type": event_type,
        "category": category,
        "threat_category": threat_category,
        "label": label,
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "duration": duration,
        "failed_attempts": failed_attempts,
        "login_hour": login_hour,
        "day_of_week": day_of_week,
        "port": port,
        "protocol": protocol,
        "user": user,
        "anomaly_score": round(float(anomaly_score), 4),
        "confidence": round(float(confidence), 4),
    }


def generate(n_normal: int = NORMAL_EVENTS,
             n_suspicious: int = SUSPICIOUS_EVENTS,
             n_malicious: int = MALICIOUS_EVENTS) -> pd.DataFrame:
    base = datetime.now()
    rows: list[dict] = []

    # ---- Normal events ----
    for i in range(n_normal):
        ts = _rand_time(base, 30)
        src = _rand_ip(SOURCE_IPS_NORMAL)
        dst = "10.0.0.1"
        category = random.choice(["login", "logout", "connection", "data_transfer"])
        event_type = "auth" if category in ("login", "logout", "failed_login") else "network"
        port = random.choice([22, 80, 443, 3306, 5432])
        login_hour = int(RNG.integers(8, 18))  # business hours
        failed_attempts = 0
        bytes_in = int(RNG.integers(100, 5000))
        bytes_out = int(RNG.integers(100, 5000))
        duration = round(float(RNG.integers(1, 300)), 2)
        anomaly_score = float(RNG.uniform(0.0, 0.3))
        confidence = float(RNG.uniform(0.8, 0.99))
        rows.append(_feature_row(
            f"EVT-{1000 + i:05d}", ts, src, dst, event_type, category, "none",
            "normal", bytes_in, bytes_out, duration, failed_attempts,
            login_hour, ts.weekday(), port, "tcp", f"user{int(RNG.integers(1, 50))}",
            anomaly_score, confidence,
        ))

    # ---- Suspicious events ----
    for i in range(n_suspicious):
        ts = _rand_time(base, 30)
        src = _rand_ip(SOURCE_IPS_SUSPICIOUS)
        dst = "10.0.0.1"
        category = random.choice(["failed_login", "connection", "port_scan", "data_transfer"])
        event_type = "auth" if category == "failed_login" else "network"
        port = int(RNG.choice(DEST_PORTS))
        login_hour = int(RNG.integers(0, 24))
        failed_attempts = int(RNG.integers(1, 10)) if category == "failed_login" else 0
        bytes_in = int(RNG.integers(500, 20000))
        bytes_out = int(RNG.integers(5000, 200000)) if category == "data_transfer" else int(RNG.integers(100, 5000))
        duration = round(float(RNG.integers(1, 600)), 2)
        anomaly_score = float(RNG.uniform(0.4, 0.75))
        confidence = float(RNG.uniform(0.55, 0.85))
        threat_category = random.choice([
            "brute_force", "port_scan", "data_exfiltration", "anomalous_behavior",
        ])
        rows.append(_feature_row(
            f"EVT-{2000 + i:05d}", ts, src, dst, event_type, category, threat_category,
            "suspicious", bytes_in, bytes_out, duration, failed_attempts,
            login_hour, ts.weekday(), port, "tcp", f"user{int(RNG.integers(1, 50))}",
            anomaly_score, confidence,
        ))

    # ---- Malicious events ----
    for i in range(n_malicious):
        ts = _rand_time(base, 30)
        src = _rand_ip(SOURCE_IPS_MALICIOUS)
        dst = "10.0.0.1"
        category = random.choice(["privilege_escalation", "c2_beacon", "data_transfer", "impossible_travel"])
        event_type = "system" if category == "privilege_escalation" else "network"
        port = int(RNG.choice([443, 8080, 22, 3389]))
        login_hour = int(RNG.integers(0, 6))  # odd hours
        failed_attempts = int(RNG.integers(5, 20))
        bytes_in = int(RNG.integers(10000, 500000))
        bytes_out = int(RNG.integers(100000, 2000000))
        duration = round(float(RNG.integers(60, 3600)), 2)
        anomaly_score = float(RNG.uniform(0.75, 0.99))
        confidence = float(RNG.uniform(0.8, 0.98))
        threat_category = random.choice([
            "privilege_escalation", "c2_beacon", "data_exfiltration", "impossible_travel",
        ])
        rows.append(_feature_row(
            f"EVT-{3000 + i:05d}", ts, src, dst, event_type, category, threat_category,
            "malicious", bytes_in, bytes_out, duration, failed_attempts,
            login_hour, ts.weekday(), port, "tcp", f"admin{int(RNG.integers(1, 10))}",
            anomaly_score, confidence,
        ))

    df = pd.DataFrame(rows)
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic security events")
    parser.add_argument("--normal", type=int, default=NORMAL_EVENTS)
    parser.add_argument("--suspicious", type=int, default=SUSPICIOUS_EVENTS)
    parser.add_argument("--malicious", type=int, default=MALICIOUS_EVENTS)
    parser.add_argument("--output", type=str, default=OUTPUT_PATH)
    args = parser.parse_args()

    df = generate(args.normal, args.suspicious, args.malicious)
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    df.to_csv(args.output, index=False)
    print(f"Generated {len(df)} events -> {args.output}")
    print(df["label"].value_counts().to_string())


if __name__ == "__main__":
    main()
