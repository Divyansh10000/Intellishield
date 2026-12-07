"""Rule-based, behavioural, and correlation detection.

Detects known suspicious patterns via configurable rules, analyses behaviour
(login frequency, failed auth, odd hours, large transfers), and correlates
related events across source IP / user / time windows.

These detectors are deterministic and explainable: every detection names the
rule that fired and the indicators involved.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import pandas as pd


@dataclass
class DetectionRule:
    name: str
    description: str
    severity: str
    enabled: bool = True
    threshold: Any = None


@dataclass
class DetectionResult:
    event_id: str
    detector: str
    rule_name: str | None
    score: float
    confidence: float
    indicators: list[str]
    severity: str


class RuleBasedDetector:
    """Flags events matching known suspicious signatures."""

    def __init__(self) -> None:
        self.rules: list[DetectionRule] = [
            DetectionRule(
                name="repeated_failed_logins",
                description="High number of failed authentication attempts from a source",
                severity="high",
                threshold=5,
            ),
            DetectionRule(
                name="off_hours_access",
                description="Authentication or access outside business hours",
                severity="low",
                threshold=None,
            ),
            DetectionRule(
                name="port_scan_pattern",
                description="Connections to many different ports from one source",
                severity="high",
                threshold=10,
            ),
            DetectionRule(
                name="large_data_transfer",
                description="Unusually large outbound data transfer",
                severity="medium",
                threshold=500_000,
            ),
            DetectionRule(
                name="privilege_escalation",
                description="Privilege escalation / admin action detected",
                severity="critical",
                threshold=None,
            ),
            DetectionRule(
                name="suspicious_source_ip",
                description="Connection from known-suspicious external IP range",
                severity="medium",
                threshold=None,
            ),
        ]
        self.suspicious_ip_prefixes = (
            "45.", "185.", "203.", "198.", "91.", "46.", "103.", "146.",
        )

    def detect(self, df: pd.DataFrame) -> list[DetectionResult]:
        results: list[DetectionResult] = []
        for _, row in df.iterrows():
            event_id = str(row.get("event_id", ""))
            indicators: list[str] = []

            failed = int(row.get("failed_attempts", 0))
            rule = self.rules[0]
            if rule.enabled and failed >= (rule.threshold or 5):
                indicators.append(f"failed_attempts={failed} (threshold {rule.threshold})")
                results.append(DetectionResult(
                    event_id, "rule", rule.name,
                    min(1.0, failed / 20.0), 0.85, indicators, rule.severity,
                ))

            rule = self.rules[1]
            login_hour = int(row.get("login_hour", 12))
            if rule.enabled and (login_hour < 8 or login_hour > 18):
                indicators.append(f"login_hour={login_hour} (off-hours)")
                results.append(DetectionResult(
                    event_id, "rule", rule.name, 0.4, 0.7, indicators, rule.severity,
                ))

            rule = self.rules[2]
            port = int(row.get("port", 0))
            duration = float(row.get("duration", 0))
            if rule.enabled and port in (22, 23, 3389) and duration < 5:
                indicators.append(f"port={port} short duration={duration}s (scan-like)")
                results.append(DetectionResult(
                    event_id, "rule", rule.name, 0.55, 0.6, indicators, rule.severity,
                ))

            rule = self.rules[3]
            bytes_out = int(row.get("bytes_out", 0))
            if rule.enabled and bytes_out >= (rule.threshold or 500_000):
                indicators.append(f"bytes_out={bytes_out} (threshold {rule.threshold})")
                results.append(DetectionResult(
                    event_id, "rule", rule.name,
                    min(1.0, bytes_out / 2_000_000.0), 0.75, indicators, rule.severity,
                ))

            rule = self.rules[4]
            if rule.enabled and str(row.get("category", "")).lower() == "privilege_escalation":
                indicators.append("category=privilege_escalation")
                results.append(DetectionResult(
                    event_id, "rule", rule.name, 0.9, 0.9, indicators, rule.severity,
                ))

            rule = self.rules[5]
            src = str(row.get("source_ip", ""))
            if rule.enabled and any(src.startswith(p) for p in self.suspicious_ip_prefixes):
                indicators.append(f"source_ip={src} (suspicious range)")
                results.append(DetectionResult(
                    event_id, "rule", rule.name, 0.6, 0.65, indicators, rule.severity,
                ))

        return results


class BehaviouralAnalyzer:
    """Analyses behavioural patterns across events (per source IP / user)."""

    def __init__(self, time_window_minutes: int = 60) -> None:
        self.time_window_minutes = time_window_minutes

    def analyze(self, df: pd.DataFrame) -> list[DetectionResult]:
        if df.empty:
            return []
        df = df.copy()
        df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
        results: list[DetectionResult] = []

        for src, group in df.groupby("source_ip"):
            group = group.sort_values("_ts")
            failed = group[group["category"] == "failed_login"]
            n_failed = len(failed)
            if n_failed >= 5:
                results.append(DetectionResult(
                    str(group.iloc[0].get("event_id", "")), "behaviour",
                    "brute_force_behaviour", min(1.0, n_failed / 30.0), 0.8,
                    [f"{n_failed} failed logins from {src} within window"], "high",
                ))

            if len(group) >= 8:
                deltas = group["_ts"].diff().dt.total_seconds().dropna()
                fast = int((deltas < 10).sum())
                if fast >= 5:
                    results.append(DetectionResult(
                        str(group.iloc[0].get("event_id", "")), "behaviour",
                        "rapid_event_sequence", 0.6, 0.65,
                        [f"{fast} rapid events (<10s apart) from {src}"], "medium",
                    ))

            off_hours = group[
                (group["_ts"].dt.hour < 8) | (group["_ts"].dt.hour > 18)
            ]
            if len(off_hours) >= 5 and len(off_hours) > len(group) * 0.6:
                results.append(DetectionResult(
                    str(group.iloc[0].get("event_id", "")), "behaviour",
                    "off_hours_concentration", 0.5, 0.6,
                    [f"{len(off_hours)} of {len(group)} events off-hours from {src}"], "medium",
                ))

        for user, group in df.groupby("user"):
            priv = group[group["category"] == "privilege_escalation"]
            if len(priv) >= 1:
                results.append(DetectionResult(
                    str(priv.iloc[0].get("event_id", "")), "behaviour",
                    "user_privilege_escalation", 0.85, 0.85,
                    [f"user {user} performed {len(priv)} privilege escalation(s)"], "critical",
                ))

        return results


class EventCorrelator:
    """Correlates related events to surface coordinated activity."""

    def __init__(self, time_window_minutes: int = 120) -> None:
        self.time_window_minutes = time_window_minutes

    def correlate(self, df: pd.DataFrame,
                  detections: list[DetectionResult]) -> list[dict[str, Any]]:
        if df.empty or not detections:
            return []

        df = df.copy()
        df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
        event_map = {str(r["event_id"]): r for _, r in df.iterrows()}

        det_by_event: dict[str, list[DetectionResult]] = {}
        for d in detections:
            det_by_event.setdefault(d.event_id, []).append(d)

        clusters: list[dict[str, Any]] = []
        visited: set[str] = set()

        for src, group in df.groupby("source_ip"):
            group = group.sort_values("_ts")
            ids = [str(r["event_id"]) for _, r in group.iterrows()]
            cluster_ids: list[str] = []
            for eid in ids:
                if eid in visited:
                    continue
                cluster = [eid]
                visited.add(eid)
                base_ts = event_map[eid]["_ts"]
                for other in ids:
                    if other in visited:
                        continue
                    if abs((event_map[other]["_ts"] - base_ts).total_seconds()) <= self.time_window_minutes * 60:
                        cluster.append(other)
                        visited.add(other)
                if len(cluster) >= 2:
                    cluster_ids = cluster
                    break
            if cluster_ids:
                clusters.append({"source_ip": src, "event_ids": cluster_ids})

        for user, group in df.groupby("user"):
            group = group.sort_values("_ts")
            ids = [str(r["event_id"]) for _, r in group.iterrows()]
            if len(ids) >= 3:
                clusters.append({"user": user, "event_ids": ids[:5]})

        scored: list[dict[str, Any]] = []
        for c in clusters:
            eids = c["event_ids"]
            related_dets = [d for e in eids for d in det_by_event.get(e, [])]
            max_sev = self._max_severity([d.severity for d in related_dets])
            score = min(1.0, 0.3 + 0.1 * len(eids) + 0.1 * len(related_dets))
            indicators: list[str] = []
            for d in related_dets:
                indicators.extend(d.indicators)
            scored.append({
                "cluster_id": c.get("source_ip") or c.get("user", "cluster"),
                "event_ids": eids,
                "n_events": len(eids),
                "score": round(score, 3),
                "max_severity": max_sev,
                "indicators": list(dict.fromkeys(indicators))[:8],
                "detections": [d.rule_name or d.detector for d in related_dets],
            })
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored

    @staticmethod
    def _max_severity(sevs: list[str]) -> str:
        order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        best = "informational"
        for s in sevs:
            if order.get(s, 0) > order.get(best, 0):
                best = s
        return best
