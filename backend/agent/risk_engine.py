"""Risk Assessment Engine.

Combines threat severity, anomaly score, frequency, impact, confidence, and
historical activity into a transparent, explainable risk score (0-100) mapped
to levels: Informational, Low, Medium, High, Critical.

Every component of the score is recorded so the reasoning engine can explain
why an event received its risk level.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_WEIGHTS = {
    "informational": 10,
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 100,
}

RISK_LEVELS = [
    (85, "Critical"),
    (65, "High"),
    (40, "Medium"),
    (15, "Low"),
    (0, "Informational"),
]


@dataclass
class RiskComponent:
    name: str
    weight: float
    score: float
    contribution: float
    rationale: str


@dataclass
class RiskAssessment:
    risk_score: float
    risk_level: str
    components: list[RiskComponent]
    explanation: str


class RiskEngine:
    def __init__(self) -> None:
        self.weights = {
            "severity": 0.30,
            "anomaly": 0.20,
            "frequency": 0.15,
            "impact": 0.15,
            "confidence": 0.10,
            "history": 0.10,
        }

    def assess(
        self,
        event: dict[str, Any],
        detections: list[Any] | None = None,
        anomaly_score: float = 0.0,
        history_count: int = 0,
    ) -> RiskAssessment:
        detections = detections or []

        severity = self._top_severity(detections)
        severity_score = float(SEVERITY_WEIGHTS.get(severity, 10))
        sev_comp = RiskComponent(
            "severity", self.weights["severity"], severity_score,
            severity_score * self.weights["severity"],
            f"Highest detection severity: {severity}",
        )

        anomaly_0_100 = anomaly_score * 100
        anom_comp = RiskComponent(
            "anomaly", self.weights["anomaly"], anomaly_0_100,
            anomaly_0_100 * self.weights["anomaly"],
            f"Isolation Forest anomaly score: {anomaly_score:.2f}",
        )

        freq_score = min(100, history_count * 10)
        freq_comp = RiskComponent(
            "frequency", self.weights["frequency"], freq_score,
            freq_score * self.weights["frequency"],
            f"{history_count} related historical events",
        )

        impact_score = self._impact_score(event)
        impact_comp = RiskComponent(
            "impact", self.weights["impact"], impact_score,
            impact_score * self.weights["impact"],
            self._impact_rationale(event),
        )

        conf = float(_mean([getattr(d, "confidence", 0.5) for d in detections])) * 100 if detections else 50.0
        conf_comp = RiskComponent(
            "confidence", self.weights["confidence"], conf,
            conf * self.weights["confidence"],
            f"Average detection confidence: {conf:.0f}%",
        )

        hist_score = min(100, history_count * 15)
        hist_comp = RiskComponent(
            "history", self.weights["history"], hist_score,
            hist_score * self.weights["history"],
            f"{history_count} prior incidents involving this source",
        )

        components = [sev_comp, anom_comp, freq_comp, impact_comp, conf_comp, hist_comp]
        total = sum(c.contribution for c in components)
        risk_score = round(min(100.0, max(0.0, total)), 2)
        risk_level = self._level(risk_score)

        explanation = self._explain(risk_score, risk_level, components)
        return RiskAssessment(risk_score, risk_level, components, explanation)

    @staticmethod
    def _top_severity(detections: list[Any]) -> str:
        order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        best = "informational"
        for d in detections:
            sev = getattr(d, "severity", "informational")
            if order.get(sev, 0) > order.get(best, 0):
                best = sev
        return best

    @staticmethod
    def _impact_score(event: dict[str, Any]) -> float:
        bytes_out = int(event.get("bytes_out", 0) or 0)
        port = int(event.get("port", 0) or 0)
        category = str(event.get("category", "")).lower()
        score = 0.0
        if bytes_out > 1_000_000:
            score += 40
        elif bytes_out > 100_000:
            score += 25
        elif bytes_out > 10_000:
            score += 10
        if port in (22, 3389, 443, 3306, 5432):
            score += 20
        if category in ("privilege_escalation", "data_transfer"):
            score += 30
        elif category == "failed_login":
            score += 10
        return min(100.0, score)

    @staticmethod
    def _impact_rationale(event: dict[str, Any]) -> str:
        parts: list[str] = []
        bytes_out = int(event.get("bytes_out", 0) or 0)
        port = int(event.get("port", 0) or 0)
        if bytes_out:
            parts.append(f"bytes_out={bytes_out}")
        if port:
            parts.append(f"port={port}")
        return "; ".join(parts) if parts else "minimal impact indicators"

    @staticmethod
    def _level(score: float) -> str:
        for threshold, label in RISK_LEVELS:
            if score >= threshold:
                return label
        return "Informational"

    @staticmethod
    def _explain(score: float, level: str, components: list[RiskComponent]) -> str:
        top = sorted(components, key=lambda c: c.contribution, reverse=True)[:2]
        details = "; ".join(f"{c.name} ({c.score:.0f})" for c in top)
        return f"Risk score {score}/100 -> {level}. Primary drivers: {details}."


def _mean(values: list[float]) -> float:
    return float(sum(values) / len(values)) if values else 0.0
