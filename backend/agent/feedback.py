"""Feedback and Adaptation Engine.

Allows users to mark detections as true_positive, false_positive, or
needs_investigation. Feedback is stored to refine detection thresholds and to
retrain the classification model when sufficient data accumulates.

A clear distinction is maintained between model predictions and verified
incidents: a detection is only "verified" once analyst feedback labels it.
"""

from __future__ import annotations

from typing import Any


class FeedbackEngine:
    def __init__(self, memory: Any, classifier: Any | None = None,
                 anomaly_detector: Any | None = None) -> None:
        self.memory = memory
        self.classifier = classifier
        self.anomaly_detector = anomaly_detector
        self.retrain_threshold = 10

    def submit(self, detection_id: int, event_id: str, label: str,
               analyst: str, comment: str = "") -> int:
        if label not in ("true_positive", "false_positive", "needs_investigation"):
            raise ValueError("label must be true_positive, false_positive, or needs_investigation")
        return self.memory.store_feedback({
            "detection_id": detection_id,
            "event_id": event_id,
            "label": label,
            "analyst": analyst,
            "comment": comment,
        })

    def summary(self) -> dict[str, Any]:
        return self.memory.feedback_summary()

    def performance(self) -> dict[str, Any]:
        return self.memory.detection_performance()

    def should_retrain(self) -> bool:
        total = sum(self.summary().values())
        return total >= self.retrain_threshold

    def adaptation_notes(self) -> list[str]:
        notes: list[str] = []
        summary = self.summary()
        tp = summary.get("true_positive", 0)
        fp = summary.get("false_positive", 0)
        ni = summary.get("needs_investigation", 0)
        total = tp + fp + ni

        if total == 0:
            notes.append("No analyst feedback recorded yet.")
            return notes

        fp_rate = fp / total if total else 0
        if fp_rate > 0.3:
            notes.append(
                f"False-positive rate is {fp_rate:.0%}; consider raising detection "
                "thresholds to reduce noise."
            )
        if tp >= self.retrain_threshold:
            notes.append(
                f"{tp} true positives recorded; sufficient data to retrain the "
                "classification model."
            )
        if ni:
            notes.append(
                f"{ni} detections flagged for investigation; review these events "
                "and tune the affected rules."
            )
        if fp_rate < 0.1 and tp > 0:
            notes.append("Detection quality is strong; no threshold changes needed.")
        return notes
