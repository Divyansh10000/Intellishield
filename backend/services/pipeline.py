"""IntelliShield analysis pipeline.

Orchestrates the full agent intelligence flow:
Perception -> Detection (anomaly, classifier, rules, behaviour, correlation)
-> Risk Assessment -> Reasoning -> Planning -> Memory persistence.

This is the core "autonomous analyst" loop.
"""

from __future__ import annotations

from typing import Any

import pandas as pd

from backend.agent import (
    anomaly_detector as ad_mod,
    classifier as clf_mod,
    reasoning_engine as re_mod,
    risk_engine as ri_mod,
    threat_detector as td_mod,
)
from backend.database import db
from backend.agent.memory import AgentMemory
from backend.agent.perception import PerceptionEngine


class AnalysisPipeline:
    def __init__(self, memory: AgentMemory | None = None,
                 auto_train: bool = True) -> None:
        self.memory = memory or AgentMemory()
        self.perception = PerceptionEngine()
        self.anomaly = ad_mod.AnomalyDetector()
        self.classifier = clf_mod.ThreatClassifier()
        self.rule_detector = td_mod.RuleBasedDetector()
        self.behaviour = td_mod.BehaviouralAnalyzer()
        self.correlator = td_mod.EventCorrelator()
        self.risk = ri_mod.RiskEngine()
        self.reasoning = re_mod.ReasoningEngine(risk_engine=self.risk)
        self.auto_train = auto_train
        self._models_ready = False

    def ensure_models(self, df: pd.DataFrame) -> None:
        anomaly_ok = self.anomaly.load()
        clf_ok = self.classifier.load()
        if not anomaly_ok or not clf_ok or self.auto_train:
            normal = df[df["label"] == "normal"] if "label" in df.columns else df
            train_df = normal if len(normal) >= 50 else df
            self.anomaly.train(train_df)
            self.anomaly.save()
            labeled = df.dropna(subset=["threat_category"])
            if len(labeled) >= 20:
                self.classifier.train(labeled)
                self.classifier.save()
        self._models_ready = True

    def run(self, df: pd.DataFrame) -> dict[str, Any]:
        df = self.perception.normalize(df)
        self.ensure_models(df)

        anomaly_out = self.anomaly.score(df)
        clf_out = self.classifier.predict(df)
        rule_dets = self.rule_detector.detect(df)
        beh_dets = self.behaviour.analyze(df)

        all_dets: list[Any] = list(rule_dets) + list(beh_dets)
        clusters = self.correlator.correlate(df, all_dets)

        det_records: list[dict[str, Any]] = []
        clf_ids = set(clf_out["event_id"]) if "event_id" in clf_out.columns else set()

        for _, row in anomaly_out.iterrows():
            event_id = str(row["event_id"])
            anomaly_score = float(row["anomaly_score"])
            is_anomaly = bool(row["is_anomaly"])
            if event_id in clf_ids:
                crow = clf_out[clf_out["event_id"] == event_id].iloc[0]
                pred_cat = str(crow["predicted_threat_category"])
                conf = float(crow["classifier_confidence"])
            else:
                pred_cat = "none"
                conf = 0.0

            event_dets = [d for d in all_dets if d.event_id == event_id]
            top_sev = self._top_severity(event_dets)

            det_entry = {
                "event_id": event_id,
                "anomaly_score": anomaly_score,
                "is_anomaly": is_anomaly,
                "predicted_category": pred_cat,
                "classifier_confidence": conf,
                "detections": [
                    {
                        "detector": d.detector,
                        "rule_name": d.rule_name,
                        "score": d.score,
                        "confidence": d.confidence,
                        "indicators": d.indicators,
                        "severity": d.severity,
                    }
                    for d in event_dets
                ],
                "top_severity": top_sev,
            }
            det_records.append(det_entry)

            for d in event_dets:
                self.memory.store_detection({
                    "event_id": event_id,
                    "detection_type": d.detector,
                    "detector_name": d.rule_name or d.detector,
                    "score": d.score,
                    "confidence": d.confidence,
                    "indicators": "; ".join(d.indicators),
                })
        self.memory.commit()

        incidents: list[dict[str, Any]] = []
        reasoning_results: list[dict[str, Any]] = []
        row_map = {str(r["event_id"]): r for _, r in df.iterrows()}

        flagged = [d for d in det_records
                   if d["is_anomaly"] or d["detections"] or d["anomaly_score"] > 0.5]

        for d in flagged:
            event = row_map.get(d["event_id"])
            if event is None:
                continue
            event_dict = {k: (v.item() if hasattr(v, "item") else v)
                          for k, v in event.items()}

            src = str(event_dict.get("source_ip", ""))
            history_count = self._history_count(src)

            anomaly_score = float(d["anomaly_score"])
            det_objs = [self._det_to_obj(x) for x in d["detections"]]

            risk = self.risk.assess(
                event_dict, det_objs, anomaly_score=anomaly_score,
                history_count=history_count,
            )

            reasoning = self.reasoning.reason(
                event_dict, det_objs, anomaly_score, risk,
                correlated_events=clusters,
            )

            incident_id = f"INC-{d['event_id']}"
            self.memory.store_incident({
                "incident_id": incident_id,
                "event_id": d["event_id"],
                "title": f"{reasoning.threat_type} - {d['event_id']}",
                "description": reasoning.summary,
                "threat_category": reasoning.threat_category,
                "risk_score": risk.risk_score,
                "risk_level": risk.risk_level,
                "status": "open",
            })
            self.memory.store_investigation_step(
                incident_id, "reasoning",
                f"Reasoning summary: {reasoning.summary}\n"
                f"Justification: {reasoning.justification}"
            )

            self.memory.store_decision({
                "incident_id": incident_id,
                "proposed_action": reasoning.selected_response["action"],
                "action_type": reasoning.selected_response["type"],
                "rationale": reasoning.justification,
                "risk_level": risk.risk_level,
                "requires_approval": bool(
                    reasoning.selected_response.get("requires_approval", False)),
                "approved": None,
            })
            self.memory.commit()

            incidents.append({
                "incident_id": incident_id,
                "event_id": d["event_id"],
                "threat_category": reasoning.threat_category,
                "threat_type": reasoning.threat_type,
                "risk_score": risk.risk_score,
                "risk_level": risk.risk_level,
                "proposed_action": reasoning.selected_response["action"],
                "requires_approval": bool(
                    reasoning.selected_response.get("requires_approval", False)),
                "justification": reasoning.justification,
                "confidence": reasoning.confidence,
            })

            reasoning_results.append({
                "event_id": d["event_id"],
                "summary": reasoning.summary,
                "observations": reasoning.observations,
                "indicators": reasoning.indicators,
                "threat_category": reasoning.threat_category,
                "threat_type": reasoning.threat_type,
                "consequences": reasoning.consequences,
                "risk_score": risk.risk_score,
                "risk_level": risk.risk_level,
                "risk_components": [
                    {"name": c.name, "score": c.score,
                     "contribution": c.contribution, "rationale": c.rationale}
                    for c in risk.components
                ],
                "response_options": reasoning.response_options,
                "selected_response": reasoning.selected_response,
                "justification": reasoning.justification,
                "confidence": reasoning.confidence,
                "trace": [
                    {"step": t.step, "content": t.content} for t in reasoning.trace
                ],
            })

        return {
            "events_analyzed": int(len(df)),
            "detections": det_records,
            "correlation_clusters": clusters,
            "incidents": incidents,
            "reasoning": reasoning_results,
            "perception_summary": self.perception.summary(),
        }

    @staticmethod
    def _top_severity(dets: list[Any]) -> str:
        order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        best = "informational"
        for d in dets:
            sev = getattr(d, "severity", "informational")
            if order.get(sev, 0) > order.get(best, 0):
                best = sev
        return best

    @staticmethod
    def _det_to_obj(d: dict[str, Any]) -> Any:
        class _D:
            pass
        obj = _D()
        obj.detector = d.get("detector", "")
        obj.rule_name = d.get("rule_name")
        obj.score = d.get("score", 0.0)
        obj.confidence = d.get("confidence", 0.0)
        obj.indicators = d.get("indicators", [])
        obj.severity = d.get("severity", "informational")
        return obj

    def _history_count(self, source_ip: str) -> int:
        try:
            row = self.memory.conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE event_id IN "
                "(SELECT event_id FROM events WHERE source_ip=?)",
                (source_ip,),
            ).fetchone()
            return int(row[0]) if row else 0
        except Exception:
            return 0
