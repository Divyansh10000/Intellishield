"""Automated tests for IntelliShield core functionality.

Covers: data ingestion, feature extraction, anomaly detection, threat
classification, risk scoring, event correlation, agent reasoning, response
planning, human approval, memory persistence, feedback processing.
"""

from __future__ import annotations

import os
import sys
import tempfile

import pandas as pd

# Ensure backend package importable when run as a script
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from backend.agent.anomaly_detector import AnomalyDetector
from backend.agent.classifier import ThreatClassifier
from backend.agent.perception import PerceptionEngine
from backend.agent.risk_engine import RiskEngine
from backend.agent.reasoning_engine import ReasoningEngine
from backend.agent.threat_detector import (
    BehaviouralAnalyzer, EventCorrelator, RuleBasedDetector,
)
from backend.agent.response_engine import ResponseEngine
from backend.database.db import DB_PATH, init_db, get_connection
from backend.services.pipeline import AnalysisPipeline

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "..", "data", "sample_events.csv")


def _load_df():
    return pd.read_csv(SAMPLE)


# ---------------- Perception / ingestion ---------------- #
def test_perception_normalize():
    engine = PerceptionEngine()
    df = _load_df()
    norm = engine.normalize(df)
    assert len(norm) == 1000
    assert "bytes_total" in norm.columns
    assert "is_off_hours" in norm.columns
    assert norm["event_id"].is_unique


def test_manual_event():
    engine = PerceptionEngine()
    ev = engine.create_manual_event({"source_ip": "1.2.3.4", "failed_attempts": 7})
    assert ev["event_id"].startswith("MAN-")
    assert ev["failed_attempts"] == 7


# ---------------- Anomaly detection ---------------- #
def test_anomaly_detector_train_score():
    df = _load_df()
    normal = df[df["label"] == "normal"]
    det = AnomalyDetector(contamination=0.1)
    info = det.train(normal)
    assert "features" in info
    assert det.is_trained
    scored = det.score(df)
    assert "anomaly_score" in scored.columns
    assert "is_anomaly" in scored.columns
    assert set(scored["is_anomaly"].unique()).issubset({0, 1})


def test_anomaly_detector_explain():
    det = AnomalyDetector()
    det.train(_load_df()[_load_df()["label"] == "normal"])
    row = pd.Series({"bytes_in": 1000000, "bytes_out": 1000000,
                     "duration": 3600.0, "failed_attempts": 0,
                     "login_hour": 3, "day_of_week": 2, "port": 22})
    reasons = det.explain(row)
    assert isinstance(reasons, list)
    assert len(reasons) >= 1


# ---------------- Threat classification ---------------- #
def test_classifier_train_predict():
    df = _load_df()
    clf = ThreatClassifier()
    metrics = clf.train(df)
    assert clf.is_trained
    assert "precision_weighted" in metrics
    assert "f1_weighted" in metrics
    assert metrics["n_train"] > 0
    assert metrics["n_test"] > 0
    pred = clf.predict(df)
    assert "predicted_threat_category" in pred.columns
    assert "classifier_confidence" in pred.columns


# ---------------- Rule / behaviour / correlation ---------------- #
def test_rule_detector():
    det = RuleBasedDetector()
    df = _load_df()
    results = det.detect(df)
    assert len(results) > 0
    severities = {r.severity for r in results}
    assert severities & {"high", "critical", "medium"}


def test_behaviour_analyzer():
    ana = BehaviouralAnalyzer()
    df = _load_df()
    results = ana.analyze(df)
    # brute-force behaviour should be detected from synthetic data
    assert any("brute_force" in r.rule_name for r in results)


def test_event_correlator():
    corr = EventCorrelator()
    df = _load_df()
    det = RuleBasedDetector().detect(df)
    clusters = corr.correlate(df, det)
    assert isinstance(clusters, list)


# ---------------- Risk scoring ---------------- #
def test_risk_engine_levels():
    risk = RiskEngine()

    class D:
        def __init__(s, sev, conf):
            s.severity = sev; s.confidence = conf; s.rule_name = "t"
            s.detector = "rule"; s.score = 0.5; s.indicators = []

    ev = {"source_ip": "45.9.148.120", "bytes_out": 2_000_000, "port": 443,
          "category": "data_transfer", "failed_attempts": 10, "login_hour": 3,
          "bytes_in": 100, "duration": 10.0, "day_of_week": 2, "user": "admin",
          "event_id": "EVT-X", "timestamp": "2026-01-01T00:00:00",
          "dest_ip": "10.0.0.1", "event_type": "auth", "threat_category": "none",
          "label": "suspicious", "protocol": "tcp"}

    det_crit = [D("critical", 0.9)]
    ra = risk.assess(ev, det_crit, anomaly_score=0.9, history_count=5)
    assert ra.risk_level == "Critical"
    assert 0 <= ra.risk_score <= 100
    assert ra.explanation
    assert len(ra.components) == 6  # all weighted components present


# ---------------- Reasoning ---------------- #
def test_reasoning_pipeline():
    risk = RiskEngine()
    reasoning = ReasoningEngine(risk_engine=risk)

    class D:
        def __init__(s, sev, conf):
            s.severity = sev; s.confidence = conf; s.rule_name = "t"
            s.detector = "rule"; s.score = 0.5; s.indicators = ["indicator"]

    ev = {"event_id": "EVT-R", "source_ip": "45.9.148.120", "dest_ip": "10.0.0.1",
          "event_type": "auth", "category": "privilege_escalation",
          "threat_category": "privilege_escalation", "label": "malicious",
          "bytes_in": 100, "bytes_out": 2_000_000, "duration": 100.0,
          "failed_attempts": 0, "login_hour": 3, "day_of_week": 2, "port": 443,
          "protocol": "tcp", "user": "admin"}
    det = [D("critical", 0.9)]
    ra = risk.assess(ev, det, anomaly_score=0.9, history_count=0)
    res = reasoning.reason(ev, det, 0.9, ra)

    assert res.event_id == "EVT-R"
    assert res.threat_category == "privilege_escalation"
    assert res.consequences
    assert res.selected_response["action"]
    assert res.justification
    assert 0 <= res.confidence <= 1
    # Full pipeline trace present
    steps = [t.step for t in res.trace]
    assert steps == ["observation", "investigation", "threat_assessment",
                     "planning", "decision", "action", "verification"]


# ---------------- Response planning / execution ---------------- #
def test_response_engine_approval_gate():
    engine = ResponseEngine()
    event = {"source_ip": "45.9.148.120", "user": "admin", "event_id": "EVT-X"}
    action = {"action": "simulate_ip_block", "type": "watchlist",
              "requires_approval": True, "consequential": True,
              "description": "block ip"}
    proposal = engine.propose(action, event)
    assert proposal["status"] == "proposed"

    # Not approved -> rejected
    result = engine.execute(proposal, approved=False)
    assert result["status"] == "rejected"

    # Approved -> simulated (safe)
    result = engine.execute(proposal, approved=True)
    assert result["status"] == "simulated"
    assert engine.is_blocked("45.9.148.120")


# ---------------- Memory persistence ---------------- #
def test_memory_persistence():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        from backend.database import db
        db.DB_PATH = path
        init_db()
        conn = get_connection()
        cur = conn.execute(
            "INSERT INTO events (event_id, timestamp, ingested_at) VALUES (?,?,?)",
            ("EVT-M1", "2026-01-01T00:00:00", "2026-01-01T00:00:00"),
        )
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event_id='EVT-M1'").fetchone()[0] == 1
        conn.close()
    finally:
        db.DB_PATH = DB_PATH
        os.remove(path)


# ---------------- Feedback processing ---------------- #
def test_feedback_labels():
    from backend.agent.memory import AgentMemory
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        from backend.database import db
        db.DB_PATH = path
        init_db()
        # insert prerequisite event and detection (FK constraints)
        conn = get_connection()
        conn.execute(
            "INSERT INTO events (event_id, timestamp, ingested_at) VALUES (?,?,?)",
            ("EVT-F", "2026-01-01T00:00:00", "2026-01-01T00:00:00"),
        )
        conn.execute(
            "INSERT INTO detections (event_id, detection_type, detector_name, score, confidence, detected_at) "
            "VALUES (?,?,?,?,?,?)",
            ("EVT-F", "rule", "test", 0.5, 0.8, "2026-01-01T00:00:00"),
        )
        conn.commit()
        conn.close()
        mem = AgentMemory()
        fid = mem.store_feedback({"detection_id": 1, "event_id": "EVT-F",
                                  "label": "true_positive", "analyst": "a",
                                  "comment": "good"})
        assert fid == 1
        summary = mem.feedback_summary()
        assert summary["true_positive"] == 1
        mem.close()
    finally:
        from backend.database import db
        db.DB_PATH = DB_PATH
        os.remove(path)


# ---------------- Full pipeline ---------------- #
def test_full_pipeline():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    from backend.database import db
    db.DB_PATH = path
    init_db()
    try:
        df = _load_df()
        pipe = AnalysisPipeline(auto_train=True)
        # store events first (detections reference events via FK)
        for _, row in df.iterrows():
            ev = {k: (v.item() if hasattr(v, "item") else v) for k, v in row.items()}
            if not pipe.memory.event_exists(str(ev.get("event_id", ""))):
                pipe.memory.store_event(ev)
        pipe.memory.commit()
        result = pipe.run(df)
        assert result["events_analyzed"] == 1000
        assert len(result["detections"]) == 1000
        assert len(result["incidents"]) > 0
        assert len(result["reasoning"]) > 0
        for r in result["reasoning"][:5]:
            assert r["summary"]
            assert r["indicators"]
            assert r["selected_response"]["action"]
    finally:
        try:
            pipe.memory.close()
        except Exception:
            pass
        from backend.database import db
        db.DB_PATH = DB_PATH
        os.remove(path)
    assert result["events_analyzed"] == 1000
    assert len(result["detections"]) == 1000
    assert len(result["incidents"]) > 0
    assert len(result["reasoning"]) > 0
    # Every reasoning entry has full trace
    for r in result["reasoning"][:5]:
        assert r["summary"]
        assert r["indicators"]
        assert r["selected_response"]["action"]


if __name__ == "__main__":
    test_perception_normalize()
    test_manual_event()
    test_anomaly_detector_train_score()
    test_anomaly_detector_explain()
    test_classifier_train_predict()
    test_rule_detector()
    test_behaviour_analyzer()
    test_event_correlator()
    test_risk_engine_levels()
    test_reasoning_pipeline()
    test_response_engine_approval_gate()
    test_memory_persistence()
    test_feedback_labels()
    test_full_pipeline()
    print("ALL TESTS PASSED")
