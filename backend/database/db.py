"""SQLite database layer for IntelliShield.

All writes use parameterized queries to prevent SQL injection. The schema
stores events, detections, incidents, investigations, decisions, responses,
approvals, and analyst feedback.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Iterator

DB_PATH = os.environ.get("INTELLISHIELD_DB", os.path.join("data", "intellishield.db"))

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    source_ip TEXT,
    dest_ip TEXT,
    event_type TEXT,
    category TEXT,
    threat_category TEXT,
    label TEXT,
    bytes_in INTEGER,
    bytes_out INTEGER,
    duration REAL,
    failed_attempts INTEGER,
    login_hour INTEGER,
    day_of_week INTEGER,
    port INTEGER,
    protocol TEXT,
    user TEXT,
    raw_payload TEXT,
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    detection_type TEXT NOT NULL,          -- anomaly, rule, classifier, correlation
    detector_name TEXT NOT NULL,
    score REAL NOT NULL,
    confidence REAL NOT NULL,
    indicators TEXT,                       -- JSON
    detected_at TEXT NOT NULL,
    FOREIGN KEY(event_id) REFERENCES events(event_id)
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT UNIQUE NOT NULL,
    event_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    threat_category TEXT,
    risk_score REAL NOT NULL,
    risk_level TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',   -- open, investigating, resolved, closed
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    FOREIGN KEY(event_id) REFERENCES events(event_id)
);

CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    step TEXT NOT NULL,                    -- observation, investigation, assessment, planning, decision, action, verification
    content TEXT,                          -- JSON / text reasoning
    created_at TEXT NOT NULL,
    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    proposed_action TEXT NOT NULL,
    action_type TEXT NOT NULL,
    rationale TEXT,
    risk_level TEXT,
    requires_approval INTEGER NOT NULL DEFAULT 1,
    approved INTEGER,                      -- 1 approved, 0 rejected, NULL pending
    approved_by TEXT,
    approved_at TEXT,
    executed INTEGER NOT NULL DEFAULT 0,
    executed_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
);

CREATE TABLE IF NOT EXISTS responses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    status TEXT NOT NULL DEFAULT 'pending',-- pending, approved, executed, rejected, simulated
    result TEXT,
    created_at TEXT NOT NULL,
    executed_at TEXT,
    FOREIGN KEY(decision_id) REFERENCES decisions(id)
);

CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detection_id INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    label TEXT NOT NULL,                   -- true_positive, false_positive, needs_investigation
    analyst TEXT,
    comment TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(detection_id) REFERENCES detections(id)
);

CREATE TABLE IF NOT EXISTS model_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_name TEXT NOT NULL,
    version TEXT NOT NULL,
    trained_at TEXT NOT NULL,
    metrics TEXT,                          -- JSON
    artifact_path TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_detections_event_id ON detections(event_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_feedback_event_id ON feedback(event_id);
"""


def get_connection() -> sqlite3.Connection:
    # check_same_thread=False allows the single demo connection to be used
    # across the FastAPI/TestClient thread pool. For multi-user production,
    # open a connection per request instead.
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with transaction() as conn:
        conn.executescript(SCHEMA)
    print(f"Database initialized at {DB_PATH}")


def now_iso() -> str:
    return datetime.utcnow().isoformat()


def insert_event(conn: sqlite3.Connection, event: dict[str, Any]) -> int:
    cur = conn.execute(
        """
        INSERT INTO events
        (event_id, timestamp, source_ip, dest_ip, event_type, category,
         threat_category, label, bytes_in, bytes_out, duration,
         failed_attempts, login_hour, day_of_week, port, protocol, user,
         raw_payload, ingested_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            event.get("event_id"),
            event.get("timestamp"),
            event.get("source_ip"),
            event.get("dest_ip"),
            event.get("event_type"),
            event.get("category"),
            event.get("threat_category"),
            event.get("label"),
            event.get("bytes_in"),
            event.get("bytes_out"),
            event.get("duration"),
            event.get("failed_attempts"),
            event.get("login_hour"),
            event.get("day_of_week"),
            event.get("port"),
            event.get("protocol"),
            event.get("user"),
            event.get("raw_payload"),
            now_iso(),
        ),
    )
    return cur.lastrowid


def event_exists(conn: sqlite3.Connection, event_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM events WHERE event_id = ?", (event_id,)
    ).fetchone()
    return row is not None


def insert_detection(conn: sqlite3.Connection, detection: dict[str, Any]) -> int:
    cur = conn.execute(
        """
        INSERT INTO detections
        (event_id, detection_type, detector_name, score, confidence,
         indicators, detected_at)
        VALUES (?,?,?,?,?,?,?)
        """,
        (
            detection.get("event_id"),
            detection.get("detection_type"),
            detection.get("detector_name"),
            detection.get("score"),
            detection.get("confidence"),
            detection.get("indicators"),
            now_iso(),
        ),
    )
    return cur.lastrowid


def insert_incident(conn: sqlite3.Connection, incident: dict[str, Any]) -> int:
    cur = conn.execute(
        """
        INSERT INTO incidents
        (incident_id, event_id, title, description, threat_category,
         risk_score, risk_level, status, created_at, updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)
        """,
        (
            incident.get("incident_id"),
            incident.get("event_id"),
            incident.get("title"),
            incident.get("description"),
            incident.get("threat_category"),
            incident.get("risk_score"),
            incident.get("risk_level"),
            incident.get("status", "open"),
            now_iso(),
            now_iso(),
        ),
    )
    return cur.lastrowid


def insert_investigation_step(
    conn: sqlite3.Connection, incident_id: str, step: str, content: str
) -> int:
    cur = conn.execute(
        """
        INSERT INTO investigations (incident_id, step, content, created_at)
        VALUES (?,?,?,?)
        """,
        (incident_id, step, content, now_iso()),
    )
    return cur.lastrowid


def insert_decision(conn: sqlite3.Connection, decision: dict[str, Any]) -> int:
    cur = conn.execute(
        """
        INSERT INTO decisions
        (incident_id, proposed_action, action_type, rationale, risk_level,
         requires_approval, approved, approved_by, approved_at, executed,
         executed_at, created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            decision.get("incident_id"),
            decision.get("proposed_action"),
            decision.get("action_type"),
            decision.get("rationale"),
            decision.get("risk_level"),
            decision.get("requires_approval", 1),
            decision.get("approved"),
            decision.get("approved_by"),
            decision.get("approved_at"),
            decision.get("executed", 0),
            decision.get("executed_at"),
            now_iso(),
        ),
    )
    return cur.lastrowid


def insert_response(conn: sqlite3.Connection, response: dict[str, Any]) -> int:
    cur = conn.execute(
        """
        INSERT INTO responses
        (decision_id, action, target, status, result, created_at, executed_at)
        VALUES (?,?,?,?,?,?,?)
        """,
        (
            response.get("decision_id"),
            response.get("action"),
            response.get("target"),
            response.get("status", "pending"),
            response.get("result"),
            now_iso(),
            response.get("executed_at"),
        ),
    )
    return cur.lastrowid


def insert_feedback(conn: sqlite3.Connection, feedback: dict[str, Any]) -> int:
    cur = conn.execute(
        """
        INSERT INTO feedback
        (detection_id, event_id, label, analyst, comment, created_at)
        VALUES (?,?,?,?,?,?)
        """,
        (
            feedback.get("detection_id"),
            feedback.get("event_id"),
            feedback.get("label"),
            feedback.get("analyst"),
            feedback.get("comment"),
            now_iso(),
        ),
    )
    return cur.lastrowid


def insert_audit(conn: sqlite3.Connection, actor: str, action: str,
                 target: str | None, details: str | None) -> int:
    cur = conn.execute(
        """
        INSERT INTO audit_log (actor, action, target, details, created_at)
        VALUES (?,?,?,?,?)
        """,
        (actor, action, target, details, now_iso()),
    )
    return cur.lastrowid


# ---------- Read helpers ----------

def get_stats(conn: sqlite3.Connection) -> dict[str, Any]:
    def one(q: str) -> int:
        return conn.execute(q).fetchone()[0]

    return {
        "total_events": one("SELECT COUNT(*) FROM events"),
        "total_detections": one("SELECT COUNT(*) FROM detections"),
        "total_incidents": one("SELECT COUNT(*) FROM incidents"),
        "open_incidents": one("SELECT COUNT(*) FROM incidents WHERE status='open'"),
        "resolved_incidents": one("SELECT COUNT(*) FROM incidents WHERE status IN ('resolved','closed')"),
        "total_feedback": one("SELECT COUNT(*) FROM feedback"),
        "true_positives": one("SELECT COUNT(*) FROM feedback WHERE label='true_positive'"),
        "false_positives": one("SELECT COUNT(*) FROM feedback WHERE label='false_positive'"),
    }


def get_recent_events(conn: sqlite3.Connection, limit: int = 20) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def get_incidents(conn: sqlite3.Connection, status: str | None = None) -> list[dict]:
    if status:
        rows = conn.execute(
            "SELECT * FROM incidents WHERE status=? ORDER BY created_at DESC",
            (status,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_feedback_summary(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT label, COUNT(*) as c FROM feedback GROUP BY label"
    ).fetchall()
    return {r["label"]: r["c"] for r in rows}


def get_detection_performance(conn: sqlite3.Connection) -> dict[str, Any]:
    tp = conn.execute(
        "SELECT COUNT(*) FROM feedback WHERE label='true_positive'"
    ).fetchone()[0]
    fp = conn.execute(
        "SELECT COUNT(*) FROM feedback WHERE label='false_positive'"
    ).fetchone()[0]
    total = tp + fp
    precision = (tp / total) if total else 0.0
    fpr = (fp / total) if total else 0.0
    return {
        "true_positives": tp,
        "false_positives": fp,
        "precision": round(precision, 4),
        "false_positive_rate": round(fpr, 4),
        "total_feedback": total,
    }
