"""Agent Memory layer.

Provides a high-level interface over the SQLite database for storing and
retrieving events, detections, incidents, investigations, decisions, responses,
and feedback. Used by the agent to learn from history and prioritize analysis.
"""

from __future__ import annotations

from typing import Any

from backend.database import db


class AgentMemory:
    def __init__(self, db_path: str | None = None) -> None:
        if db_path:
            db.DB_PATH = db_path
        self._db_path = db.DB_PATH
        self.conn = db.get_connection()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.conn.close()

    def _ensure_conn(self) -> None:
        """Return a valid connection, reconnecting if the DB path changed or
        the current connection is closed (e.g. across threads in tests)."""
        need_new = db.DB_PATH != self._db_path
        if not need_new:
            try:
                self.conn.execute("SELECT 1")
            except Exception:
                need_new = True
        if need_new:
            try:
                self.conn.close()
            except Exception:
                pass
            self._db_path = db.DB_PATH
            self.conn = db.get_connection()

    def store_event(self, event: dict[str, Any]) -> int:
        self._ensure_conn()
        return db.insert_event(self.conn, event)

    def event_exists(self, event_id: str) -> bool:
        self._ensure_conn()
        return db.event_exists(self.conn, event_id)

    def store_detection(self, detection: dict[str, Any]) -> int:
        self._ensure_conn()
        return db.insert_detection(self.conn, detection)

    def store_incident(self, incident: dict[str, Any]) -> int:
        self._ensure_conn()
        return db.insert_incident(self.conn, incident)

    def store_investigation_step(
        self, incident_id: str, step: str, content: str
    ) -> int:
        self._ensure_conn()
        return db.insert_investigation_step(self.conn, incident_id, step, content)

    def store_decision(self, decision: dict[str, Any]) -> int:
        self._ensure_conn()
        return db.insert_decision(self.conn, decision)

    def store_response(self, response: dict[str, Any]) -> int:
        self._ensure_conn()
        return db.insert_response(self.conn, response)

    def store_feedback(self, feedback: dict[str, Any]) -> int:
        self._ensure_conn()
        return db.insert_feedback(self.conn, feedback)

    def store_audit(self, actor: str, action: str, target: str | None,
                    details: str | None) -> int:
        self._ensure_conn()
        return db.insert_audit(self.conn, actor, action, target, details)

    def commit(self) -> None:
        self._ensure_conn()
        self.conn.commit()

    def stats(self) -> dict[str, Any]:
        self._ensure_conn()
        return db.get_stats(self.conn)

    def recent_events(self, limit: int = 20) -> list[dict[str, Any]]:
        self._ensure_conn()
        return db.get_recent_events(self.conn, limit)

    def incidents(self, status: str | None = None) -> list[dict[str, Any]]:
        self._ensure_conn()
        return db.get_incidents(self.conn, status)

    def feedback_summary(self) -> dict[str, int]:
        self._ensure_conn()
        return db.get_feedback_summary(self.conn)

    def detection_performance(self) -> dict[str, Any]:
        self._ensure_conn()
        return db.get_detection_performance(self.conn)

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        self._ensure_conn()
        row = self.conn.execute(
            "SELECT * FROM incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()
        return dict(row) if row else None

    def get_investigations(self, incident_id: str) -> list[dict[str, Any]]:
        self._ensure_conn()
        rows = self.conn.execute(
            "SELECT * FROM investigations WHERE incident_id=? ORDER BY created_at",
            (incident_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_decisions(self, incident_id: str) -> list[dict[str, Any]]:
        self._ensure_conn()
        rows = self.conn.execute(
            "SELECT * FROM decisions WHERE incident_id=? ORDER BY created_at",
            (incident_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_feedback(self) -> list[dict[str, Any]]:
        self._ensure_conn()
        rows = self.conn.execute(
            "SELECT * FROM feedback ORDER BY created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_detections_for_event(self, event_id: str) -> list[dict[str, Any]]:
        self._ensure_conn()
        rows = self.conn.execute(
            "SELECT * FROM detections WHERE event_id=? ORDER BY detected_at DESC",
            (event_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
