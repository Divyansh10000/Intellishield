from __future__ import annotations

from datetime import datetime

from fastapi import HTTPException
from pydantic import BaseModel

from backend.api.state import memory
from backend.agent.response_engine import ResponseEngine


class ManualEvent(BaseModel):
    event_id: str | None = None
    timestamp: str | None = None
    source_ip: str = "0.0.0.0"
    dest_ip: str = "10.0.0.1"
    event_type: str = "network"
    category: str = "connection"
    threat_category: str = "none"
    label: str = "unknown"
    bytes_in: int = 0
    bytes_out: int = 0
    duration: float = 0.0
    failed_attempts: int = 0
    login_hour: int = 12
    day_of_week: int = 1
    port: int = 80
    protocol: str = "tcp"
    user: str = "unknown"


class DecisionAction(BaseModel):
    decision_id: int
    approved: bool
    actor: str = "analyst"


class FeedbackIn(BaseModel):
    detection_id: int
    event_id: str
    label: str
    analyst: str = "analyst"
    comment: str = ""


def register_actions(router):
    @router.post("/api/decisions/{decision_id}/approve")
    async def approve_decision(decision_id: int, action: DecisionAction):
        row = memory.conn.execute(
            "SELECT * FROM decisions WHERE id=?", (decision_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Decision not found")
        with memory.conn:
            memory.conn.execute(
                "UPDATE decisions SET approved=?, approved_by=?, approved_at=? WHERE id=?",
                (1 if action.approved else 0, action.actor,
                 datetime.utcnow().isoformat(), decision_id),
            )
            memory.conn.commit()
        memory.store_audit(actor=action.actor,
                           action="decision_approved" if action.approved
                           else "decision_rejected",
                           target=f"decision_{decision_id}",
                           details=f"approved={action.approved}")
        return {"decision_id": decision_id, "approved": bool(action.approved),
                "actor": action.actor}

    @router.post("/api/responses/execute")
    async def execute_response(decision_id: int, approved: bool,
                               actor: str = "analyst"):
        row = memory.conn.execute(
            "SELECT * FROM decisions WHERE id=?", (decision_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Decision not found")
        engine = ResponseEngine()
        consequential = row["proposed_action"] in (
            "recommend_password_reset", "recommend_account_restriction",
            "simulate_ip_block",
        )
        proposal = {"action": row["proposed_action"], "type": row["action_type"],
                    "target": row["incident_id"], "event_id": row["incident_id"],
                    "requires_approval": bool(row["requires_approval"]),
                    "consequential": consequential, "status": "proposed",
                    "proposed_by": actor, "proposal_note": row["rationale"] or ""}
        result = engine.execute(proposal, approved, actor=actor)
        with memory.conn:
            memory.conn.execute(
                "UPDATE decisions SET executed=?, executed_at=? WHERE id=?",
                (1 if result["status"] in ("executed", "simulated") else 0,
                 result.get("executed_at"), decision_id),
            )
            memory.store_response({
                "decision_id": decision_id, "action": result["action"],
                "target": result["target"], "status": result["status"],
                "result": result["result"],
                "executed_at": result.get("executed_at"),
            })
            memory.store_audit(actor=actor, action="response_executed",
                               target=f"decision_{decision_id}",
                               details=f"{result['action']} -> {result['status']}: {result['result']}")
            memory.conn.commit()
        return result

    @router.post("/api/feedback")
    async def submit_feedback(feedback: FeedbackIn):
        fid = memory.store_feedback({
            "detection_id": feedback.detection_id,
            "event_id": feedback.event_id,
            "label": feedback.label,
            "analyst": feedback.analyst,
            "comment": feedback.comment,
        })
        memory.store_audit(actor=feedback.analyst, action="feedback_submitted",
                           target=f"detection_{feedback.detection_id}",
                           details=f"label={feedback.label}")
        memory.conn.commit()
        return {"feedback_id": fid, "label": feedback.label}

    @router.get("/api/feedback/summary")
    async def feedback_summary():
        return memory.feedback_summary()
