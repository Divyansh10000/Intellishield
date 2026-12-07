from __future__ import annotations

from datetime import datetime

from fastapi import HTTPException

from backend.api.state import memory


def register_incidents(router):
    @router.get("/api/stats")
    async def stats():
        return memory.stats()

    @router.get("/api/incidents")
    async def list_incidents():
        return {"incidents": memory.incidents()}

    @router.get("/api/incidents/{incident_id}")
    async def get_incident(incident_id: str):
        inc = memory.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident": inc,
                "investigations": memory.get_investigations(incident_id),
                "decisions": memory.get_decisions(incident_id)}

    @router.get("/api/detections")
    async def list_detections():
        rows = memory.conn.execute(
            "SELECT * FROM detections ORDER BY detected_at DESC LIMIT 200"
        ).fetchall()
        return {"detections": [dict(r) for r in rows]}

    @router.post("/api/incidents/{incident_id}/status")
    async def update_incident_status(incident_id: str, status_value: str):
        valid = {"open", "investigating", "resolved", "closed"}
        if status_value not in valid:
            raise HTTPException(status_code=400,
                                detail=f"Status must be one of {sorted(valid)}")
        with memory.conn:
            memory.conn.execute(
                "UPDATE incidents SET status=?, updated_at=? WHERE incident_id=?",
                (status_value, datetime.utcnow().isoformat(), incident_id))
            if memory.conn.total_changes == 0:
                raise HTTPException(status_code=404, detail="Incident not found")
            memory.conn.commit()
        return {"incident_id": incident_id, "status": status_value}

    @router.get("/api/decisions")
    async def list_decisions():
        rows = memory.conn.execute(
            "SELECT * FROM decisions ORDER BY created_at DESC LIMIT 200"
        ).fetchall()
        return {"decisions": [dict(r) for r in rows]}
