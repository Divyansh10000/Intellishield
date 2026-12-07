from __future__ import annotations

import io
import os

import pandas as pd
from fastapi import File, HTTPException, UploadFile, status

from backend.api.state import memory, perception, MAX_UPLOAD_MB, ALLOWED_EXTENSIONS
from backend.api.routes_actions import ManualEvent
from backend.services.pipeline import AnalysisPipeline


def _validate_upload(file: UploadFile) -> None:
    ext = os.path.splitext(file.filename or "")[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Only {', '.join(sorted(ALLOWED_EXTENSIONS))} files allowed.",
        )


def register_events(router):
    @router.get("/api/events")
    async def list_events(limit: int = 50):
        events = memory.recent_events(limit)
        return {"events": events, "count": len(events)}

    @router.post("/api/events/upload")
    async def upload_events(file: UploadFile = File(...)):
        _validate_upload(file)
        contents = await file.read()
        if len(contents) / (1024 * 1024) > MAX_UPLOAD_MB:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Max {MAX_UPLOAD_MB}MB.",
            )
        try:
            df = pd.read_csv(io.BytesIO(contents))
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to parse CSV: {exc}",
            )
        if df.empty:
            raise HTTPException(status_code=400, detail="CSV contains no rows.")
        events_df = perception.parse_dataframe(df)
        memory._ensure_conn()
        inserted = 0
        with memory.conn:
            for _, row in events_df.iterrows():
                event = {k: (v.item() if hasattr(v, "item") else v)
                         for k, v in row.items()}
                if not memory.event_exists(str(event.get("event_id", ""))):
                    memory.store_event(event)
                    inserted += 1
            memory.conn.commit()
        return {"file": file.filename, "rows": int(len(events_df)),
                "inserted": inserted, "summary": perception.summary()}

    @router.post("/api/events/manual")
    async def manual_event(event: ManualEvent):
        event_dict = perception.create_manual_event(event.model_dump())
        inserted = 0
        with memory.conn:
            if not memory.event_exists(str(event_dict.get("event_id", ""))):
                memory.store_event(event_dict)
                inserted = 1
            memory.conn.commit()
        return {"inserted": inserted, "event": event_dict}

    @router.post("/api/analyze")
    async def analyze():
        rows = memory.recent_events(limit=10000)
        if not rows:
            return {"events_analyzed": 0, "message": "No events to analyze."}
        df = pd.DataFrame(rows)
        pipe = AnalysisPipeline(memory=memory, auto_train=True)
        return pipe.run(df)
