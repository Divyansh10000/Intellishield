"""API client for IntelliShield frontend."""

from __future__ import annotations

import requests

API_BASE = "http://127.0.0.1:8001"


def _get(path: str, params=None):
    try:
        r = requests.get(f"{API_BASE}{path}", params=params, timeout=20)
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        return {"error": str(exc)}


def _post(path: str, json=None, data=None, files=None):
    try:
        if files is not None:
            r = requests.post(f"{API_BASE}{path}", files=files, data=data, timeout=60)
        else:
            r = requests.post(f"{API_BASE}{path}", json=json, data=data, timeout=60)
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        return {"error": str(exc)}


# ---- endpoints ----
def health():
    return _get("/")


def stats():
    return _get("/api/stats")


def events(limit=50):
    return _get("/api/events", params={"limit": limit})


def upload_csv(file_bytes, filename):
    files = {"file": (filename, file_bytes, "text/csv")}
    return _post("/api/events/upload", files=files)


def manual_event(event_dict):
    return _post("/api/events/manual", json=event_dict)


def analyze():
    return _post("/api/analyze")


def detections():
    return _get("/api/detections")


def incidents():
    return _get("/api/incidents")


def incident_detail(incident_id):
    return _get(f"/api/incidents/{incident_id}")


def update_incident_status(incident_id, status_value):
    return _post(f"/api/incidents/{incident_id}/status", params={"status_value": status_value})


def decisions():
    return _get("/api/decisions")


def approve_decision(decision_id, approved, actor="analyst"):
    return _post(f"/api/decisions/{decision_id}/approve",
                 json={"decision_id": decision_id, "approved": approved, "actor": actor})


def execute_response(decision_id, approved, actor="analyst"):
    return _post("/api/responses/execute",
                 params={"decision_id": decision_id, "approved": approved, "actor": actor})


def submit_feedback(detection_id, event_id, label, analyst, comment=""):
    return _post("/api/feedback", json={
        "detection_id": detection_id, "event_id": event_id,
        "label": label, "analyst": analyst, "comment": comment,
    })


def feedback_summary():
    return _get("/api/feedback/summary")


def sim_start():
    return _post("/api/simulation/start")


def sim_stop():
    return _post("/api/simulation/stop")


def sim_status():
    return _get("/api/simulation/status")


def sim_inject(event_dict):
    return _post("/api/simulation/event", json=event_dict)
