"""API endpoint tests using FastAPI TestClient."""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from fastapi.testclient import TestClient

from backend.database import db
from backend.main import app


_ORIGINAL_DB_PATH = db.DB_PATH


def _setup_temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db.DB_PATH = path
    db.init_db()
    return path


def _teardown_temp_db(path):
    db.DB_PATH = _ORIGINAL_DB_PATH
    try:
        os.remove(path)
    except OSError:
        pass


def test_health():
    client = TestClient(app)
    r = client.get("/")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_stats_and_flow():
    path = _setup_temp_db()
    try:
        client = TestClient(app)
        # stats empty
        r = client.get("/api/stats")
        assert r.status_code == 200
        assert r.json()["total_events"] == 0

        # manual event
        r = client.post("/api/events/manual", json={
            "source_ip": "45.9.148.120", "category": "failed_login",
            "threat_category": "brute_force", "label": "suspicious",
            "failed_attempts": 8, "login_hour": 3, "bytes_out": 1000, "port": 22,
        })
        assert r.status_code == 200
        assert r.json()["inserted"] == 1

        # stats now has 1 event
        r = client.get("/api/stats")
        assert r.json()["total_events"] == 1

        # incidents empty
        r = client.get("/api/incidents")
        assert r.status_code == 200
        assert r.json()["incidents"] == []

        # simulation start/stop
        r = client.post("/api/simulation/start")
        assert r.status_code == 200
        r = client.get("/api/simulation/status")
        assert r.json()["running"] is True
        r = client.post("/api/simulation/stop")
        assert r.json()["status"] == "stopped"

        # feedback summary
        r = client.get("/api/feedback/summary")
        assert r.status_code == 200

    finally:
        _teardown_temp_db(path)


def test_csv_upload():
    path = _setup_temp_db()
    try:
        client = TestClient(app)
        csv_content = (
            "event_id,timestamp,source_ip,dest_ip,event_type,category,\n"
            "EVT-U1,2026-01-01T00:00:00,1.2.3.4,10.0.0.1,auth,login,\n"
        )
        files = {"file": ("test.csv", csv_content.encode(), "text/csv")}
        r = client.post("/api/events/upload", files=files)
        assert r.status_code == 200, r.text
        assert r.json()["inserted"] == 1

        # bad file type rejected
        files = {"file": ("test.txt", b"hello", "text/plain")}
        r = client.post("/api/events/upload", files=files)
        assert r.status_code == 400
    finally:
        _teardown_temp_db(path)


if __name__ == "__main__":
    test_health()
    test_stats_and_flow()
    test_csv_upload()
    print("API TESTS PASSED")
