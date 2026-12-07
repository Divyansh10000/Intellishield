from __future__ import annotations

from datetime import datetime

import threading

from fastapi import HTTPException
from pydantic import BaseModel

from backend.api.state import memory, SIMULATION


class SimEvent(BaseModel):
    source_ip: str = "45.9.148.120"
    category: str = "failed_login"
    threat_category: str = "brute_force"
    label: str = "suspicious"
    failed_attempts: int = 6
    login_hour: int = 3
    bytes_out: int = 1000
    port: int = 22


def _generate_sim_event(n: int):
    hour = int((datetime.utcnow().hour + n) % 24)
    suspicious = n % 4 == 0
    if suspicious:
        return {"event_id": f"SIM-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{n}",
                "timestamp": datetime.utcnow().isoformat(),
                "source_ip": "45.9.148.120", "dest_ip": "10.0.0.1",
                "event_type": "auth", "category": "failed_login",
                "threat_category": "brute_force", "label": "suspicious",
                "bytes_in": 200, "bytes_out": 300, "duration": 1.5,
                "failed_attempts": 8, "login_hour": hour, "day_of_week": 2,
                "port": 22, "protocol": "tcp", "user": "admin"}
    return {"event_id": f"SIM-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{n}",
            "timestamp": datetime.utcnow().isoformat(),
            "source_ip": "192.168.1.10", "dest_ip": "10.0.0.1",
            "event_type": "auth", "category": "login",
            "threat_category": "none", "label": "normal",
            "bytes_in": 500, "bytes_out": 600, "duration": 120.0,
            "failed_attempts": 0, "login_hour": hour, "day_of_week": 2,
            "port": 443, "protocol": "tcp", "user": "user1"}


def _sim_loop():
    n = 0
    while SIMULATION["running"] and not SIMULATION["stop"]:
        ev = _generate_sim_event(n)
        SIMULATION["events"].insert(0, ev)
        SIMULATION["events"] = SIMULATION["events"][:200]
        SIMULATION["generated"] += 1
        n += 1
        try:
            event = {k: (v.item() if hasattr(v, "item") else v)
                     for k, v in ev.items()}
            if not memory.event_exists(str(event.get("event_id", ""))):
                memory.store_event(event)
                memory.conn.commit()
        except Exception:
            pass
        threading.Event().wait(2)


def register_sim(router):
    @router.post("/api/simulation/start")
    async def sim_start():
        if SIMULATION["running"]:
            return {"status": "already_running"}
        SIMULATION["running"] = True
        SIMULATION["stop"] = False
        t = threading.Thread(target=_sim_loop, daemon=True)
        SIMULATION["thread"] = t
        t.start()
        return {"status": "started"}

    @router.post("/api/simulation/stop")
    async def sim_stop():
        SIMULATION["running"] = False
        SIMULATION["stop"] = True
        return {"status": "stopped", "generated": SIMULATION["generated"]}

    @router.get("/api/simulation/status")
    async def sim_status():
        return {"running": SIMULATION["running"],
                "generated": SIMULATION["generated"],
                "recent": SIMULATION["events"][:10]}

    @router.post("/api/simulation/event")
    async def sim_inject(event: SimEvent):
        ev = {"event_id": f"SIM-{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}",
              "timestamp": datetime.utcnow().isoformat(),
              "source_ip": event.source_ip, "dest_ip": "10.0.0.1",
              "event_type": "auth", "category": event.category,
              "threat_category": event.threat_category, "label": event.label,
              "bytes_in": 200, "bytes_out": event.bytes_out, "duration": 2.0,
              "failed_attempts": event.failed_attempts,
              "login_hour": event.login_hour, "day_of_week": 2,
              "port": event.port, "protocol": "tcp", "user": "admin"}
        event_dict = {k: (v.item() if hasattr(v, "item") else v)
                      for k, v in ev.items()}
        if not memory.event_exists(str(event_dict.get("event_id", ""))):
            memory.store_event(event_dict)
            memory.conn.commit()
        SIMULATION["events"].insert(0, ev)
        SIMULATION["events"] = SIMULATION["events"][:200]
        SIMULATION["generated"] += 1
        return {"inserted": 1, "event": ev}
