from __future__ import annotations

from fastapi import APIRouter

from backend.api import routes_events, routes_incidents, routes_actions, routes_sim

router = APIRouter()


@router.get("/")
async def health():
    return {"status": "ok", "service": "IntelliShield"}


routes_events.register_events(router)
routes_incidents.register_incidents(router)
routes_actions.register_actions(router)
routes_sim.register_sim(router)
