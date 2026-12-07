"""IntelliShield FastAPI application."""

from __future__ import annotations

import os

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.api import routes
from backend.database.db import init_db

app = FastAPI(title="IntelliShield", version="1.0.0",
              description="Autonomous Cybersecurity Threat Detection & Response Agent")


@app.exception_handler(Exception)
async def _unhandled_exc_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"error": "internal_server_error", "message": str(exc)},
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(routes.router)


@app.on_event("startup")
def _startup():
    init_db()


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("INTELLISHIELD_PORT", "8001"))
    uvicorn.run(app, host="0.0.0.0", port=port)
