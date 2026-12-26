"""Lightweight LAN Collector API for multi-device real-time telemetry ingestion."""

from __future__ import annotations

import os
from datetime import datetime, timezone

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from src.db import get_connection, ingest_device_batch, list_devices

AGENT_TOKEN = os.environ.get("APT_AGENT_TOKEN", "").strip()


async def health(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "APT-Sentinel Multi-Device Collector"})


async def get_devices(_request: Request) -> JSONResponse:
    conn = get_connection()
    return JSONResponse({"devices": list_devices(conn)})


async def ingest(request: Request) -> JSONResponse:
    if AGENT_TOKEN:
        provided = request.headers.get("X-Agent-Token", "").strip()
        if provided != AGENT_TOKEN:
            return JSONResponse({"error": "Unauthorized agent token"}, status_code=401)

    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON payload"}, status_code=400)

    device_id = str(payload.get("device_id") or payload.get("hostname") or "").strip()
    hostname = str(payload.get("hostname") or device_id).strip()
    if not device_id:
        return JSONResponse({"error": "Missing device_id or hostname"}, status_code=400)

    os_info = str(payload.get("os_info") or "")
    lan_ip = str(payload.get("lan_ip") or (request.client.host if request.client else ""))
    events = payload.get("events") or []
    if not isinstance(events, list):
        return JSONResponse({"error": "events must be a list"}, status_code=400)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_connection()
    inserted = ingest_device_batch(
        conn=conn,
        device_id=device_id,
        hostname=hostname,
        os_info=os_info,
        lan_ip=lan_ip,
        last_seen=now,
        events=events,
    )
    return JSONResponse({"status": "ingested", "device_id": device_id, "events_stored": inserted, "timestamp": now})


app = Starlette(
    routes=[
        Route("/api/v1/health", health, methods=["GET"]),
        Route("/api/v1/devices", get_devices, methods=["GET"]),
        Route("/api/v1/ingest", ingest, methods=["POST"]),
    ]
)

if __name__ == "__main__":
    port = int(os.environ.get("APT_COLLECTOR_PORT", "8503"))
    uvicorn.run(app, host="0.0.0.0", port=port)  # nosec B104
