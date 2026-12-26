"""Lightweight read-only endpoint agent that sends live device telemetry to the central collector."""

from __future__ import annotations

import argparse
import platform
import socket
import time
import uuid

import requests

from src.telemetry import scan_live_pc_readonly


def _get_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def send_once(server_url: str, token: str = "", include_event_logs: bool = True) -> dict:
    hostname = socket.gethostname()
    device_id = f"{hostname}-{uuid.getnode():x}"
    os_info = f"{platform.system()} {platform.release()}"
    lan_ip = _get_lan_ip()

    df = scan_live_pc_readonly(include_event_logs=include_event_logs)
    events = df.fillna("").to_dict(orient="records")

    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Agent-Token"] = token

    resp = requests.post(
        f"{server_url.rstrip('/')}/api/v1/ingest",
        json={
            "device_id": device_id,
            "hostname": hostname,
            "os_info": os_info,
            "lan_ip": lan_ip,
            "events": events,
        },
        headers=headers,
        timeout=20,
    )
    resp.raise_for_status()
    return resp.json()


def main() -> None:
    parser = argparse.ArgumentParser(description="APT-Sentinel Read-Only Endpoint Telemetry Agent")
    parser.add_argument("--server", default="http://127.0.0.1:8503", help="Central collector URL (e.g. http://192.168.1.10:8503)")
    parser.add_argument("--token", default="", help="Optional X-Agent-Token if enabled on server")
    parser.add_argument("--interval", type=int, default=30, help="Seconds between telemetry pushes")
    parser.add_argument("--once", action="store_true", help="Send one telemetry batch and exit")
    parser.add_argument("--no-winevent", action="store_true", help="Skip Windows Event Log query")
    args = parser.parse_args()

    while True:
        try:
            res = send_once(args.server, token=args.token, include_event_logs=not args.no_winevent)
            print(f"[OK] Sent {res.get('events_stored')} events as {res.get('device_id')} @ {res.get('timestamp')}")
        except Exception as exc:
            print(f"[ERR] Failed to reach {args.server}: {exc}")
        if args.once:
            break
        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    main()
