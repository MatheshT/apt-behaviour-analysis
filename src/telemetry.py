"""Real telemetry loaders: OTRF APT29 Day 1 dataset, real log uploaders, and read-only PC scanner."""

from __future__ import annotations

import csv
import io
import json
import shutil
import socket
import subprocess  # nosec B404
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import psutil
import requests

CACHE_DIR = Path(__file__).resolve().parent.parent / "data" / "telemetry"

# Official OTRF Security-Datasets APT29 Day 1 Windows host telemetry (Sysmon / Security / PowerShell)
OTRF_APT29_DAY1_URL = (
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
    "datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip"
)
OTRF_APT29_EVAL_DAY1_URL = (
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
    "datasets/compound/apt29/day1/apt29_evals_day1_manual.zip"
)

UNIFIED_COLUMNS = [
    "timestamp",
    "host",
    "user",
    "process",
    "command_line",
    "src_ip",
    "dst_ip",
    "dst_port",
    "domain",
    "event_id",
    "source",
]


def _pick(rec: dict[str, Any], *keys: str, default: str = "") -> str:
    for k in keys:
        val = rec.get(k)
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    return default


def normalize_json_records(records: list[dict[str, Any]], source_label: str = "uploaded-json") -> pd.DataFrame:
    """Normalize Sysmon / Windows Event / OTRF Mordor / Zeek JSON records into a unified schema."""
    rows = []
    for r in records:
        rows.append({
            "timestamp": _pick(r, "@timestamp", "UtcTime", "TimeCreated", "ts", "timestamp", default=datetime.now(timezone.utc).isoformat()),
            "host": _pick(r, "Hostname", "Computer", "host", "WorkstationName", default="unknown-host"),
            "user": _pick(r, "SubjectUserName", "TargetUserName", "User", "user", default=""),
            "process": _pick(r, "Image", "NewProcessName", "ProcessName", "process", "SourceImage", default=""),
            "command_line": _pick(r, "CommandLine", "ParentCommandLine", "ScriptBlockText", "command_line", "Payload", default=""),
            "src_ip": _pick(r, "SourceIp", "IpAddress", "id.orig_h", "src_ip", default=""),
            "dst_ip": _pick(r, "DestinationIp", "id.resp_h", "dst_ip", default=""),
            "dst_port": _pick(r, "DestinationPort", "id.resp_p", "dst_port", default=""),
            "domain": _pick(r, "QueryName", "DestinationHostname", "query", "host_header", "domain", default=""),
            "event_id": _pick(r, "EventID", "event_id", "Channel", default=""),
            "source": source_label,
        })
    df = pd.DataFrame(rows, columns=UNIFIED_COLUMNS)
    return df


def parse_uploaded_bytes(filename: str, raw_bytes: bytes, max_rows: int = 15000) -> pd.DataFrame:
    """Parse real uploaded JSON, JSONL, ZIP-of-JSON, Zeek TSV, or CSV telemetry."""
    lower = filename.lower()

    if lower.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for name in zf.namelist():
                if name.endswith(".json") or name.endswith(".jsonl") or name.endswith(".log"):
                    return parse_uploaded_bytes(name, zf.read(name), max_rows=max_rows)
        raise ValueError("ZIP archive does not contain a .json, .jsonl, or .log file.")

    text = raw_bytes.decode("utf-8", errors="ignore")

    if lower.endswith(".csv"):
        df = pd.read_csv(io.StringIO(text), nrows=max_rows)
        records = df.fillna("").to_dict(orient="records")
        return normalize_json_records(records, source_label=filename)

    # Zeek TSV log (#fields ...)
    if "#separator" in text[:400] or "#fields" in text[:1000]:
        fields: list[str] = []
        records = []
        for line in text.splitlines():
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#") or not line.strip():
                continue
            elif fields:
                parts = line.split("\t")
                records.append(dict(zip(fields, parts)))
                if len(records) >= max_rows:
                    break
        return normalize_json_records(records, source_label=f"zeek:{filename}")

    # JSON array or JSON Lines (OTRF Mordor / Sysmon)
    stripped = text.lstrip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        return normalize_json_records(data[:max_rows], source_label=filename)

    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
        if len(records) >= max_rows:
            break
    if not records:
        raise ValueError(f"Could not parse telemetry records from {filename}.")
    return normalize_json_records(records, source_label=filename)


def load_otrf_apt29_day1(max_rows: int = 8000) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Download (and cache locally) real OTRF Security-Datasets APT29 Day 1 telemetry."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_zip = CACHE_DIR / "apt29_evals_day1_manual.zip"
    used_url = OTRF_APT29_EVAL_DAY1_URL

    if not cache_zip.exists():
        resp = requests.get(OTRF_APT29_EVAL_DAY1_URL, timeout=60)
        if not resp.ok:
            used_url = OTRF_APT29_DAY1_URL
            resp = requests.get(OTRF_APT29_DAY1_URL, timeout=60)
            resp.raise_for_status()
            cache_zip = CACHE_DIR / "empire_mimikatz_logonpasswords.zip"
        cache_zip.write_bytes(resp.content)

    raw_bytes = cache_zip.read_bytes()
    df = parse_uploaded_bytes(cache_zip.name, raw_bytes, max_rows=max_rows)
    meta = {
        "dataset": "OTRF Security-Datasets (APT29 Day 1)",
        "url": used_url,
        "cached_file": str(cache_zip),
        "rows_loaded": len(df),
    }
    return df, meta


def scan_live_pc_readonly(include_event_logs: bool = True, max_events: int = 80) -> pd.DataFrame:
    """Read-only inspection of current Windows/OS processes, active sockets, and recent Event Logs."""
    hostname = socket.gethostname()
    now = datetime.now(timezone.utc).isoformat()
    records: list[dict[str, Any]] = []

    # 1. Active network connections + owning process (read-only)
    proc_cache: dict[int, tuple[str, str, str]] = {}
    for p in psutil.process_iter(["pid", "name", "username", "cmdline"]):
        try:
            cmd = " ".join(p.info.get("cmdline") or [])
            proc_cache[p.info["pid"]] = (
                p.info.get("name") or "",
                p.info.get("username") or "",
                cmd[:300],
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        conns = []

    for c in conns:
        if not c.raddr:
            continue
        pname, uname, cmd = proc_cache.get(c.pid or -1, ("", "", ""))
        records.append({
            "timestamp": now,
            "host": hostname,
            "user": uname,
            "process": pname,
            "command_line": cmd,
            "src_ip": c.laddr.ip if c.laddr else "",
            "dst_ip": c.raddr.ip,
            "dst_port": str(c.raddr.port),
            "domain": "",
            "event_id": f"NET:{c.status}",
            "source": "live-pc:netstat",
        })

    # 2. Running processes with command lines (read-only)
    for pid, (pname, uname, cmd) in list(proc_cache.items())[:150]:
        if not cmd:
            continue
        records.append({
            "timestamp": now,
            "host": hostname,
            "user": uname,
            "process": pname,
            "command_line": cmd,
            "src_ip": "",
            "dst_ip": "",
            "dst_port": "",
            "domain": "",
            "event_id": f"PROC:{pid}",
            "source": "live-pc:process",
        })

    # 3. Recent Windows PowerShell / Security Event Logs (read-only via PowerShell Get-WinEvent)
    if include_event_logs:
        ps_exe = shutil.which("powershell")
        if ps_exe:
            safe_max = max(1, min(int(max_events), 500))
            ps_script = (
                f"Get-WinEvent -LogName 'Windows PowerShell','System' -MaxEvents {safe_max} -ErrorAction SilentlyContinue | "
                "Select-Object @{N='TimeCreated';E={$_.TimeCreated.ToString('o')}}, Id, ProviderName, "
                "@{N='Message';E={($_.Message -replace '\\s+',' ').Substring(0,[Math]::Min(280,$_.Message.Length))}} | "
                "ConvertTo-Json -Compress"
            )
            try:
                res = subprocess.run(  # nosec B603
                    [ps_exe, "-NoProfile", "-Command", ps_script],
                    capture_output=True,
                    text=True,
                    timeout=12,
                )
                if res.returncode == 0 and res.stdout.strip():
                    parsed = json.loads(res.stdout)
                    if isinstance(parsed, dict):
                        parsed = [parsed]
                    for ev in parsed:
                        records.append({
                            "timestamp": str(ev.get("TimeCreated") or now),
                            "host": hostname,
                            "user": "",
                            "process": str(ev.get("ProviderName") or ""),
                            "command_line": str(ev.get("Message") or ""),
                            "src_ip": "",
                            "dst_ip": "",
                            "dst_port": "",
                            "domain": "",
                            "event_id": str(ev.get("Id") or ""),
                            "source": "live-pc:winevent",
                        })
            except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
                records.append({
                    "timestamp": now,
                    "host": hostname,
                    "user": "",
                    "process": "winevent-reader",
                    "command_line": "Windows Event Log query unavailable or timed out",
                    "src_ip": "",
                    "dst_ip": "",
                    "dst_port": "",
                    "domain": "",
                    "event_id": "INFO",
                    "source": "live-pc:winevent",
                })

    return pd.DataFrame(records, columns=UNIFIED_COLUMNS)
