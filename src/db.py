"""SQLite persistence layer for live CTI feeds, MITRE ATT&CK data, and sync logs."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cti.db"


def get_connection(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection and ensure schema exists."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    init_schema(conn)
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Create tables for IOCs, CVEs, MITRE techniques, APT groups, and feed sync logs."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS iocs (
            indicator TEXT NOT NULL,
            ioc_type TEXT NOT NULL,
            source TEXT NOT NULL,
            confidence INTEGER DEFAULT 80,
            tags TEXT DEFAULT '',
            last_seen TEXT NOT NULL,
            PRIMARY KEY (indicator, ioc_type, source)
        );
        CREATE INDEX IF NOT EXISTS idx_iocs_indicator ON iocs(indicator);
        CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(ioc_type);

        CREATE TABLE IF NOT EXISTS kevs (
            cve_id TEXT PRIMARY KEY,
            vendor TEXT,
            product TEXT,
            vulnerability_name TEXT,
            date_added TEXT,
            due_date TEXT,
            known_ransomware TEXT
        );

        CREATE TABLE IF NOT EXISTS mitre_techniques (
            tech_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            tactics TEXT NOT NULL,
            description TEXT
        );

        CREATE TABLE IF NOT EXISTS mitre_groups (
            group_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            aliases TEXT,
            techniques_json TEXT NOT NULL,
            description TEXT
        );

        CREATE TABLE IF NOT EXISTS feed_sync_log (
            feed_name TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            http_status INTEGER NOT NULL,
            record_count INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            synced_at TEXT NOT NULL,
            error TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS analysis_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_at TEXT NOT NULL,
            source_name TEXT NOT NULL,
            events_analyzed INTEGER NOT NULL,
            apt_score REAL NOT NULL,
            severity TEXT NOT NULL,
            ioc_hits_count INTEGER NOT NULL,
            ttp_count INTEGER NOT NULL,
            top_group TEXT DEFAULT '',
            tactics_csv TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            os_info TEXT DEFAULT '',
            lan_ip TEXT DEFAULT '',
            last_seen TEXT NOT NULL,
            total_events INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS device_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            host TEXT NOT NULL,
            user TEXT DEFAULT '',
            process TEXT DEFAULT '',
            command_line TEXT DEFAULT '',
            src_ip TEXT DEFAULT '',
            dst_ip TEXT DEFAULT '',
            dst_port TEXT DEFAULT '',
            domain TEXT DEFAULT '',
            event_id TEXT DEFAULT '',
            source TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_dev_events_device ON device_events(device_id);
        """
    )
    conn.commit()


def upsert_iocs(conn: sqlite3.Connection, rows: list[tuple[str, str, str, int, str, str]]) -> int:
    """Insert or replace IOC rows: (indicator, ioc_type, source, confidence, tags, last_seen)."""
    if not rows:
        return 0
    conn.executemany(
        """
        INSERT OR REPLACE INTO iocs (indicator, ioc_type, source, confidence, tags, last_seen)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()
    return len(rows)


def upsert_kevs(conn: sqlite3.Connection, rows: list[tuple[str, str, str, str, str, str, str]]) -> int:
    """Insert or replace CISA KEV rows."""
    if not rows:
        return 0
    conn.executemany(
        """
        INSERT OR REPLACE INTO kevs
        (cve_id, vendor, product, vulnerability_name, date_added, due_date, known_ransomware)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()
    return len(rows)


def upsert_mitre_data(
    conn: sqlite3.Connection,
    techniques: list[tuple[str, str, str, str]],
    groups: list[tuple[str, str, str, str, str]],
) -> tuple[int, int]:
    """Store MITRE ATT&CK techniques and APT intrusion-set groups."""
    if techniques:
        conn.executemany(
            """
            INSERT OR REPLACE INTO mitre_techniques (tech_id, name, tactics, description)
            VALUES (?, ?, ?, ?)
            """,
            techniques,
        )
    if groups:
        conn.executemany(
            """
            INSERT OR REPLACE INTO mitre_groups (group_id, name, aliases, techniques_json, description)
            VALUES (?, ?, ?, ?, ?)
            """,
            groups,
        )
    conn.commit()
    return len(techniques), len(groups)


def log_feed_sync(
    conn: sqlite3.Connection,
    feed_name: str,
    url: str,
    http_status: int,
    record_count: int,
    sha256: str,
    synced_at: str,
    error: str = "",
) -> None:
    """Record live feed sync metadata (real timestamp, HTTP status, count, SHA-256)."""
    conn.execute(
        """
        INSERT OR REPLACE INTO feed_sync_log
        (feed_name, url, http_status, record_count, sha256, synced_at, error)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (feed_name, url, http_status, record_count, sha256, synced_at, error),
    )
    conn.commit()


def load_ioc_lookup(conn: sqlite3.Connection) -> dict[str, Any]:
    """Load exact IOC sets and CIDR networks into memory for fast matching."""
    ips: dict[str, list[str]] = {}
    domains: dict[str, list[str]] = {}
    urls: dict[str, list[str]] = {}
    cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []

    for row in conn.execute("SELECT indicator, ioc_type, source FROM iocs"):
        ind = row["indicator"].strip()
        itype = row["ioc_type"]
        src = row["source"]
        if itype == "ip":
            ips.setdefault(ind, []).append(src)
        elif itype == "domain":
            domains.setdefault(ind.lower(), []).append(src)
        elif itype == "url":
            urls.setdefault(ind, []).append(src)
        elif itype == "cidr":
            try:
                cidrs.append((ipaddress.ip_network(ind, strict=False), src))
            except ValueError:
                continue

    return {"ips": ips, "domains": domains, "urls": urls, "cidrs": cidrs}


def load_mitre_groups(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all stored MITRE ATT&CK groups with parsed technique lists."""
    groups = []
    for row in conn.execute("SELECT group_id, name, aliases, techniques_json, description FROM mitre_groups"):
        groups.append(
            {
                "group_id": row["group_id"],
                "name": row["name"],
                "aliases": row["aliases"] or "",
                "techniques": json.loads(row["techniques_json"]),
                "description": row["description"] or "",
            }
        )
    return groups


def load_mitre_techniques(conn: sqlite3.Connection) -> dict[str, dict[str, str]]:
    """Return mapping of tech_id -> {name, tactics, description}."""
    out: dict[str, dict[str, str]] = {}
    for row in conn.execute("SELECT tech_id, name, tactics, description FROM mitre_techniques"):
        out[row["tech_id"]] = {
            "name": row["name"],
            "tactics": row["tactics"],
            "description": row["description"] or "",
        }
    return out


def get_sync_summary(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all feed sync log records."""
    return [dict(r) for r in conn.execute("SELECT * FROM feed_sync_log ORDER BY synced_at DESC")]


def get_db_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Return live row counts from SQLite."""
    return {
        "iocs": conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0],
        "kevs": conn.execute("SELECT COUNT(*) FROM kevs").fetchone()[0],
        "techniques": conn.execute("SELECT COUNT(*) FROM mitre_techniques").fetchone()[0],
        "groups": conn.execute("SELECT COUNT(*) FROM mitre_groups").fetchone()[0],
        "feeds_synced": conn.execute("SELECT COUNT(*) FROM feed_sync_log WHERE http_status = 200").fetchone()[0],
        "analysis_runs": conn.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()[0],
    }


def log_analysis_run(
    conn: sqlite3.Connection,
    run_at: str,
    source_name: str,
    events_analyzed: int,
    apt_score: float,
    severity: str,
    ioc_hits_count: int,
    ttp_count: int,
    top_group: str = "",
    tactics_csv: str = "",
) -> None:
    """Persist each real telemetry analysis run for SOC incident history."""
    conn.execute(
        """
        INSERT INTO analysis_runs
        (run_at, source_name, events_analyzed, apt_score, severity, ioc_hits_count, ttp_count, top_group, tactics_csv)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (run_at, source_name, events_analyzed, apt_score, severity, ioc_hits_count, ttp_count, top_group, tactics_csv),
    )
    conn.commit()


def get_analysis_history(conn: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent analysis runs ordered newest-first."""
    return [dict(r) for r in conn.execute("SELECT * FROM analysis_runs ORDER BY id DESC LIMIT ?", (limit,))]


def ingest_device_batch(
    conn: sqlite3.Connection,
    device_id: str,
    hostname: str,
    os_info: str,
    lan_ip: str,
    last_seen: str,
    events: list[dict[str, Any]],
) -> int:
    """Register/update an endpoint device and store its real telemetry events."""
    existing = conn.execute("SELECT total_events FROM devices WHERE device_id = ?", (device_id,)).fetchone()
    prev_total = int(existing["total_events"]) if existing else 0
    conn.execute(
        """
        INSERT OR REPLACE INTO devices (device_id, hostname, os_info, lan_ip, last_seen, total_events)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (device_id, hostname, os_info, lan_ip, last_seen, prev_total + len(events)),
    )
    if events:
        rows = [
            (
                device_id,
                str(e.get("timestamp", last_seen)),
                str(e.get("host", hostname)),
                str(e.get("user", "")),
                str(e.get("process", "")),
                str(e.get("command_line", "")),
                str(e.get("src_ip", "")),
                str(e.get("dst_ip", "")),
                str(e.get("dst_port", "")),
                str(e.get("domain", "")),
                str(e.get("event_id", "")),
                str(e.get("source", f"agent:{hostname}")),
            )
            for e in events
        ]
        conn.executemany(
            """
            INSERT INTO device_events
            (device_id, timestamp, host, user, process, command_line, src_ip, dst_ip, dst_port, domain, event_id, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    conn.commit()
    return len(events)


def list_devices(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all connected endpoint devices."""
    return [dict(r) for r in conn.execute("SELECT * FROM devices ORDER BY last_seen DESC")]


def load_device_events(conn: sqlite3.Connection, device_id: str | None = None, limit: int = 5000) -> list[dict[str, Any]]:
    """Load real telemetry events from connected devices (all or one specific device)."""
    if device_id:
        rows = conn.execute(
            "SELECT timestamp, host, user, process, command_line, src_ip, dst_ip, dst_port, domain, event_id, source "
            "FROM device_events WHERE device_id = ? ORDER BY id DESC LIMIT ?",
            (device_id, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT timestamp, host, user, process, command_line, src_ip, dst_ip, dst_port, domain, event_id, source "
            "FROM device_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
