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
