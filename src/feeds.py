"""Live open-source CTI feed ingestion (no API key required) + optional API lookups."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from src.db import log_feed_sync, upsert_iocs, upsert_kevs, upsert_mitre_data

USER_AGENT = "Team8-APT-CTI-Platform/1.0 (+https://github.com/jeevicyber28/apt-behaviour-analysis)"

FREE_FEEDS: dict[str, dict[str, str]] = {
    "MITRE ATT&CK Enterprise (STIX 2.1)": {
        "url": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
        "kind": "mitre_stix",
    },
    "Abuse.ch Feodo Tracker (Botnet C2 IPs)": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "kind": "feodo_csv",
    },
    "Abuse.ch SSLBL (Malicious SSL IPs)": {
        "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        "kind": "sslbl_csv",
    },
    "Emerging Threats Compromised IPs": {
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "kind": "ip_list",
    },
    "OpenPhish (Live Phishing URLs)": {
        "url": "https://openphish.com/feed.txt",
        "kind": "url_list",
    },
    "Spamhaus DROP (Hijacked CIDR Blocks)": {
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "kind": "cidr_list",
    },
    "IPsum Threat Feed (Level >= 3 IPs)": {
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        "kind": "ip_list",
    },
    "CISA KEV (Known Exploited CVEs)": {
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "kind": "cisa_kev",
    },
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_mitre_stix(raw_bytes: bytes) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str, str, str]]]:
    """Parse MITRE ATT&CK Enterprise STIX 2.1 bundle into techniques and intrusion-set groups."""
    bundle = json.loads(raw_bytes.decode("utf-8"))
    objects = bundle.get("objects", [])

    stix_id_to_tech: dict[str, str] = {}
    techniques: list[tuple[str, str, str, str]] = []
    groups_raw: dict[str, dict[str, Any]] = {}
    group_techs: dict[str, set[str]] = {}

    for obj in objects:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        otype = obj.get("type")
        if otype == "attack-pattern":
            ext_refs = obj.get("external_references", [])
            tech_id = next((r.get("external_id") for r in ext_refs if r.get("source_name") == "mitre-attack"), None)
            if not tech_id:
                continue
            phases = [p.get("phase_name", "") for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
            stix_id_to_tech[obj["id"]] = tech_id
            techniques.append((
                tech_id,
                obj.get("name", tech_id),
                ", ".join(phases),
                (obj.get("description") or "")[:600],
            ))
        elif otype == "intrusion-set":
            ext_refs = obj.get("external_references", [])
            gid = next((r.get("external_id") for r in ext_refs if r.get("source_name") == "mitre-attack"), obj["id"])
            groups_raw[obj["id"]] = {
                "group_id": gid,
                "name": obj.get("name", gid),
                "aliases": ", ".join(obj.get("aliases", [])),
                "description": (obj.get("description") or "")[:500],
            }

    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "uses":
            src_ref = obj.get("source_ref", "")
            tgt_ref = obj.get("target_ref", "")
            if src_ref in groups_raw and tgt_ref in stix_id_to_tech:
                group_techs.setdefault(src_ref, set()).add(stix_id_to_tech[tgt_ref])

    groups: list[tuple[str, str, str, str, str]] = []
    for stix_gid, info in groups_raw.items():
        techs = sorted(group_techs.get(stix_gid, set()))
        if not techs:
            continue
        groups.append((
            info["group_id"],
            info["name"],
            info["aliases"],
            json.dumps(techs),
            info["description"],
        ))

    return techniques, groups


def sync_single_feed(conn: sqlite3.Connection, feed_name: str, timeout: int = 35) -> dict[str, Any]:
    """Fetch one live OSINT feed, verify SHA-256, store in SQLite, and log sync metadata."""
    meta = FREE_FEEDS[feed_name]
    url = meta["url"]
    kind = meta["kind"]
    now = _utc_now()

    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=timeout)
        status = resp.status_code
        raw = resp.content
        sha256 = hashlib.sha256(raw).hexdigest()
        resp.raise_for_status()

        count = 0
        text = raw.decode("utf-8", errors="ignore")

        if kind == "mitre_stix":
            techniques, groups = _parse_mitre_stix(raw)
            t_cnt, g_cnt = upsert_mitre_data(conn, techniques, groups)
            count = t_cnt + g_cnt

        elif kind == "feodo_csv":
            rows = []
            reader = csv.reader(io.StringIO(text))
            for row in reader:
                if not row or row[0].startswith("#"):
                    continue
                if len(row) >= 2 and row[1].strip():
                    ip = row[1].strip()
                    malware = row[5].strip() if len(row) > 5 else "FeodoC2"
                    rows.append((ip, "ip", feed_name, 95, malware, now))
            count = upsert_iocs(conn, rows)

        elif kind == "sslbl_csv":
            rows = []
            reader = csv.reader(io.StringIO(text))
            for row in reader:
                if not row or row[0].startswith("#"):
                    continue
                if len(row) >= 2 and row[1].strip():
                    ip = row[1].strip()
                    reason = row[2].strip() if len(row) > 2 else "SSLBL"
                    rows.append((ip, "ip", feed_name, 90, reason, now))
            count = upsert_iocs(conn, rows)

        elif kind == "ip_list":
            rows = []
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                ip = line.split()[0]
                rows.append((ip, "ip", feed_name, 85, "malicious-ip", now))
            count = upsert_iocs(conn, rows)

        elif kind == "url_list":
            rows = []
            for line in text.splitlines():
                u = line.strip()
                if not u or u.startswith("#"):
                    continue
                rows.append((u, "url", feed_name, 85, "phishing", now))
                host = urlparse(u).hostname
                if host:
                    rows.append((host.lower(), "domain", feed_name, 80, "phishing-host", now))
            count = upsert_iocs(conn, rows)

        elif kind == "cidr_list":
            rows = []
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith(";"):
                    continue
                cidr = line.split(";")[0].strip()
                if "/" in cidr:
                    rows.append((cidr, "cidr", feed_name, 90, "spamhaus-drop", now))
            count = upsert_iocs(conn, rows)

        elif kind == "cisa_kev":
            payload = json.loads(text)
            vulns = payload.get("vulnerabilities", [])
            kev_rows = [
                (
                    v.get("cveID", ""),
                    v.get("vendorProject", ""),
                    v.get("product", ""),
                    v.get("vulnerabilityName", ""),
                    v.get("dateAdded", ""),
                    v.get("dueDate", ""),
                    v.get("knownRansomwareCampaignUse", ""),
                )
                for v in vulns
                if v.get("cveID")
            ]
            count = upsert_kevs(conn, kev_rows)

        log_feed_sync(conn, feed_name, url, status, count, sha256, now, "")
        return {"feed_name": feed_name, "http_status": status, "record_count": count, "sha256": sha256, "synced_at": now, "error": ""}

    except Exception as exc:
        log_feed_sync(conn, feed_name, url, 0, 0, "", now, str(exc))
        return {"feed_name": feed_name, "http_status": 0, "record_count": 0, "sha256": "", "synced_at": now, "error": str(exc)}


def sync_all_feeds(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Sync all free live OSINT CTI feeds sequentially."""
    return [sync_single_feed(conn, name) for name in FREE_FEEDS]


def lookup_optional_apis(
    indicator: str,
    vt_key: str = "",
    abuseipdb_key: str = "",
    otx_key: str = "",
) -> dict[str, Any]:
    """Query optional API-key threat-intel providers if the user supplies their own keys."""
    results: dict[str, Any] = {}
    if vt_key.strip():
        try:
            r = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}",
                headers={"x-apikey": vt_key.strip()},
                timeout=15,
            )
            results["VirusTotal"] = r.json() if r.ok else {"error": f"HTTP {r.status_code}"}
        except Exception as exc:
            results["VirusTotal"] = {"error": str(exc)}

    if abuseipdb_key.strip():
        try:
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": abuseipdb_key.strip(), "Accept": "application/json"},
                params={"ipAddress": indicator, "maxAgeInDays": 90},
                timeout=15,
            )
            results["AbuseIPDB"] = r.json() if r.ok else {"error": f"HTTP {r.status_code}"}
        except Exception as exc:
            results["AbuseIPDB"] = {"error": str(exc)}

    if otx_key.strip():
        try:
            r = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/IPv4/{indicator}/general",
                headers={"X-OTX-API-KEY": otx_key.strip()},
                timeout=15,
            )
            results["AlienVault OTX"] = r.json() if r.ok else {"error": f"HTTP {r.status_code}"}
        except Exception as exc:
            results["AlienVault OTX"] = {"error": str(exc)}

    return results
