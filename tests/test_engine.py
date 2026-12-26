"""Unit tests for SQLite CTI store, telemetry parsing, and APT behavioural engine."""

from __future__ import annotations

import json
import sqlite3

import pandas as pd

from src.alerts import build_alert_payload, send_webhook_alert
from src.db import (
    get_analysis_history,
    ingest_device_batch,
    init_schema,
    list_devices,
    load_device_events,
    load_ioc_lookup,
    log_analysis_run,
    upsert_iocs,
    upsert_mitre_data,
)
from src.rules import load_detection_rules
from src.engine import (
    analyze_telemetry,
    export_attack_navigator_layer,
    export_executive_report_html,
    export_stix21_bundle,
    score_to_severity,
    search_local_cti,
)
from src.telemetry import parse_uploaded_bytes


def _make_memory_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_schema(conn)
    return conn


def test_ioc_cidr_and_ttp_correlation():
    conn = _make_memory_db()
    upsert_iocs(
        conn,
        [
            ("198.51.100.42", "ip", "Feodo Tracker", 95, "C2", "2026-12-25T00:00:00Z"),
            ("203.0.113.0/24", "cidr", "Spamhaus DROP", 90, "drop", "2026-12-25T00:00:00Z"),
            ("evil-phish.example", "domain", "OpenPhish", 85, "phishing", "2026-12-25T00:00:00Z"),
        ],
    )
    upsert_mitre_data(
        conn,
        [("T1059.001", "PowerShell", "Execution", "PowerShell execution")],
        [("G0016", "APT29", "Cozy Bear", json.dumps(["T1059.001", "T1003.001", "T1021.006"]), "APT29 group")],
    )

    ioc_lookup = load_ioc_lookup(conn)
    groups = [
        {
            "group_id": "G0016",
            "name": "APT29",
            "aliases": "Cozy Bear",
            "techniques": ["T1059.001", "T1003.001", "T1021.006"],
            "description": "APT29",
        }
    ]

    df = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-25T10:00:00Z",
                "host": "WS-01",
                "user": "alice",
                "process": "powershell.exe",
                "command_line": "powershell.exe -enc SQBFAFgA -w hidden",
                "src_ip": "10.0.0.5",
                "dst_ip": "198.51.100.42",
                "dst_port": "443",
                "domain": "",
                "event_id": "1",
                "source": "test",
            },
            {
                "timestamp": "2026-12-25T10:05:00Z",
                "host": "WS-01",
                "user": "alice",
                "process": "procdump.exe",
                "command_line": "procdump.exe -ma lsass.exe lsass.dmp",
                "src_ip": "10.0.0.5",
                "dst_ip": "203.0.113.77",
                "dst_port": "8443",
                "domain": "evil-phish.example",
                "event_id": "10",
                "source": "test",
            },
            {
                "timestamp": "2026-12-25T10:10:00Z",
                "host": "WS-02",
                "user": "bob",
                "process": "notepad.exe",
                "command_line": "notepad.exe notes.txt",
                "src_ip": "10.0.0.6",
                "dst_ip": "",
                "dst_port": "",
                "domain": "",
                "event_id": "1",
                "source": "test",
            },
        ]
    )

    res = analyze_telemetry(df, ioc_lookup, groups)
    assert len(res["ioc_hits"]) == 3  # exact IP + CIDR IP + domain
    assert "T1059.001" in res["techniques_observed"]
    assert "T1003.001" in res["techniques_observed"]
    assert res["graph"].number_of_nodes() >= 4
    assert not res["group_matches"].empty
    assert res["group_matches"].iloc[0]["group_name"] == "APT29"
    assert res["apt_score"] >= 50.0

    stix_str = export_stix21_bundle(res, "unit-test")
    bundle = json.loads(stix_str)
    assert bundle["type"] == "bundle"
    types = {o["type"] for o in bundle["objects"]}
    assert {"attack-pattern", "indicator", "report"}.issubset(types)


def test_parse_jsonl_and_zeek_logs():
    jsonl = (
        '{"@timestamp":"2026-12-25T00:00:00Z","Hostname":"DC01","Image":"cmd.exe","CommandLine":"whoami"}\n'
        '{"@timestamp":"2026-12-25T00:01:00Z","Hostname":"DC01","Image":"wmic.exe","CommandLine":"wmic process call create"}\n'
    ).encode("utf-8")
    df = parse_uploaded_bytes("sysmon.jsonl", jsonl)
    assert len(df) == 2
    assert df.iloc[0]["host"] == "DC01"

    zeek = (
        "#separator \\x09\n"
        "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\n"
        "1700000000.0\t10.0.0.5\t198.51.100.42\t443\n"
    ).encode("utf-8")
    zdf = parse_uploaded_bytes("conn.log", zeek)
    assert len(zdf) == 1
    assert zdf.iloc[0]["dst_ip"] == "198.51.100.42"


def test_severity_history_and_html_report():
    assert score_to_severity(80) == "CRITICAL"
    assert score_to_severity(55) == "HIGH"
    assert score_to_severity(30) == "MEDIUM"
    assert score_to_severity(10) == "LOW"

    conn = _make_memory_db()
    log_analysis_run(conn, "2026-12-26T00:00:00Z", "APT29-Test", 100, 78.5, "CRITICAL", 2, 4, "APT29", "Execution")
    hist = get_analysis_history(conn)
    assert len(hist) == 1
    assert hist[0]["severity"] == "CRITICAL"

    html = export_executive_report_html(
        {
            "apt_score": 78.5,
            "severity": "CRITICAL",
            "tactics_observed": ["Execution", "Credential Access"],
            "techniques_observed": ["T1059.001", "T1003.001"],
            "group_matches": pd.DataFrame([{"group_id": "G0016", "group_name": "APT29", "similarity_score": 85.0}]),
            "ioc_hits": pd.DataFrame(),
            "ttp_hits": pd.DataFrame(),
        },
        source_name="APT29-Test",
    )
    assert "APT Incident Report" in html
    assert "CRITICAL" in html
    assert "APT29" in html

    nav = json.loads(
        export_attack_navigator_layer(
            {
                "apt_score": 78.5,
                "severity": "CRITICAL",
                "ttp_hits": pd.DataFrame([{"tech_id": "T1059.001"}, {"tech_id": "T1003.001"}]),
            },
            source_name="APT29-Test",
        )
    )
    assert nav["domain"] == "enterprise-attack"
    assert len(nav["techniques"]) == 2

    hunt = search_local_cti("198.51.100.42", {"ips": {"198.51.100.42": ["Feodo Tracker"]}, "domains": {}, "urls": {}, "cidrs": []})
    assert hunt["matched"] is True
    assert hunt["hits"][0]["source"] == "Feodo Tracker"


def test_multi_device_ingestion_and_correlation():
    conn = _make_memory_db()
    upsert_iocs(conn, [("198.51.100.99", "ip", "Feodo Tracker", 95, "C2", "2026-12-26T00:00:00Z")])

    ingest_device_batch(
        conn, "dev-a", "LAPTOP-A", "Windows 11", "10.0.0.11", "2026-12-26T10:00:00Z",
        [{"timestamp": "2026-12-26T10:00:00Z", "host": "LAPTOP-A", "user": "alice", "process": "powershell.exe", "command_line": "powershell -enc AAA -w hidden", "dst_ip": "198.51.100.99"}],
    )
    ingest_device_batch(
        conn, "dev-b", "LAPTOP-B", "Windows 11", "10.0.0.12", "2026-12-26T10:01:00Z",
        [{"timestamp": "2026-12-26T10:01:00Z", "host": "LAPTOP-B", "user": "bob", "process": "mstsc.exe", "command_line": "mstsc /v:10.0.0.11", "dst_ip": "198.51.100.99"}],
    )

    devs = list_devices(conn)
    assert len(devs) == 2
    events = load_device_events(conn)
    assert len(events) == 2

    res = analyze_telemetry(pd.DataFrame(events), load_ioc_lookup(conn), [])
    assert len(res["ioc_hits"]) == 2
    assert not res["clusters"].empty
    # Both laptops hit the same C2 IP 198.51.100.99 -> correlated into 1 shared incident cluster!
    assert len(res["clusters"]) == 1


def test_rules_pack_and_alert_payload():
    rules = load_detection_rules()
    assert len(rules) >= 16
    assert any(r["rule_id"] == "APT-001" for r in rules)

    payload = build_alert_payload(
        {
            "apt_score": 82.0,
            "severity": "CRITICAL",
            "tactics_observed": ["Execution"],
            "techniques_observed": ["T1059.001"],
            "group_matches": pd.DataFrame(),
        },
        source_name="OTRF-APT29",
    )
    assert payload["severity"] == "CRITICAL"
    assert "T1059.001" in payload["text"]
    bad = send_webhook_alert("not-a-url", {"apt_score": 10}, "test")
    assert bad["ok"] is False
