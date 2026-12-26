"""Behavioural correlation engine: IOC/CIDR matching, MITRE ATT&CK mapping, NetworkX graph, IsolationForest, STIX 2.1."""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from html import escape as html_escape
from typing import Any

import networkx as nx
import pandas as pd
from sklearn.ensemble import IsolationForest

from src.rules import load_detection_rules

# Behavioural TTP rules mapped to MITRE ATT&CK Tactics & Technique IDs
TTP_RULES: list[dict[str, Any]] = [
    {
        "tech_id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "stage": 2,
        "pattern": re.compile(r"(powershell|pwsh).*(-enc|-encodedcommand|-w\s+hidden|iex|invoke-expression|downloadstring|bypass)", re.I),
    },
    {
        "tech_id": "T1059.003",
        "name": "Windows Command Shell",
        "tactic": "Execution",
        "stage": 2,
        "pattern": re.compile(r"(cmd\.exe\s+/c|cmd\s+/c|whoami|ipconfig|net\s+user|nltest)", re.I),
    },
    {
        "tech_id": "T1047",
        "name": "Windows Management Instrumentation",
        "tactic": "Execution",
        "stage": 2,
        "pattern": re.compile(r"(wmic\s+|winmgmt|wmiprvse)", re.I),
    },
    {
        "tech_id": "T1053.005",
        "name": "Scheduled Task",
        "tactic": "Persistence",
        "stage": 3,
        "pattern": re.compile(r"(schtasks\s+/create|register-scheduledtask)", re.I),
    },
    {
        "tech_id": "T1547.001",
        "name": "Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "stage": 3,
        "pattern": re.compile(r"(currentversion\\run|reg\s+add\s+.*\\run)", re.I),
    },
    {
        "tech_id": "T1003.001",
        "name": "LSASS Memory",
        "tactic": "Credential Access",
        "stage": 4,
        "pattern": re.compile(r"(mimikatz|sekurlsa|lsass\.exe|procdump.*lsass|comsvcs\.dll.*minidump)", re.I),
    },
    {
        "tech_id": "T1087",
        "name": "Account Discovery",
        "tactic": "Discovery",
        "stage": 4,
        "pattern": re.compile(r"(net\s+group|get-aduser|get-netuser|dsquery|adfind)", re.I),
    },
    {
        "tech_id": "T1021.001",
        "name": "Remote Desktop Protocol",
        "tactic": "Lateral Movement",
        "stage": 5,
        "pattern": re.compile(r"(mstsc|rdp|port\s*3389)", re.I),
    },
    {
        "tech_id": "T1021.006",
        "name": "Windows Remote Management",
        "tactic": "Lateral Movement",
        "stage": 5,
        "pattern": re.compile(r"(winrm|invoke-command|enter-pssession|wsmprovhost)", re.I),
    },
    {
        "tech_id": "T1071.001",
        "name": "Web Protocols (C2)",
        "tactic": "Command and Control",
        "stage": 6,
        "pattern": re.compile(r"(beacon|c2|http://\d+\.\d+\.\d+\.\d+|invoke-webrequest|curl\s+http)", re.I),
    },
    {
        "tech_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "stage": 6,
        "pattern": re.compile(r"(compress-archive|7z\.exe\s+a|makecab|upload|exfil)", re.I),
    },
    {
        "tech_id": "T1055",
        "name": "Process Injection",
        "tactic": "Defense Evasion",
        "stage": 3,
        "pattern": re.compile(r"(virtualalloc|createremotethread|writeprocessmemory|reflective|inject)", re.I),
    },
    {
        "tech_id": "T1562.001",
        "name": "Disable or Modify Tools",
        "tactic": "Defense Evasion",
        "stage": 3,
        "pattern": re.compile(r"(set-mppreference.*disablerealtimemonitoring|sc\s+stop\s+windefend|amsiutils)", re.I),
    },
    {
        "tech_id": "T1070.001",
        "name": "Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "stage": 4,
        "pattern": re.compile(r"(wevtutil\s+cl|clear-eventlog)", re.I),
    },
    {
        "tech_id": "T1018",
        "name": "Remote System Discovery",
        "tactic": "Discovery",
        "stage": 4,
        "pattern": re.compile(r"(net\s+view|arp\s+-a|nltest\s+/dclist|ping\s+-n\s+1)", re.I),
    },
]


def score_to_severity(score: float) -> str:
    """Map numeric 0-100 APT score to SOC severity tier."""
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _match_ip_ioc(ip_str: str, ioc_lookup: dict[str, Any]) -> list[str]:
    """Match an IP against exact IOC dict and CIDR ranges (e.g., Spamhaus DROP)."""
    ip_str = ip_str.strip()
    if not ip_str:
        return []
    hits = list(ioc_lookup.get("ips", {}).get(ip_str, []))
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_loopback:
            for net, src in ioc_lookup.get("cidrs", []):
                if ip_obj in net:
                    hits.append(f"{src} ({net})")
    except ValueError:
        pass
    return hits


def analyze_telemetry(
    df: pd.DataFrame,
    ioc_lookup: dict[str, Any],
    mitre_groups: list[dict[str, Any]],
    rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run IOC matching, MITRE TTP tagging, NetworkX attack graph, APT ranking, and IsolationForest."""
    if df.empty:
        return {
            "events": df,
            "ioc_hits": pd.DataFrame(),
            "ttp_hits": pd.DataFrame(),
            "anomalies": pd.DataFrame(),
            "group_matches": pd.DataFrame(),
            "clusters": pd.DataFrame(),
            "graph": nx.DiGraph(),
            "apt_score": 0.0,
            "severity": "LOW",
            "tactics_observed": [],
            "techniques_observed": [],
        }

    work = df.copy().fillna("")
    active_rules = rules if rules is not None else load_detection_rules()
    ioc_rows: list[dict[str, Any]] = []
    ttp_rows: list[dict[str, Any]] = []

    for idx, row in work.iterrows():
        # 1. IOC Matching (dst_ip, src_ip, domain)
        for col in ("dst_ip", "src_ip"):
            val = str(row.get(col, "")).strip()
            if val:
                sources = _match_ip_ioc(val, ioc_lookup)
                if sources:
                    ioc_rows.append({
                        "row_index": idx,
                        "timestamp": row["timestamp"],
                        "host": row["host"],
                        "indicator": val,
                        "ioc_type": "ip",
                        "matched_sources": ", ".join(sorted(set(sources))),
                        "process": row["process"],
                    })

        dom = str(row.get("domain", "")).strip().lower()
        if dom and dom in ioc_lookup.get("domains", {}):
            sources = ioc_lookup["domains"][dom]
            ioc_rows.append({
                "row_index": idx,
                "timestamp": row["timestamp"],
                "host": row["host"],
                "indicator": dom,
                "ioc_type": "domain",
                "matched_sources": ", ".join(sorted(set(sources))),
                "process": row["process"],
            })

        # 2. Behavioural TTP Matching (declarative Sigma-style rules)
        haystack = f"{row.get('process', '')} {row.get('command_line', '')} {row.get('dst_port', '')}"
        for rule in active_rules:
            if rule["pattern"].search(haystack):
                ttp_rows.append({
                    "row_index": idx,
                    "timestamp": row["timestamp"],
                    "host": row["host"],
                    "user": row["user"] or "unknown",
                    "process": row["process"],
                    "rule_id": rule.get("rule_id", ""),
                    "tech_id": rule["tech_id"],
                    "technique": rule["name"],
                    "tactic": rule["tactic"],
                    "stage": rule["stage"],
                    "severity": rule.get("severity", "MEDIUM"),
                    "evidence": str(row.get("command_line", ""))[:180],
                })

    ioc_df = pd.DataFrame(ioc_rows)
    ttp_df = pd.DataFrame(ttp_rows)

    # 3. NetworkX Multi-Stage Attack Graph
    graph = nx.DiGraph()
    if not ttp_df.empty:
        for _, r in ttp_df.iterrows():
            h_node = f"Host:{r['host']}"
            u_node = f"User:{r['user']}"
            t_node = f"TTP:{r['tech_id']} ({r['tactic']})"
            graph.add_node(h_node, kind="host")
            graph.add_node(u_node, kind="user")
            graph.add_node(t_node, kind="ttp", stage=int(r["stage"]))
            graph.add_edge(u_node, h_node, label="active_on")
            graph.add_edge(h_node, t_node, label=r["tactic"])

    if not ioc_df.empty:
        for _, r in ioc_df.iterrows():
            h_node = f"Host:{r['host']}"
            i_node = f"IOC:{r['indicator']}"
            graph.add_node(h_node, kind="host")
            graph.add_node(i_node, kind="ioc")
            graph.add_edge(h_node, i_node, label="communicated_with")

    # 4. APT Group Attribution Similarity Ranking (against real MITRE ATT&CK STIX groups)
    observed_techs = set(ttp_df["tech_id"].tolist()) if not ttp_df.empty else set()
    observed_tactics = sorted(set(ttp_df["tactic"].tolist())) if not ttp_df.empty else []

    group_rows: list[dict[str, Any]] = []
    if observed_techs and mitre_groups:
        # Match both exact sub-technique (T1059.001) and parent technique (T1059)
        expanded_obs = set(observed_techs) | {t.split(".")[0] for t in observed_techs}
        for grp in mitre_groups:
            g_techs = set(grp["techniques"])
            expanded_grp = g_techs | {t.split(".")[0] for t in g_techs}
            overlap = sorted(expanded_obs & expanded_grp)
            if not overlap:
                continue
            jaccard = len(overlap) / max(1, len(expanded_obs | g_techs))
            coverage = len(overlap) / max(1, len(expanded_obs))
            score = round((0.6 * coverage + 0.4 * jaccard) * 100, 1)
            group_rows.append({
                "group_id": grp["group_id"],
                "group_name": grp["name"],
                "aliases": grp["aliases"],
                "matched_count": len(overlap),
                "matched_techniques": ", ".join(overlap[:10]),
                "similarity_score": score,
            })
        group_rows.sort(key=lambda x: x["similarity_score"], reverse=True)
    group_df = pd.DataFrame(group_rows[:15])

    # 5. Unsupervised ML Anomaly Detection (IsolationForest per host/source)
    anomalies_df = _run_isolation_forest(work, ttp_df, ioc_df)

    # 6. Overall APT Behaviour Confidence Score (0-100)
    stage_count = len(set(ttp_df["stage"].tolist())) if not ttp_df.empty else 0
    ioc_bonus = min(30.0, len(ioc_df) * 10.0)
    ttp_bonus = min(40.0, len(observed_techs) * 7.0)
    chain_bonus = min(20.0, stage_count * 5.0)
    ml_bonus = 10.0 if (not anomalies_df.empty and (anomalies_df["is_anomaly"] == True).any()) else 0.0
    apt_score = round(min(100.0, ioc_bonus + ttp_bonus + chain_bonus + ml_bonus), 1)
    severity = score_to_severity(apt_score)
    clusters_df = extract_incident_clusters(graph)

    return {
        "events": work,
        "ioc_hits": ioc_df,
        "ttp_hits": ttp_df,
        "anomalies": anomalies_df,
        "group_matches": group_df,
        "clusters": clusters_df,
        "graph": graph,
        "apt_score": apt_score,
        "severity": severity,
        "tactics_observed": observed_tactics,
        "techniques_observed": sorted(observed_techs),
    }


def extract_incident_clusters(graph: nx.DiGraph) -> pd.DataFrame:
    """Group connected hosts/users/IOCs/TTPs into correlated incident clusters with response playbooks."""
    if graph.number_of_nodes() == 0:
        return pd.DataFrame()

    undirected = graph.to_undirected()
    clusters = []
    for cid, comp in enumerate(nx.connected_components(undirected), 1):
        hosts = sorted(n.replace("Host:", "") for n in comp if n.startswith("Host:"))
        users = sorted(n.replace("User:", "") for n in comp if n.startswith("User:"))
        ttps = sorted(n.replace("TTP:", "") for n in comp if n.startswith("TTP:"))
        iocs = sorted(n.replace("IOC:", "") for n in comp if n.startswith("IOC:"))

        actions = []
        if iocs:
            actions.append(f"Block IOC(s): {', '.join(iocs[:3])}")
        if any("T1003" in t for t in ttps):
            actions.append("Reset affected credentials & audit LSASS access")
        if any("T1021" in t for t in ttps):
            actions.append("Restrict RDP/WinRM lateral movement")
        if any("T1059" in t or "T1055" in t for t in ttps):
            actions.append("Isolate host & capture process/memory artifact")
        if not actions:
            actions.append("Monitor host & review command-line telemetry")

        clusters.append({
            "cluster_id": f"INC-{cid:02d}",
            "hosts": ", ".join(hosts) or "none",
            "users": ", ".join(users) or "unknown",
            "ttps_count": len(ttps),
            "ioc_count": len(iocs),
            "recommended_actions": " | ".join(actions),
        })

    return pd.DataFrame(clusters)


def search_local_cti(query: str, ioc_lookup: dict[str, Any], kevs_df: pd.DataFrame | None = None) -> dict[str, Any]:
    """Instant hunt lookup of an IP, domain, URL, or CVE against local SQLite threat intel."""
    q = query.strip()
    if not q:
        return {"matched": False, "hits": []}

    hits: list[dict[str, str]] = []
    for src in _match_ip_ioc(q, ioc_lookup):
        hits.append({"type": "ip/cidr", "indicator": q, "source": src})

    if q.lower() in ioc_lookup.get("domains", {}):
        for src in ioc_lookup["domains"][q.lower()]:
            hits.append({"type": "domain", "indicator": q.lower(), "source": src})

    if q in ioc_lookup.get("urls", {}):
        for src in ioc_lookup["urls"][q]:
            hits.append({"type": "url", "indicator": q, "source": src})

    if kevs_df is not None and not kevs_df.empty and q.upper().startswith("CVE-"):
        matched_kev = kevs_df[kevs_df["cve_id"].str.upper() == q.upper()]
        for _, r in matched_kev.iterrows():
            hits.append({"type": "cisa-kev", "indicator": r["cve_id"], "source": f"{r['vendor']} {r['product']} ({r['vulnerability_name']})"})

    return {"matched": len(hits) > 0, "hits": hits}


def export_attack_navigator_layer(analysis: dict[str, Any], source_name: str = "APT-Telemetry") -> str:
    """Export observed techniques as a MITRE ATT&CK Navigator v4.5 layer JSON."""
    ttp_df = analysis.get("ttp_hits")
    counts_by_tech: dict[str, int] = {}
    if isinstance(ttp_df, pd.DataFrame) and not ttp_df.empty:
        counts_by_tech = ttp_df["tech_id"].value_counts().to_dict()

    techniques = [
        {
            "techniqueID": tech_id,
            "score": int(cnt),
            "color": "#ef4444" if cnt >= 3 else "#f59e0b",
            "comment": f"Observed {cnt} time(s) in {source_name}",
            "enabled": True,
        }
        for tech_id, cnt in counts_by_tech.items()
    ]

    layer = {
        "name": f"APT-Sentinel: {source_name}",
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Generated by Team 8 APT-Sentinel | Score: {analysis.get('apt_score', 0)}/100 ({analysis.get('severity', 'LOW')})",
        "gradient": {"colors": ["#f59e0b", "#ef4444"], "minValue": 1, "maxValue": 10},
        "techniques": techniques,
    }
    return json.dumps(layer, indent=2)


def _run_isolation_forest(
    work: pd.DataFrame,
    ttp_df: pd.DataFrame,
    ioc_df: pd.DataFrame,
) -> pd.DataFrame:
    """Aggregate host-level behavioural features and score anomalies with IsolationForest."""
    if work.empty:
        return pd.DataFrame()

    ttp_counts = ttp_df.groupby("host").size().to_dict() if not ttp_df.empty else {}
    ioc_counts = ioc_df.groupby("host").size().to_dict() if not ioc_df.empty else {}

    feat_rows = []
    for host, grp in work.groupby("host"):
        cmd_lens = grp["command_line"].astype(str).str.len()
        ps_count = grp["process"].astype(str).str.contains("powershell|cmd|wmic", case=False, na=False).sum()
        feat_rows.append({
            "host": host,
            "event_count": len(grp),
            "unique_processes": grp["process"].nunique(),
            "unique_dst_ips": grp["dst_ip"].replace("", pd.NA).dropna().nunique(),
            "avg_cmd_len": round(float(cmd_lens.mean()), 1),
            "script_events": int(ps_count),
            "ttp_hits": int(ttp_counts.get(host, 0)),
            "ioc_hits": int(ioc_counts.get(host, 0)),
        })

    feat_df = pd.DataFrame(feat_rows)
    if len(feat_df) < 3:
        # Not enough distinct hosts for multivariate IsolationForest; mark high TTP/IOC hosts directly
        feat_df["anomaly_score"] = (feat_df["ttp_hits"] * 0.2 + feat_df["ioc_hits"] * 0.3).round(3)
        feat_df["is_anomaly"] = (feat_df["ttp_hits"] > 0) | (feat_df["ioc_hits"] > 0)
        return feat_df

    num_cols = ["event_count", "unique_processes", "unique_dst_ips", "avg_cmd_len", "script_events", "ttp_hits", "ioc_hits"]
    model = IsolationForest(contamination=0.2, random_state=42)
    preds = model.fit_predict(feat_df[num_cols])
    scores = -model.score_samples(feat_df[num_cols])
    feat_df["anomaly_score"] = scores.round(3)
    feat_df["is_anomaly"] = preds == -1
    return feat_df.sort_values("anomaly_score", ascending=False)


def export_stix21_bundle(analysis: dict[str, Any], source_name: str = "APT-Telemetry") -> str:
    """Export findings as a valid STIX 2.1 JSON Bundle."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects: list[dict[str, Any]] = []
    object_refs: list[str] = []

    for tech_id in analysis.get("techniques_observed", []):
        ap_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, tech_id)}"
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now,
            "modified": now,
            "name": tech_id,
            "external_references": [{"source_name": "mitre-attack", "external_id": tech_id}],
        })
        object_refs.append(ap_id)

    ioc_df = analysis.get("ioc_hits")
    if isinstance(ioc_df, pd.DataFrame) and not ioc_df.empty:
        for ind in ioc_df["indicator"].unique()[:50]:
            ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, str(ind))}"
            pattern = f"[ipv4-addr:value = '{ind}']" if re.match(r"^\d+\.\d+\.\d+\.\d+$", str(ind)) else f"[domain-name:value = '{ind}']"
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "name": f"Matched IOC: {ind}",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
            })
            object_refs.append(ind_id)

    report_id = f"report--{uuid.uuid4()}"
    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": now,
        "modified": now,
        "name": f"APT Behaviour Analysis Report ({source_name})",
        "description": f"APT Confidence Score: {analysis.get('apt_score', 0)}/100 | Tactics: {', '.join(analysis.get('tactics_observed', []))}",
        "published": now,
        "report_types": ["threat-report"],
        "object_refs": object_refs or [report_id],
    })

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


def export_executive_report_html(analysis: dict[str, Any], source_name: str = "APT-Telemetry") -> str:
    """Generate a self-contained, printable HTML Executive Incident Report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    score = analysis.get("apt_score", 0.0)
    severity = analysis.get("severity", "LOW")
    tactics = ", ".join(analysis.get("tactics_observed", [])) or "None"
    techs = ", ".join(analysis.get("techniques_observed", [])) or "None"

    groups_df = analysis.get("group_matches")
    top_group = "Unattributed"
    if isinstance(groups_df, pd.DataFrame) and not groups_df.empty:
        r0 = groups_df.iloc[0]
        top_group = f"{r0['group_name']} ({r0['group_id']}) — {r0['similarity_score']}% match"

    ioc_df = analysis.get("ioc_hits")
    ioc_rows_html = ""
    if isinstance(ioc_df, pd.DataFrame) and not ioc_df.empty:
        for _, r in ioc_df.head(25).iterrows():
            ioc_rows_html += (
                f"<tr><td>{html_escape(str(r['timestamp']))}</td>"
                f"<td>{html_escape(str(r['host']))}</td>"
                f"<td><code>{html_escape(str(r['indicator']))}</code></td>"
                f"<td>{html_escape(str(r['matched_sources']))}</td></tr>"
            )
    else:
        ioc_rows_html = "<tr><td colspan='4'>No live IOC matches detected.</td></tr>"

    ttp_df = analysis.get("ttp_hits")
    ttp_rows_html = ""
    if isinstance(ttp_df, pd.DataFrame) and not ttp_df.empty:
        for _, r in ttp_df.head(30).iterrows():
            ttp_rows_html += (
                f"<tr><td>{html_escape(str(r['host']))}</td>"
                f"<td><b>{html_escape(str(r['tech_id']))}</b></td>"
                f"<td>{html_escape(str(r['tactic']))}</td>"
                f"<td>{html_escape(str(r['technique']))}</td>"
                f"<td><code>{html_escape(str(r['evidence'])[:90])}</code></td></tr>"
            )
    else:
        ttp_rows_html = "<tr><td colspan='5'>No MITRE ATT&amp;CK TTP rules triggered.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>APT Incident Report — {html_escape(source_name)}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#0f172a;background:#fff;}}
h1{{color:#0f172a;border-bottom:3px solid #10b981;padding-bottom:8px;}}
.kpi{{display:flex;gap:16px;margin:18px 0;}}
.card{{border:1px solid #cbd5e1;border-radius:8px;padding:12px 18px;flex:1;background:#f8fafc;}}
.badge{{display:inline-block;padding:4px 10px;border-radius:6px;font-weight:700;color:#fff;background:#ef4444;}}
table{{width:100%;border-collapse:collapse;margin:14px 0;font-size:13px;}}
th,td{{border:1px solid #cbd5e1;padding:7px 9px;text-align:left;}}
th{{background:#0f172a;color:#fff;}}
</style></head><body>
<h1>Cyber Threat Intelligence — APT Incident Report</h1>
<p><b>Source:</b> {html_escape(source_name)} &nbsp;|&nbsp; <b>Generated:</b> {now}</p>
<div class="kpi">
  <div class="card"><b>APT Behaviour Score</b><br><span style="font-size:24px;">{score} / 100</span></div>
  <div class="card"><b>Severity</b><br><span class="badge">{html_escape(severity)}</span></div>
  <div class="card"><b>Top APT Attribution</b><br>{html_escape(top_group)}</div>
</div>
<p><b>Observed Tactics:</b> {html_escape(tactics)}<br>
<b>Observed Techniques:</b> {html_escape(techs)}</p>
<h2>Matched Live Threat-Intel IOCs</h2>
<table><tr><th>Timestamp</th><th>Host</th><th>Indicator</th><th>Feed Sources</th></tr>{ioc_rows_html}</table>
<h2>Detected MITRE ATT&amp;CK Techniques</h2>
<table><tr><th>Host</th><th>ID</th><th>Tactic</th><th>Technique</th><th>Evidence</th></tr>{ttp_rows_html}</table>
</body></html>"""
