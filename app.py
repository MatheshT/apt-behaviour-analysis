"""SOC-Grade Streamlit Dashboard for Real-Data Cyber Threat Intelligence & APT Behaviour Analysis."""

from __future__ import annotations

from datetime import datetime, timezone
import socket

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.alerts import send_webhook_alert
from src.db import (
    get_analysis_history,
    get_connection,
    get_db_counts,
    get_sync_summary,
    list_devices,
    load_device_events,
    load_ioc_lookup,
    load_mitre_groups,
    log_analysis_run,
)
from src.engine import (
    analyze_telemetry,
    export_attack_navigator_layer,
    export_executive_report_html,
    export_stix21_bundle,
    search_local_cti,
)
from src.feeds import FREE_FEEDS, lookup_optional_apis, sync_all_feeds, sync_single_feed
from src.rules import load_detection_rules, save_custom_rule
from src.telemetry import load_otrf_apt29_day1, parse_uploaded_bytes, scan_live_pc_readonly

st.set_page_config(
    page_title="APT-Sentinel CTI | Team 8",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
    .soc-banner {
        background: linear-gradient(135deg, #0F172A 0%, #111827 60%, #064E3B 100%);
        border: 1px solid #1E293B;
        border-radius: 12px;
        padding: 18px 24px;
        margin-bottom: 16px;
    }
    .soc-banner h1 { margin: 0; font-size: 1.85rem; color: #F8FAFC; }
    .soc-banner p { margin: 4px 0 0 0; color: #94A3B8; font-size: 0.92rem; }
    .sev-badge {
        display: inline-block; padding: 3px 10px; border-radius: 999px;
        font-weight: 700; font-size: 0.8rem; letter-spacing: 0.04em;
    }
    .sev-CRITICAL { background: #991B1B; color: #FEE2E2; border: 1px solid #EF4444; }
    .sev-HIGH { background: #9A3412; color: #FFEDD5; border: 1px solid #F97316; }
    .sev-MEDIUM { background: #854D0E; color: #FEF9C3; border: 1px solid #EAB308; }
    .sev-LOW { background: #065F46; color: #D1FAE5; border: 1px solid #10B981; }
    .kc-pill {
        display: inline-block; padding: 6px 12px; margin: 3px 4px; border-radius: 8px;
        font-size: 0.82rem; font-weight: 600;
    }
    .kc-hit { background: #064E3B; color: #6EE7B7; border: 1px solid #10B981; }
    .kc-miss { background: #1E293B; color: #64748B; border: 1px solid #334155; }
    </style>
    """,
    unsafe_allow_html=True,
)

conn = get_connection()

st.markdown(
    """
    <div class="soc-banner">
      <h1>🛡️ APT-Sentinel — Cyber Threat Intelligence &amp; Behavioural Analysis</h1>
      <p>100% Real Data • Live OSINT Feeds • OTRF APT29 Telemetry • MITRE ATT&amp;CK • NetworkX Kill-Chain Graph • IsolationForest AI • STIX 2.1</p>
    </div>
    """,
    unsafe_allow_html=True,
)

counts = get_db_counts(conn)
with st.sidebar:
    st.header("⚡ Live Threat Store")
    st.metric("Live IOCs (IP/Domain/URL/CIDR)", f"{counts['iocs']:,}")
    st.metric("MITRE ATT&CK Techniques", f"{counts['techniques']:,}")
    st.metric("MITRE APT Groups", f"{counts['groups']:,}")
    st.metric("CISA KEV CVEs", f"{counts['kevs']:,}")
    st.metric("Synced Feeds (HTTP 200)", f"{counts['feeds_synced']} / {len(FREE_FEEDS)}")
    st.metric("Logged Analysis Runs", f"{counts['analysis_runs']:,}")
    st.metric("Active Detection Rules", f"{len(load_detection_rules())}")
    st.divider()
    webhook_url = st.text_input("Optional SOC Webhook URL", placeholder="https://hooks.slack.com/... or Discord", type="password")
    st.caption(
        "Team 8 — B.E. CSE (Cyber Security) • Sri Shakthi Institute of Engineering & Technology"
    )


def _plot_attack_graph(graph: nx.DiGraph) -> go.Figure:
    pos = nx.spring_layout(graph, seed=42, k=0.95)
    edge_x, edge_y = [], []
    for u, v in graph.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x, y=edge_y,
        line=dict(width=1.3, color="#475569"),
        hoverinfo="none",
        mode="lines",
    )

    color_map = {"host": "#38BDF8", "user": "#10B981", "ttp": "#F59E0B", "ioc": "#EF4444"}
    node_x, node_y, node_text, node_color = [], [], [], []
    for node, attrs in graph.nodes(data=True):
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)
        node_text.append(node)
        node_color.append(color_map.get(attrs.get("kind", "host"), "#94A3B8"))

    node_trace = go.Scatter(
        x=node_x, y=node_y,
        mode="markers+text",
        text=node_text,
        textposition="top center",
        textfont=dict(color="#E2E8F0", size=11),
        hoverinfo="text",
        marker=dict(size=16, color=node_color, line=dict(width=1.5, color="#0B1120")),
    )

    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0B1120",
        plot_bgcolor="#111827",
        showlegend=False,
        margin=dict(l=10, r=10, t=20, b=10),
        height=440,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
    )
    return fig


def _render_kill_chain_strip(tactics_observed: list[str]) -> None:
    stages = [
        ("Execution", {"Execution"}),
        ("Persistence / Evasion", {"Persistence", "Defense Evasion"}),
        ("Credential Access", {"Credential Access"}),
        ("Discovery", {"Discovery"}),
        ("Lateral Movement", {"Lateral Movement"}),
        ("C2 & Exfiltration", {"Command and Control", "Exfiltration"}),
    ]
    obs_set = set(tactics_observed)
    pills = []
    for label, match_set in stages:
        cls = "kc-hit" if (obs_set & match_set) else "kc-miss"
        prefix = "✓ " if (obs_set & match_set) else "• "
        pills.append(f'<span class="kc-pill {cls}">{prefix}{label}</span>')
    st.markdown("".join(pills), unsafe_allow_html=True)


def _record_run_once(analysis: dict, source_label: str) -> None:
    sig = f"{source_label}:{len(analysis['events'])}:{analysis['apt_score']}"
    if st.session_state.get("last_logged_sig") == sig:
        return
    top_group = ""
    if not analysis["group_matches"].empty:
        r0 = analysis["group_matches"].iloc[0]
        top_group = f"{r0['group_name']} ({r0['similarity_score']}%)"
    log_analysis_run(
        conn=conn,
        run_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        source_name=source_label,
        events_analyzed=len(analysis["events"]),
        apt_score=analysis["apt_score"],
        severity=analysis["severity"],
        ioc_hits_count=len(analysis["ioc_hits"]),
        ttp_count=len(analysis["techniques_observed"]),
        top_group=top_group,
        tactics_csv=", ".join(analysis["tactics_observed"]),
    )
    st.session_state["last_logged_sig"] = sig


def _render_analysis_results(analysis: dict, source_label: str) -> None:
    _record_run_once(analysis, source_label)
    sev = analysis.get("severity", "LOW")

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("APT Behaviour Score", f"{analysis['apt_score']} / 100")
    c2.markdown(f"**Threat Severity**<br><span class='sev-badge sev-{sev}'>{sev}</span>", unsafe_allow_html=True)
    c3.metric("Matched Live IOCs", len(analysis["ioc_hits"]))
    c4.metric("ATT&CK TTPs", len(analysis["techniques_observed"]))
    c5.metric("Events Analyzed", f"{len(analysis['events']):,}")

    st.markdown("**Kill-Chain Progression Coverage**")
    _render_kill_chain_strip(analysis["tactics_observed"])
    st.write("")

    col_left, col_right = st.columns([1.3, 1.0])
    with col_left:
        st.subheader("Multi-Stage Attack Graph (NetworkX)")
        if analysis["graph"].number_of_nodes() > 0:
            st.plotly_chart(_plot_attack_graph(analysis["graph"]), use_container_width=True)
        else:
            st.info("No correlated TTP or IOC graph nodes detected in this dataset.")

    with col_right:
        st.subheader("Observed MITRE ATT&CK Tactics")
        if not analysis["ttp_hits"].empty:
            tactic_counts = analysis["ttp_hits"]["tactic"].value_counts().reset_index()
            tactic_counts.columns = ["Tactic", "Hits"]
            fig = px.bar(tactic_counts, x="Tactic", y="Hits", color="Tactic", template="plotly_dark")
            fig.update_layout(
                showlegend=False,
                paper_bgcolor="#0B1120",
                plot_bgcolor="#111827",
                height=420,
                margin=dict(l=10, r=10, t=10, b=10),
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No MITRE ATT&CK behavioural rules triggered.")

    if not analysis["ttp_hits"].empty:
        hm_col, tl_col = st.columns([1.0, 1.2])
        with hm_col:
            st.subheader("MITRE ATT&CK Tactic & Technique Heatmap")
            hm_df = analysis["ttp_hits"].groupby(["tactic", "tech_id", "severity"]).size().reset_index(name="hits")
            fig_hm = px.treemap(
                hm_df,
                path=["tactic", "tech_id"],
                values="hits",
                color="hits",
                color_continuous_scale="YlOrRd",
                template="plotly_dark",
                height=290,
            )
            fig_hm.update_layout(paper_bgcolor="#0B1120", margin=dict(l=5, r=5, t=10, b=5))
            st.plotly_chart(fig_hm, use_container_width=True)

        with tl_col:
            st.subheader("Attack Timeline (TTP Detections Over Time)")
            tl = analysis["ttp_hits"].copy()
            tl["ts_parsed"] = pd.to_datetime(tl["timestamp"], errors="coerce")
            tl = tl.dropna(subset=["ts_parsed"])
            if not tl.empty:
                fig_tl = px.scatter(
                    tl,
                    x="ts_parsed",
                    y="tactic",
                    color="tech_id",
                    hover_data=["host", "user", "technique"],
                    template="plotly_dark",
                    height=290,
                )
                fig_tl.update_layout(paper_bgcolor="#0B1120", plot_bgcolor="#111827", margin=dict(l=10, r=10, t=10, b=10))
                st.plotly_chart(fig_tl, use_container_width=True)
            else:
                st.info("Timestamps not parseable for timeline scatter.")

    st.subheader("APT Group Attribution Ranking (MITRE ATT&CK STIX Overlap)")
    if not analysis["group_matches"].empty:
        st.dataframe(analysis["group_matches"], use_container_width=True)
    elif counts["groups"] == 0:
        st.warning("Sync **MITRE ATT&CK Enterprise (STIX 2.1)** in Tab 1 to enable real APT group attribution.")
    else:
        st.info("No matching MITRE APT group profiles for the observed techniques.")

    t1, t2, t3, t4 = st.tabs([
        "Correlated Incident Clusters",
        "Matched TTP Events",
        "Matched Live IOCs",
        "IsolationForest Host Anomalies",
    ])
    with t1:
        clusters_df = analysis.get("clusters", pd.DataFrame())
        if not clusters_df.empty:
            st.dataframe(clusters_df, use_container_width=True)
        else:
            st.info("No correlated incident clusters formed.")
    with t2:
        st.dataframe(analysis["ttp_hits"], use_container_width=True)
    with t3:
        st.dataframe(analysis["ioc_hits"], use_container_width=True)
    with t4:
        st.dataframe(analysis["anomalies"], use_container_width=True)

    exp1, exp2, exp3, exp4 = st.columns(4)
    with exp1:
        stix_json = export_stix21_bundle(analysis, source_name=source_label)
        st.download_button(
            "⬇️ STIX 2.1 JSON",
            data=stix_json,
            file_name=f"stix21_report_{source_label.replace(' ', '_')}.json",
            mime="application/json",
            use_container_width=True,
        )
    with exp2:
        nav_json = export_attack_navigator_layer(analysis, source_name=source_label)
        st.download_button(
            "🗺️ ATT&CK Navigator",
            data=nav_json,
            file_name=f"attack_navigator_{source_label.replace(' ', '_')}.json",
            mime="application/json",
            use_container_width=True,
        )
    with exp3:
        html_rep = export_executive_report_html(analysis, source_name=source_label)
        st.download_button(
            "📄 Executive Report",
            data=html_rep,
            file_name=f"incident_report_{source_label.replace(' ', '_')}.html",
            mime="text/html",
            use_container_width=True,
        )
    with exp4:
        ttp_csv = analysis["ttp_hits"].to_csv(index=False) if not analysis["ttp_hits"].empty else "no_ttp_hits\n"
        st.download_button(
            "📊 Forensics CSV",
            data=ttp_csv,
            file_name=f"ttp_forensics_{source_label.replace(' ', '_')}.csv",
            mime="text/csv",
            use_container_width=True,
        )

    if webhook_url.strip():
        if st.button("📣 Send Alert to Configured Webhook"):
            wres = send_webhook_alert(webhook_url, analysis, source_label)
            if wres.get("ok"):
                st.success(f"Webhook alert delivered (HTTP {wres['status_code']}).")
            else:
                st.error(f"Webhook delivery failed: {wres.get('error')}")


tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8 = st.tabs([
    "1️⃣ Live OSINT Feeds",
    "2️⃣ APT29 / Log Analyzer",
    "3️⃣ Live PC Scan",
    "4️⃣ Optional API Lookup",
    "5️⃣ MITRE & KEV Explorer",
    "6️⃣ SOC History",
    "7️⃣ Multi-Device Fleet",
    "8️⃣ Rule Studio",
])

with tab1:
    st.subheader("Live Open-Source CTI Feeds (No API Key Required)")
    col_a, col_b = st.columns([1, 2])
    with col_a:
        if st.button("🔄 Sync All Live Feeds", type="primary"):
            with st.spinner("Downloading live feeds & computing SHA-256 hashes..."):
                results = sync_all_feeds(conn)
            st.success("Live feed sync completed!")
            st.dataframe(pd.DataFrame(results), use_container_width=True)
            st.rerun()
    with col_b:
        chosen_feed = st.selectbox("Or sync a single feed:", list(FREE_FEEDS.keys()))
        if st.button("Sync Selected Feed"):
            with st.spinner(f"Syncing {chosen_feed}..."):
                res = sync_single_feed(conn, chosen_feed)
            if res["http_status"] == 200:
                st.success(f"Synced {res['record_count']:,} records (SHA-256: {res['sha256'][:16]}...)")
                st.rerun()
            else:
                st.error(f"Sync failed: {res['error']}")

    st.subheader("Feed Sync Audit Log (Real Timestamps, HTTP Status & SHA-256)")
    sync_rows = get_sync_summary(conn)
    if sync_rows:
        st.dataframe(pd.DataFrame(sync_rows), use_container_width=True)
    else:
        st.info("No feeds synced yet. Click **Sync All Live Feeds** above.")

with tab2:
    st.subheader("Real APT Telemetry Analysis (OTRF APT29 Day 1 or Real Log Upload)")
    mode = st.radio(
        "Select Telemetry Source:",
        ["OTRF APT29 Day 1 (Real Recorded Dataset)", "Upload Real Log File (Sysmon JSON / Zeek / CSV / ZIP)"],
        horizontal=True,
    )

    if mode.startswith("OTRF"):
        max_rows = st.slider("Max telemetry rows to analyze", 500, 15000, 5000, step=500)
        if st.button("🚀 Load & Analyze Real OTRF APT29 Logs", type="primary"):
            with st.spinner("Fetching/loading real OTRF APT29 Day 1 dataset and correlating..."):
                df, meta = load_otrf_apt29_day1(max_rows=max_rows)
                st.session_state["telemetry_df"] = df
                st.session_state["telemetry_label"] = meta["dataset"]
                st.success(f"Loaded {meta['rows_loaded']:,} real events from `{meta['url']}`")
    else:
        uploaded = st.file_uploader("Drop real Sysmon/Windows JSON, Zeek log, CSV, or ZIP", type=["json", "jsonl", "log", "csv", "zip"])
        if uploaded is not None:
            with st.spinner(f"Parsing {uploaded.name}..."):
                df = parse_uploaded_bytes(uploaded.name, uploaded.read())
                st.session_state["telemetry_df"] = df
                st.session_state["telemetry_label"] = uploaded.name
                st.success(f"Parsed {len(df):,} real events from {uploaded.name}")

    if "telemetry_df" in st.session_state:
        ioc_lookup = load_ioc_lookup(conn)
        mitre_groups = load_mitre_groups(conn)
        analysis = analyze_telemetry(st.session_state["telemetry_df"], ioc_lookup, mitre_groups)
        _render_analysis_results(analysis, st.session_state["telemetry_label"])

with tab3:
    st.subheader("Read-Only Live PC Inspection (Processes, Active Connections & Event Logs)")
    include_ev = st.checkbox("Include recent Windows PowerShell/System Event Logs (read-only)", value=True)
    if st.button("🔍 Run Read-Only Live PC Scan", type="primary"):
        with st.spinner("Inspecting running processes, active network sockets, and Windows Event Logs..."):
            pc_df = scan_live_pc_readonly(include_event_logs=include_ev)
        st.success(f"Collected {len(pc_df):,} live read-only host records.")
        ioc_lookup = load_ioc_lookup(conn)
        mitre_groups = load_mitre_groups(conn)
        pc_analysis = analyze_telemetry(pc_df, ioc_lookup, mitre_groups)
        _render_analysis_results(pc_analysis, "Live-PC-Scan")

with tab4:
    st.subheader("Optional API-Key Threat Intel Lookup")
    st.caption("All core features work with zero API keys. Paste your own free keys below only if you want to query external APIs.")
    ip_q = st.text_input("IPv4 Indicator to Query", placeholder="e.g. 185.220.101.1")
    vt_k = st.text_input("VirusTotal API Key (optional)", type="password")
    ab_k = st.text_input("AbuseIPDB API Key (optional)", type="password")
    otx_k = st.text_input("AlienVault OTX API Key (optional)", type="password")
    if st.button("Query Optional APIs") and ip_q.strip():
        if not any([vt_k.strip(), ab_k.strip(), otx_k.strip()]):
            st.warning("Enter at least one API key to query external services.")
        else:
            with st.spinner("Querying external APIs..."):
                res = lookup_optional_apis(ip_q.strip(), vt_k, ab_k, otx_k)
            st.json(res)

with tab5:
    st.subheader("Instant Threat Hunt (Local Live IOC / CIDR / CVE Lookup)")
    hunt_q = st.text_input("Hunt an IP, domain, URL, or CVE ID against your 24,000+ live IOCs & CISA KEVs", placeholder="e.g. 198.51.100.42 or CVE-2024-21413")
    if hunt_q.strip():
        kevs_all = pd.read_sql_query("SELECT * FROM kevs", conn)
        hunt_res = search_local_cti(hunt_q.strip(), load_ioc_lookup(conn), kevs_all)
        if hunt_res["matched"]:
            st.error(f"🚨 Threat Intel Match Found ({len(hunt_res['hits'])} hit(s))!")
            st.dataframe(pd.DataFrame(hunt_res["hits"]), use_container_width=True)
        else:
            st.success("No match in current local live threat-intel feeds.")

    st.divider()
    st.subheader("Stored MITRE ATT&CK Groups & CISA KEV Explorer")
    q = st.text_input("Filter by name, CVE, or technique ID", placeholder="e.g. APT29, Lazarus, T1059, Microsoft")
    groups = load_mitre_groups(conn)
    if groups:
        gdf = pd.DataFrame([
            {"ID": g["group_id"], "Name": g["name"], "Aliases": g["aliases"], "Techniques Count": len(g["techniques"])}
            for g in groups
        ])
        if q.strip():
            mask = gdf.apply(lambda r: q.lower() in str(r.values).lower(), axis=1)
            gdf = gdf[mask]
        st.dataframe(gdf, use_container_width=True)
    else:
        st.info("Sync **MITRE ATT&CK Enterprise (STIX 2.1)** in Tab 1 to browse real APT groups.")

    kevs_df = pd.read_sql_query("SELECT * FROM kevs LIMIT 500", conn)
    if not kevs_df.empty:
        if q.strip():
            kevs_df = kevs_df[kevs_df.apply(lambda r: q.lower() in str(r.values).lower(), axis=1)]
        st.subheader("CISA Known Exploited Vulnerabilities (KEV)")
        st.dataframe(kevs_df, use_container_width=True)

with tab6:
    st.subheader("SOC Incident & Analysis History")
    hist = get_analysis_history(conn)
    if hist:
        st.dataframe(pd.DataFrame(hist), use_container_width=True)
    else:
        st.info("No analysis runs recorded yet. Run an OTRF APT29 analysis, upload logs, or run a Live PC Scan.")


def _detect_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


with tab7:
    st.subheader("🌐 Connected Multi-Device Fleet (LAN / Team Lab)")
    lan_ip = _detect_lan_ip()
    st.info(
        f"**Connect any teammate's Windows/Linux/macOS device** to this central dashboard:\n\n"
        f"1. Start the collector on this host: `python agent_server.py` (listens on `0.0.0.0:8503`)\n"
        f"2. Run on any other device: `python agent_client.py --server http://{lan_ip}:8503`"
    )

    devices = list_devices(conn)
    if devices:
        st.metric("Connected Devices", len(devices))
        st.dataframe(pd.DataFrame(devices), use_container_width=True)

        dev_options = ["ALL CONNECTED DEVICES"] + [f"{d['hostname']} ({d['device_id']})" for d in devices]
        selected_dev = st.selectbox("Select scope to correlate:", dev_options)
        if st.button("🚀 Correlate Multi-Device Telemetry", type="primary"):
            target_id = None if selected_dev == "ALL CONNECTED DEVICES" else selected_dev.split("(")[-1].rstrip(")")
            rows = load_device_events(conn, device_id=target_id, limit=8000)
            if rows:
                fleet_df = pd.DataFrame(rows)
                fleet_analysis = analyze_telemetry(fleet_df, load_ioc_lookup(conn), load_mitre_groups(conn))
                label = "All-Connected-Devices" if target_id is None else selected_dev.split(" (")[0]
                _render_analysis_results(fleet_analysis, label)
            else:
                st.warning("No telemetry events stored for this selection yet.")
    else:
        st.warning("No remote devices connected yet. Run `python agent_client.py --once` to connect this PC or a teammate's PC.")

with tab8:
    st.subheader("⚙️ Declarative Detection Rule Studio (Sigma-Style MITRE ATT&CK Rules)")
    rules = load_detection_rules()
    rules_view = pd.DataFrame([
        {
            "Rule ID": r["rule_id"],
            "Title": r["title"],
            "ATT&CK ID": r["tech_id"],
            "Tactic": r["tactic"],
            "Stage": r["stage"],
            "Severity": r["severity"],
            "Regex Pattern": r["pattern_str"],
        }
        for r in rules
    ])
    st.dataframe(rules_view, use_container_width=True)

    with st.expander("➕ Add Custom MITRE ATT&CK Detection Rule"):
        c_id = st.text_input("Rule ID", value=f"APT-{len(rules)+1:03d}")
        c_title = st.text_input("Rule Title", placeholder="e.g. Suspicious Bitsadmin Download")
        c_tech = st.text_input("MITRE ATT&CK ID", placeholder="e.g. T1197")
        c_name = st.text_input("Technique Name", placeholder="e.g. BITS Jobs")
        c_tactic = st.selectbox("Tactic", ["Execution", "Persistence", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Command and Control", "Exfiltration"])
        c_stage = st.slider("Kill-Chain Stage", 1, 6, 4)
        c_sev = st.selectbox("Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        c_pat = st.text_input("Regex Pattern", placeholder="e.g. bitsadmin.*(/create|/addfile)")
        if st.button("Save Custom Rule"):
            if all([c_id.strip(), c_title.strip(), c_tech.strip(), c_name.strip(), c_pat.strip()]):
                try:
                    save_custom_rule({
                        "rule_id": c_id.strip(),
                        "title": c_title.strip(),
                        "tech_id": c_tech.strip(),
                        "name": c_name.strip(),
                        "tactic": c_tactic,
                        "stage": c_stage,
                        "severity": c_sev,
                        "pattern": c_pat.strip(),
                    })
                    st.success(f"Saved rule {c_id}! It is now active in the correlation engine.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Invalid rule: {exc}")
            else:
                st.warning("Fill in all fields before saving.")
