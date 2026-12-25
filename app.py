"""Streamlit Dashboard for Real-Data Cyber Threat Intelligence & APT Behaviour Analysis."""

from __future__ import annotations

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.db import (
    get_connection,
    get_db_counts,
    get_sync_summary,
    load_ioc_lookup,
    load_mitre_groups,
)
from src.engine import analyze_telemetry, export_stix21_bundle
from src.feeds import FREE_FEEDS, lookup_optional_apis, sync_all_feeds, sync_single_feed
from src.telemetry import load_otrf_apt29_day1, parse_uploaded_bytes, scan_live_pc_readonly

st.set_page_config(
    page_title="APT Behaviour Analysis | Team 8 CTI",
    page_icon="🛡️",
    layout="wide",
)

conn = get_connection()

st.title("🛡️ Advanced Persistent Threat (APT) Behaviour Analysis")
st.caption(
    "Real-Data Cyber Threat Intelligence Platform (Team 8, B.E. CSE Cyber Security) — "
    "Live OSINT Feeds • OTRF APT29 Telemetry • MITRE ATT&CK • NetworkX Graph • IsolationForest • STIX 2.1"
)

# Sidebar KPIs
counts = get_db_counts(conn)
with st.sidebar:
    st.header("Live SQLite Threat Store")
    st.metric("Live IOCs (IP/Domain/URL/CIDR)", f"{counts['iocs']:,}")
    st.metric("MITRE ATT&CK Techniques", f"{counts['techniques']:,}")
    st.metric("MITRE APT Groups", f"{counts['groups']:,}")
    st.metric("CISA KEV CVEs", f"{counts['kevs']:,}")
    st.metric("Synced Feeds (HTTP 200)", f"{counts['feeds_synced']} / {len(FREE_FEEDS)}")
    st.divider()
    st.info(
        "100% real-data mode: zero hardcoded/fake alerts. "
        "Click **Sync All Live Feeds** in Tab 1 to pull fresh OSINT intelligence."
    )


def _plot_attack_graph(graph: nx.DiGraph) -> go.Figure:
    """Render NetworkX multi-stage attack graph cleanly with Plotly."""
    pos = nx.spring_layout(graph, seed=42, k=0.9)
    edge_x, edge_y = [], []
    for u, v in graph.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x, y=edge_y,
        line=dict(width=1.2, color="#94A3B8"),
        hoverinfo="none",
        mode="lines",
    )

    color_map = {"host": "#0EA5E9", "user": "#10B981", "ttp": "#F59E0B", "ioc": "#EF4444"}
    node_x, node_y, node_text, node_color = [], [], [], []
    for node, attrs in graph.nodes(data=True):
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)
        node_text.append(node)
        node_color.append(color_map.get(attrs.get("kind", "host"), "#64748B"))

    node_trace = go.Scatter(
        x=node_x, y=node_y,
        mode="markers+text",
        text=node_text,
        textposition="top center",
        hoverinfo="text",
        marker=dict(size=16, color=node_color, line=dict(width=1.5, color="#0F172A")),
    )

    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        showlegend=False,
        margin=dict(l=10, r=10, t=20, b=10),
        height=460,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
    )
    return fig


def _render_analysis_results(analysis: dict, source_label: str) -> None:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("APT Behaviour Score", f"{analysis['apt_score']} / 100")
    c2.metric("Matched Live IOCs", len(analysis["ioc_hits"]))
    c3.metric("ATT&CK TTPs Detected", len(analysis["techniques_observed"]))
    c4.metric("Kill-Chain Tactics", len(analysis["tactics_observed"]))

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
            fig = px.bar(tactic_counts, x="Tactic", y="Hits", color="Tactic")
            fig.update_layout(showlegend=False, height=420, margin=dict(l=10, r=10, t=10, b=10))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No MITRE ATT&CK behavioural rules triggered.")

    st.subheader("APT Group Attribution Ranking (MITRE ATT&CK STIX Overlap)")
    if not analysis["group_matches"].empty:
        st.dataframe(analysis["group_matches"], use_container_width=True)
    elif counts["groups"] == 0:
        st.warning("Sync **MITRE ATT&CK Enterprise (STIX 2.1)** in Tab 1 to enable real APT group attribution.")
    else:
        st.info("No matching MITRE APT group profiles for the observed techniques.")

    t1, t2, t3 = st.tabs(["Matched TTP Events", "Matched Live IOCs", "IsolationForest Host Anomalies"])
    with t1:
        st.dataframe(analysis["ttp_hits"], use_container_width=True)
    with t2:
        st.dataframe(analysis["ioc_hits"], use_container_width=True)
    with t3:
        st.dataframe(analysis["anomalies"], use_container_width=True)

    stix_json = export_stix21_bundle(analysis, source_name=source_label)
    st.download_button(
        "⬇️ Export STIX 2.1 JSON Report",
        data=stix_json,
        file_name=f"stix21_report_{source_label.replace(' ', '_')}.json",
        mime="application/json",
    )


tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "1️⃣ Live OSINT Feeds",
    "2️⃣ APT29 / Log Analyzer",
    "3️⃣ Live PC Scan (Read-Only)",
    "4️⃣ Optional API Lookup",
    "5️⃣ MITRE & KEV Explorer",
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
