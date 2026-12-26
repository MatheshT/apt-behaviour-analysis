"""Optional real-time SOC webhook alert dispatcher (Slack / Discord / Teams / generic JSON)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests


def build_alert_payload(analysis: dict[str, Any], source_name: str) -> dict[str, Any]:
    """Build a structured SOC alert payload from real analysis results."""
    groups_df = analysis.get("group_matches")
    top_group = "Unattributed"
    if groups_df is not None and not groups_df.empty:
        r0 = groups_df.iloc[0]
        top_group = f"{r0['group_name']} ({r0['similarity_score']}%)"

    summary_text = (
        f"[APT-Sentinel Alert] Source: {source_name} | "
        f"Score: {analysis.get('apt_score', 0)}/100 ({analysis.get('severity', 'LOW')}) | "
        f"Top APT: {top_group} | "
        f"TTPs: {', '.join(analysis.get('techniques_observed', [])[:8]) or 'None'}"
    )
    return {
        "text": summary_text,
        "content": summary_text,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source_name,
        "apt_score": analysis.get("apt_score", 0),
        "severity": analysis.get("severity", "LOW"),
        "top_group": top_group,
        "tactics": analysis.get("tactics_observed", []),
        "techniques": analysis.get("techniques_observed", []),
    }


def send_webhook_alert(webhook_url: str, analysis: dict[str, Any], source_name: str) -> dict[str, Any]:
    """Send alert JSON to a user-supplied webhook URL."""
    url = webhook_url.strip()
    if not url.startswith(("https://", "http://")):
        return {"ok": False, "error": "Webhook URL must start with http:// or https://"}
    payload = build_alert_payload(analysis, source_name)
    try:
        resp = requests.post(url, json=payload, timeout=10)
        return {"ok": resp.ok, "status_code": resp.status_code, "error": "" if resp.ok else resp.text[:200]}
    except Exception as exc:
        return {"ok": False, "status_code": 0, "error": str(exc)}
