"""Declarative Sigma-style detection rule loader and evaluator."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "apt_rules.json"


def load_detection_rules(rules_path: Path = DEFAULT_RULES_PATH) -> list[dict[str, Any]]:
    """Load and compile declarative MITRE ATT&CK detection rules from JSON."""
    raw = json.loads(rules_path.read_text(encoding="utf-8"))
    compiled: list[dict[str, Any]] = []
    for r in raw:
        compiled.append({
            "rule_id": r["rule_id"],
            "title": r["title"],
            "tech_id": r["tech_id"],
            "name": r["name"],
            "tactic": r["tactic"],
            "stage": int(r["stage"]),
            "severity": r.get("severity", "MEDIUM"),
            "pattern_str": r["pattern"],
            "pattern": re.compile(r["pattern"], re.I),
        })
    return compiled


def save_custom_rule(new_rule: dict[str, Any], rules_path: Path = DEFAULT_RULES_PATH) -> list[dict[str, Any]]:
    """Validate and append a custom detection rule to the JSON rule pack."""
    re.compile(new_rule["pattern"], re.I)
    existing = json.loads(rules_path.read_text(encoding="utf-8"))
    existing.append({
        "rule_id": new_rule["rule_id"],
        "title": new_rule["title"],
        "tech_id": new_rule["tech_id"],
        "name": new_rule["name"],
        "tactic": new_rule["tactic"],
        "stage": int(new_rule["stage"]),
        "severity": new_rule.get("severity", "HIGH"),
        "pattern": new_rule["pattern"],
    })
    rules_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    return load_detection_rules(rules_path)
