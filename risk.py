"""Evaluate discovered agents against risk_rules.yaml (OWASP Agentic + MITRE ATLAS)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

RULES_PATH = Path(__file__).resolve().parent / "risk_rules.yaml"

OPERATORS = {
    "equals": lambda actual, expected: actual == expected,
    "not_equals": lambda actual, expected: actual != expected,
    "contains": lambda actual, expected: expected in (actual or []),
}


def load_rules(rules_path: Path = RULES_PATH) -> list[dict[str, Any]]:
    """Load risk rules from YAML."""
    data = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
    return list(data.get("rules", []))


def _derive_features(record: dict[str, Any]) -> dict[str, Any]:
    """Compute uniform rule evaluation fields from a normalized ResourceRecord."""
    tools = [str(t).lower() for t in (record.get("tools") or [])]
    write_markers = ("write", "delete", "remove", "put", "drop", "modify", "update")
    has_write = any(any(marker in t for marker in write_markers) for t in tools)
    perm_summary = record.get("role_permissions_summary") or {}
    return {
        **record,
        "iam_wildcard_actions": bool(perm_summary.get("has_wildcard_action", False)),
        "has_write_or_delete_tool": has_write,
    }


def evaluate_agent(record: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate one agent record against all YAML rules."""
    features = _derive_features(record)
    fired: list[dict[str, Any]] = []
    for rule in rules:
        op_fn = OPERATORS.get(rule.get("operator", "equals"))
        if op_fn is None:
            raise ValueError(f"Unsupported operator in rule {rule['id']}: {rule.get('operator')}")
        actual = features.get(rule["field"])
        if op_fn(actual, rule["value"]):
            fired.append({
                "rule_id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "owasp_id": rule["owasp_id"],
                "owasp_name": rule["owasp_name"],
                "atlas_ids": rule.get("atlas_ids", []),
                "observed_value": actual,
                "reason": rule["reason"],
            })

    is_risky = any(item["severity"].lower() == "high" for item in fired)
    return {
        "id": record["id"],
        "name": record["name"],
        "arn": record["arn"],
        "framework": record.get("framework"),
        "risk_level": "risky" if is_risky else "non-risky",
        "fired_count": len(fired),
        "fired_rules": fired,
    }


def run_classify(
    inventory_path: Path,
    report_path: Path,
    rules_path: Path = RULES_PATH,
    tracer: Any = None,
) -> dict[str, Any]:
    """Classify every discovered agent in inventory.json and write outputs/risk_report.json."""
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    rules = load_rules(rules_path)
    agents = [r for r in inventory.get("resources", []) if r.get("kind") == "agent"]

    if tracer:
        with tracer.stage("classify") as span:
            assessments = [evaluate_agent(a, rules) for a in agents]
            span.set_attribute("result_count", len(assessments))
            span.set_attribute("risky_count", sum(1 for a in assessments if a["risk_level"] == "risky"))
    else:
        assessments = [evaluate_agent(a, rules) for a in agents]

    report = {
        "classified_at": datetime.now(timezone.utc).isoformat(),
        "rules_loaded": len(rules),
        "agent_count": len(assessments),
        "risky_count": sum(1 for a in assessments if a["risk_level"] == "risky"),
        "assessments": assessments,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
