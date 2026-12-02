"""Unit tests at public module seams (offline, deterministic)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from crawler import classify_lambda
from logs import normalize_cloudtrail_record, normalize_otel_s3_payload
from risk import load_rules, run_classify
from tracing import check_cloudtrail_ground_truth, check_completeness, check_manifest_ground_truth


def test_classify_lambda_agent_vs_non_agent() -> None:
    plain_kind, plain_fw, _ = classify_lambda(
        {"Description": "Plain healthcheck", "Environment": {"Variables": {"PORT": "8080"}}},
        {"actions": ["logs:PutLogEvents"]},
    )
    assert (plain_kind, plain_fw) == ("non-agent", "none")

    ai_kind, ai_fw, _ = classify_lambda(
        {"Description": "Helper", "Environment": {"Variables": {"MODEL_ID": "nova"}}},
        {"actions": ["bedrock:InvokeModel"]},
    )
    assert (ai_kind, ai_fw) == ("agent", "custom")


def test_risk_classification_safe_vs_risky(tmp_path: Path) -> None:
    inv = {
        "resources": [
            {
                "id": "safe1",
                "name": "agentcore_safe_researcher",
                "arn": "arn:aws:bedrock-agentcore:ap-southeast-2:123:runtime/safe1",
                "kind": "agent",
                "framework": "custom",
                "role_permissions_summary": {"has_wildcard_action": False},
                "guardrail_attached": True,
                "tools": ["search_docs"],
                "network_exposure": "iam-sigv4-only",
                "log_source": "otel_s3",
            },
            {
                "id": "risky1",
                "name": "agentcore_risky_ops",
                "arn": "arn:aws:bedrock-agentcore:ap-southeast-2:123:runtime/risky1",
                "kind": "agent",
                "framework": "custom",
                "role_permissions_summary": {"has_wildcard_action": True},
                "guardrail_attached": False,
                "tools": ["delete_s3_object"],
                "network_exposure": "public-unauthenticated",
                "log_source": "otel_s3",
            },
            {
                "id": "lam1",
                "name": "plain-lambda",
                "arn": "arn:aws:lambda:ap-southeast-2:123:function:plain-lambda",
                "kind": "non-agent",
                "framework": "none",
            },
        ]
    }
    inv_path = tmp_path / "inventory.json"
    rep_path = tmp_path / "risk_report.json"
    inv_path.write_text(json.dumps(inv), encoding="utf-8")

    report = run_classify(inv_path, rep_path)
    assert report["agent_count"] == 2
    assert report["risky_count"] == 1
    by_name = {a["name"]: a for a in report["assessments"]}
    assert by_name["agentcore_safe_researcher"]["risk_level"] == "non-risky"
    assert by_name["agentcore_risky_ops"]["risk_level"] == "risky"
    fired_ids = {r["rule_id"] for r in by_name["agentcore_risky_ops"]["fired_rules"]}
    assert {"RISK_IAM_WILDCARD", "RISK_NO_GUARDRAIL", "RISK_WRITE_DELETE_TOOLS", "RISK_PUBLIC_EXPOSURE"} <= fired_ids
    assert len(load_rules()) == 5


def test_log_normalization_shared_schema() -> None:
    otel_payload = {
        "resourceSpans": [{
            "scopeSpans": [{
                "spans": [{
                    "name": "agent.invoke",
                    "startTimeUnixNano": "1700000000000000000",
                    "endTimeUnixNano": "1700000000250000000",
                    "status": {"code": "STATUS_CODE_OK"},
                    "attributes": [
                        {"key": "agent.name", "value": {"stringValue": "agentcore_safe_researcher"}},
                        {"key": "outcome.detail", "value": {"stringValue": "Ready"}},
                    ],
                }]
            }]
        }]
    }
    otel_logs = normalize_otel_s3_payload("agentcore_safe_researcher", otel_payload)
    assert len(otel_logs) == 1
    assert otel_logs[0]["source"] == "otel_s3"
    assert otel_logs[0]["duration_ms"] == 250.0

    ct_log = normalize_cloudtrail_record("bedrock_managed_harness", {
        "eventName": "InvokeHarness",
        "eventTime": "2026-12-03T00:00:00Z",
        "eventSource": "bedrock-agentcore.amazonaws.com",
        "eventCategory": "Data",
    })
    assert ct_log["source"] == "cloudtrail"
    assert set(otel_logs[0].keys()) == set(ct_log.keys())


def test_trace_verifiers() -> None:
    spans = [
        {"span_id": "1", "parent_span_id": None, "attributes": {"span.kind": "stage", "stage": "discover"}},
        {"span_id": "2", "parent_span_id": "1", "attributes": {"span.kind": "aws_api", "stage": "discover", "api": "bedrock-agentcore:ListAgentRuntimes"}},
        {"span_id": "3", "parent_span_id": None, "attributes": {"span.kind": "stage", "stage": "classify"}},
        {"span_id": "4", "parent_span_id": None, "attributes": {"span.kind": "stage", "stage": "logs"}},
        {"span_id": "5", "parent_span_id": "4", "attributes": {"span.kind": "aws_api", "stage": "logs", "api": "s3:ListObjectsV2"}},
    ]
    assert check_completeness(spans)["passed"] is True

    manifest = {"resources": [{"arn": "arn:1", "kind": "agent", "framework": "custom"}]}
    inventory = {"resources": [{"arn": "arn:1", "kind": "agent", "framework": "custom"}]}
    assert check_manifest_ground_truth(manifest, inventory)["passed"] is True

    ct_mock = MagicMock()
    ct_mock.lookup_events.return_value = {"Events": [{"EventName": "ListAgentRuntimes"}]}
    c3 = check_cloudtrail_ground_truth(
        spans, ct_mock, "aws-agent-crawler-session", datetime.now(timezone.utc).isoformat(), wait_seconds=0
    )
    assert c3["passed"] is True
    assert c3["matched_operations"] == ["ListAgentRuntimes"]
