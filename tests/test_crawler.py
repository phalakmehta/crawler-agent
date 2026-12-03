"""Unit tests at public module seams (offline, deterministic)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from crawler import classify_lambda
from logs import collect_cloudwatch_performance, normalize_cloudtrail_record, normalize_otel_s3_payload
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
                        {"key": "gen_ai.request.model", "value": {"stringValue": "apac.amazon.nova-micro-v1:0"}},
                        {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                        {"key": "gen_ai.usage.input_tokens", "value": {"intValue": 18}},
                        {"key": "gen_ai.usage.output_tokens", "value": {"intValue": 12}},
                        {"key": "gen_ai.response.finish_reasons", "value": {"arrayValue": {"values": [{"stringValue": "end_turn"}]}}},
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
    assert otel_logs[0]["model_id"] == "apac.amazon.nova-micro-v1:0"
    assert otel_logs[0]["input_tokens"] == 18
    assert otel_logs[0]["output_tokens"] == 12
    assert otel_logs[0]["finish_reason"] == "end_turn"

    ct_log = normalize_cloudtrail_record("bedrock_managed_harness", {
        "eventName": "InvokeHarness",
        "eventTime": "2026-12-03T00:00:00Z",
        "eventSource": "bedrock-agentcore.amazonaws.com",
        "eventCategory": "Data",
    })
    assert ct_log["source"] == "cloudtrail"
    assert ct_log["input_tokens"] is None
    assert ct_log["output_tokens"] is None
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


def test_collect_cloudwatch_performance_custom_and_managed() -> None:
    cw_mock = MagicMock()
    agents = [
        {"id": "managed-1", "name": "bedrock_managed_harness", "arn": "arn:managed", "framework": "managed"},
        {"id": "custom-1", "name": "agentcore_safe_researcher", "arn": "arn:custom", "framework": "custom"},
    ]
    otel_logs = [
        {
            "agent_name": "agentcore_safe_researcher",
            "source": "otel_s3",
            "model_id": "apac.amazon.nova-micro-v1:0",
            "input_tokens": 10,
            "output_tokens": 6,
            "duration_ms": 1200.0,
        },
        {
            "agent_name": "agentcore_safe_researcher",
            "source": "otel_s3",
            "model_id": "apac.amazon.nova-micro-v1:0",
            "input_tokens": 14,
            "output_tokens": 8,
            "duration_ms": 1400.0,
        },
    ]

    def list_metrics_side_effect(Namespace: str) -> dict:
        if Namespace == "AWS/Bedrock-AgentCore":
            return {
                "Metrics": [
                    {"Namespace": Namespace, "MetricName": "Invocations", "Dimensions": [{"Name": "HarnessId", "Value": "arn:managed"}, {"Name": "Operation", "Value": "InvokeAgentRuntime"}]},
                    {"Namespace": Namespace, "MetricName": "Latency", "Dimensions": [{"Name": "HarnessId", "Value": "arn:managed"}, {"Name": "Operation", "Value": "InvokeAgentRuntime"}]},
                    {"Namespace": Namespace, "MetricName": "Latency", "Dimensions": [{"Name": "Resource", "Value": "arn:custom"}, {"Name": "Operation", "Value": "InvokeAgentRuntime"}]},
                ]
            }
        if Namespace == "bedrock-agentcore":
            return {
                "Metrics": [
                    {"Namespace": Namespace, "MetricName": "gen_ai.client.token.usage", "Dimensions": [{"Name": "gen_ai.request.model", "Value": "apac.amazon.nova-micro-v1:0"}, {"Name": "gen_ai.token.type", "Value": "input"}]},
                    {"Namespace": Namespace, "MetricName": "gen_ai.client.token.usage", "Dimensions": [{"Name": "gen_ai.request.model", "Value": "apac.amazon.nova-micro-v1:0"}, {"Name": "gen_ai.token.type", "Value": "output"}]},
                    {"Namespace": Namespace, "MetricName": "gen_ai.client.operation.duration", "Dimensions": [{"Name": "gen_ai.request.model", "Value": "apac.amazon.nova-micro-v1:0"}]},
                ]
            }
        return {"Metrics": []}

    def get_stats_side_effect(**kwargs: object) -> dict:
        name = kwargs["MetricName"]
        dims = {d["Name"]: d["Value"] for d in kwargs["Dimensions"]}  # type: ignore[index]
        if name == "Invocations":
            return {"Datapoints": [{"Sum": 6.0, "SampleCount": 6.0}]}
        if name == "Latency" and dims.get("HarnessId") == "arn:managed":
            return {"Datapoints": [{"Sum": 10500.0, "SampleCount": 6.0}]}
        if name == "Latency" and dims.get("Resource") == "arn:custom":
            return {"Datapoints": [{"Sum": 6000.0, "SampleCount": 2.0}]}
        if name == "gen_ai.client.token.usage" and dims.get("gen_ai.token.type") == "input":
            return {"Datapoints": [{"Sum": 130.0, "SampleCount": 5.0}]}
        if name == "gen_ai.client.token.usage" and dims.get("gen_ai.token.type") == "output":
            return {"Datapoints": [{"Sum": 35.0, "SampleCount": 5.0}]}
        if name == "gen_ai.client.operation.duration":
            return {"Datapoints": [{"Sum": 4.95, "SampleCount": 5.0}]}
        return {"Datapoints": []}

    cw_mock.list_metrics.side_effect = list_metrics_side_effect
    cw_mock.get_metric_statistics.side_effect = get_stats_side_effect

    perf = collect_cloudwatch_performance(cw_mock, agents, otel_logs)
    managed = perf["bedrock_managed_harness"]
    assert managed["invocations"] == 6
    assert managed["avg_latency_ms"] == 1750.0
    assert managed["model_id"] == "apac.amazon.nova-micro-v1:0"
    assert managed["avg_input_tokens"] == 26.0
    assert managed["avg_output_tokens"] == 7.0
    assert managed["avg_llm_duration_ms"] == 990.0

    custom = perf["agentcore_safe_researcher"]
    assert custom["invocations"] == 2
    assert custom["avg_latency_ms"] == 3000.0
    assert custom["avg_input_tokens"] == 12.0
    assert custom["avg_output_tokens"] == 7.0
    assert custom["total_input_tokens"] == 24
