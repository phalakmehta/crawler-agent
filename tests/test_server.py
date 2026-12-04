"""Unit tests for the Executive Dashboard FastAPI server seams (offline)."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from server import CrawlJobManager, create_app


def _seed_outputs(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "manifest.json").write_text(json.dumps({
        "account_id": "748862858542",
        "region": "ap-southeast-2",
        "bucket": "test-bucket",
        "trail_name": "test-trail",
        "guardrail_id": "gr-123",
        "readonly_role_name": "aws-agent-crawler-readonly",
        "resources": [],
    }), encoding="utf-8")
    (out_dir / "inventory.json").write_text(json.dumps({
        "discovered_at": "2026-12-03T11:53:48+00:00",
        "region": "ap-southeast-2",
        "registry_probe": {"available": False, "note": "AccessDeniedException"},
        "total_resources": 3,
        "agent_count": 2,
        "non_agent_count": 1,
        "resources": [
            {
                "id": "safe-1",
                "name": "agent_safe",
                "arn": "arn:safe",
                "region": "ap-southeast-2",
                "resource_type": "bedrock-agentcore-harness",
                "kind": "agent",
                "framework": "managed",
                "decision_reason": "Managed Harness",
                "iam_role": "arn:role/safe",
                "role_permissions_summary": {"has_wildcard_action": False, "actions": ["bedrock:InvokeModel"]},
                "guardrail_attached": True,
                "tools": ["lookup_policy"],
                "network_exposure": "iam-sigv4-only",
                "log_source": "cloudtrail",
            },
            {
                "id": "risky-1",
                "name": "agent_risky",
                "arn": "arn:risky",
                "region": "ap-southeast-2",
                "resource_type": "bedrock-agentcore-runtime",
                "kind": "agent",
                "framework": "custom",
                "decision_reason": "Custom Runtime",
                "iam_role": "arn:role/risky",
                "role_permissions_summary": {"has_wildcard_action": True, "actions": ["*"]},
                "guardrail_attached": False,
                "tools": ["delete_s3_object"],
                "network_exposure": "public-unauthenticated",
                "log_source": "otel_s3",
            },
            {
                "id": "lam-1",
                "name": "plain-lambda",
                "arn": "arn:lam",
                "region": "ap-southeast-2",
                "resource_type": "lambda-function",
                "kind": "non-agent",
                "framework": "none",
                "decision_reason": "Plain Lambda",
                "tools": [],
                "network_exposure": "iam-sigv4-only",
                "log_source": "none",
            },
        ],
    }), encoding="utf-8")
    (out_dir / "risk_report.json").write_text(json.dumps({
        "classified_at": "2026-12-03T11:53:49+00:00",
        "rules_loaded": 5,
        "agent_count": 2,
        "risky_count": 1,
        "assessments": [
            {"id": "safe-1", "name": "agent_safe", "arn": "arn:safe", "framework": "managed", "risk_level": "non-risky", "fired_count": 0, "fired_rules": []},
            {
                "id": "risky-1",
                "name": "agent_risky",
                "arn": "arn:risky",
                "framework": "custom",
                "risk_level": "risky",
                "fired_count": 2,
                "fired_rules": [
                    {
                        "rule_id": "RISK_IAM_WILDCARD",
                        "title": "Over-privileged IAM role with wildcard actions",
                        "severity": "high",
                        "owasp_id": "ASI03",
                        "owasp_name": "Identity and Privilege Abuse",
                        "atlas_ids": ["AML.T0053"],
                        "observed_value": True,
                        "reason": "Wildcard IAM.",
                    },
                    {
                        "rule_id": "RISK_PUBLIC_EXPOSURE",
                        "title": "Public or unauthenticated input exposure",
                        "severity": "medium",
                        "owasp_id": "ASI01",
                        "owasp_name": "Agent Goal Hijack",
                        "atlas_ids": ["AML.T0051"],
                        "observed_value": "public-unauthenticated",
                        "reason": "Public input.",
                    },
                ],
            },
        ],
    }), encoding="utf-8")
    (out_dir / "logs.json").write_text(json.dumps({
        "collected_at": "2026-12-03T11:54:13+00:00",
        "total_log_entries": 1,
        "performance_summary": {},
        "notes": {},
        "logs": [],
    }), encoding="utf-8")
    (out_dir / "verification.json").write_text(json.dumps({
        "verified_at": "2026-12-03T11:54:32+00:00",
        "all_passed": True,
        "checks": [{"name": "completeness", "passed": True, "reason": "OK"}],
    }), encoding="utf-8")
    (out_dir / "crawler_trace.json").write_text(json.dumps({
        "started_at": "2026-12-03T11:53:29+00:00",
        "finished_at": "2026-12-03T11:54:13+00:00",
        "span_count": 2,
        "spans": [
            {
                "name": "stage.discover",
                "trace_id": "t1",
                "span_id": "s1",
                "parent_span_id": None,
                "start_time_ns": 1000000000,
                "end_time_ns": 2000000000,
                "duration_ms": 1000.0,
                "status": "OK",
                "status_description": "",
                "attributes": {"span.kind": "stage", "stage": "discover", "result_count": 3},
            },
            {
                "name": "aws.agent-registry:ListRegistries",
                "trace_id": "t1",
                "span_id": "s2",
                "parent_span_id": "s1",
                "start_time_ns": 1200000000,
                "end_time_ns": 1500000000,
                "duration_ms": 300.0,
                "status": "ERROR",
                "status_description": "AccessDeniedException",
                "attributes": {"span.kind": "aws_api", "stage": "discover", "api": "agent-registry:ListRegistries", "error": "AccessDeniedException"},
            },
        ],
    }), encoding="utf-8")


def test_overview_and_trace_endpoints(tmp_path: Path) -> None:
    out_dir = tmp_path / "outputs"
    _seed_outputs(out_dir)
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").write_text("<html><body>Dashboard</body></html>", encoding="utf-8")

    client = TestClient(create_app(outputs_dir=out_dir, dist_dir=dist_dir))

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["has_inventory"] is True

    overview = client.get("/api/overview")
    assert overview.status_code == 200
    body = overview.json()
    assert body["posture"]["compliant_agents"] == 1
    assert body["posture"]["risky_agents"] == 1
    assert body["posture"]["compliance_pct"] == 50
    assert body["posture"]["severity_counts"]["high"] == 1
    assert body["posture"]["severity_counts"]["medium"] == 1
    assert len(body["attack_paths"]) == 1
    assert body["attack_paths"][0]["agent_name"] == "agent_risky"
    assert [s["rule_id"] for s in body["attack_paths"][0]["steps"]] == ["RISK_PUBLIC_EXPOSURE", "RISK_IAM_WILDCARD"]
    assert body["remediation_queue"][0]["severity"] == "high"
    assert body["trace_summary"]["error_count"] == 1

    trace = client.get("/api/trace")
    assert trace.status_code == 200
    tbody = trace.json()
    assert tbody["span_count"] == 2
    assert tbody["spans"][0]["relative_start_ms"] == 0.0
    assert tbody["spans"][1]["relative_start_ms"] == 200.0
    assert tbody["spans"][1]["status"] == "ERROR"

    spa = client.get("/")
    assert spa.status_code == 200
    assert "Dashboard" in spa.text


def test_run_status_and_conflict_guard(tmp_path: Path) -> None:
    out_dir = tmp_path / "outputs"
    _seed_outputs(out_dir)
    jobs = CrawlJobManager(tmp_path)
    app = create_app(outputs_dir=out_dir, dist_dir=tmp_path / "missing_dist", job_manager=jobs)
    client = TestClient(app)

    status = client.get("/api/run-status")
    assert status.status_code == 200
    assert status.json()["status"] == "idle"
