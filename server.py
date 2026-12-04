"""Executive Dashboard API & static SPA server for AWS Agent Crawler."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import webbrowser
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from risk import RULES_PATH, load_rules

ROOT_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT_DIR / "outputs"
FRONTEND_DIST_DIR = ROOT_DIR / "frontend" / "dist"


class CrawlRunRequest(BaseModel):
    wait_cloudtrail: int = Field(default=10, ge=0, le=60)


class CrawlJobManager:
    """Thread-safe runner for `run_all.py --skip-setup` triggered from the UI."""

    def __init__(self, workdir: Path = ROOT_DIR) -> None:
        self._workdir = workdir
        self._lock = threading.Lock()
        self._state: dict[str, Any] = {
            "status": "idle",
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
            "wait_cloudtrail": 10,
            "logs": [],
            "error": None,
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {**self._state, "logs": list(self._state["logs"])}

    def start(self, wait_cloudtrail: int = 10) -> dict[str, Any]:
        with self._lock:
            if self._state["status"] == "running":
                raise HTTPException(status_code=409, detail="A live crawler scan is already running.")
            self._state = {
                "status": "running",
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None,
                "exit_code": None,
                "wait_cloudtrail": wait_cloudtrail,
                "logs": [f"Starting read-only audit (run_all.py --skip-setup --wait-cloudtrail {wait_cloudtrail})..."],
                "error": None,
            }
            thread = threading.Thread(target=self._execute, args=(wait_cloudtrail,), daemon=True)
            thread.start()
            return {**self._state, "logs": list(self._state["logs"])}

    def _execute(self, wait_cloudtrail: int) -> None:
        cmd = [
            sys.executable,
            str(self._workdir / "run_all.py"),
            "--skip-setup",
            "--wait-cloudtrail",
            str(wait_cloudtrail),
        ]
        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        tail: deque[str] = deque(maxlen=120)
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(self._workdir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.rstrip()
                if not line:
                    continue
                tail.append(line)
                with self._lock:
                    self._state["logs"] = list(tail)
            exit_code = proc.wait()
            with self._lock:
                self._state["exit_code"] = exit_code
                self._state["finished_at"] = datetime.now(timezone.utc).isoformat()
                if exit_code == 0:
                    self._state["status"] = "succeeded"
                else:
                    self._state["status"] = "failed"
                    self._state["error"] = f"Crawler exited with code {exit_code}. See recent log output."
        except Exception as exc:
            with self._lock:
                self._state["status"] = "failed"
                self._state["exit_code"] = -1
                self._state["finished_at"] = datetime.now(timezone.utc).isoformat()
                self._state["error"] = str(exc)


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _remediation_hint(rule_id: str) -> str:
    hints = {
        "RISK_IAM_WILDCARD": "Replace wildcard (*) IAM policy with least-privilege scoped Bedrock & S3 actions.",
        "RISK_NO_GUARDRAIL": "Attach an Amazon Bedrock Guardrail (ApplyGuardrail) to filter prompt injection and jailbreaks.",
        "RISK_WRITE_DELETE_TOOLS": "Restrict toolset to read-only operations or add human-in-the-loop approval before mutations.",
        "RISK_PUBLIC_EXPOSURE": "Enforce iam-sigv4-only or Cognito/API authorizer boundary before runtime invocation.",
        "RISK_NO_LOGGING": "Enable OpenTelemetry S3 trace export (custom) or CloudTrail data events (managed).",
    }
    return hints.get(rule_id, "Review agent configuration and enforce least-privilege controls.")


def _build_attack_paths(
    resources: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Derive Wiz-style toxic combination attack paths strictly from risky agent assessments."""
    by_arn = {r.get("arn"): r for r in resources}
    paths: list[dict[str, Any]] = []
    for item in assessments:
        if item.get("risk_level") != "risky":
            continue
        res = by_arn.get(item.get("arn"), {})
        fired = {r["rule_id"]: r for r in item.get("fired_rules", [])}
        steps: list[dict[str, Any]] = []
        ordered_specs = [
            ("RISK_PUBLIC_EXPOSURE", "Entry Vector", res.get("network_exposure") or "public"),
            ("RISK_NO_GUARDRAIL", "Missing Defense", "No Bedrock Guardrail"),
            ("RISK_WRITE_DELETE_TOOLS", "Toxic Capability", ", ".join(res.get("tools") or []) or "Write/Delete Tools"),
            ("RISK_IAM_WILDCARD", "Blast Radius", "IAM Action: * (Admin-level)"),
            ("RISK_NO_LOGGING", "Blind Spot", "No Audit Logging"),
        ]
        for rule_id, stage_label, detail in ordered_specs:
            rule = fired.get(rule_id)
            if rule:
                steps.append({
                    "rule_id": rule_id,
                    "stage": stage_label,
                    "title": rule["title"],
                    "detail": detail,
                    "severity": rule["severity"],
                    "owasp_id": rule["owasp_id"],
                    "atlas_ids": rule.get("atlas_ids", []),
                })
        paths.append({
            "agent_id": item.get("id"),
            "agent_name": item.get("name"),
            "arn": item.get("arn"),
            "framework": item.get("framework"),
            "fired_count": item.get("fired_count", len(steps)),
            "steps": steps,
        })
    return paths


def _build_governance_matrix(
    rules: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aggregate rule compliance status across discovered agents."""
    fired_by_rule: dict[str, list[dict[str, Any]]] = {}
    for assessment in assessments:
        for rule in assessment.get("fired_rules", []):
            fired_by_rule.setdefault(rule["rule_id"], []).append({
                "agent_name": assessment["name"],
                "agent_arn": assessment["arn"],
                "observed_value": rule.get("observed_value"),
            })
    matrix: list[dict[str, Any]] = []
    agent_count = len(assessments)
    for rule in rules:
        hits = fired_by_rule.get(rule["id"], [])
        matrix.append({
            "rule_id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "owasp_id": rule["owasp_id"],
            "owasp_name": rule["owasp_name"],
            "atlas_ids": rule.get("atlas_ids", []),
            "reason": rule["reason"],
            "evaluated_agents": agent_count,
            "failing_agents": hits,
            "fail_count": len(hits),
            "status": "violated" if hits else "compliant",
        })
    return matrix


def _summarize_trace(trace_data: dict[str, Any] | None) -> dict[str, Any] | None:
    if not trace_data:
        return None
    spans = trace_data.get("spans") or []
    stages: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for sp in spans:
        attrs = sp.get("attributes") or {}
        if attrs.get("span.kind") == "stage":
            stages.append({
                "stage": attrs.get("stage"),
                "duration_ms": sp.get("duration_ms", 0),
                "result_count": attrs.get("result_count"),
                "status": sp.get("status"),
            })
        if sp.get("status") == "ERROR":
            errors.append({
                "name": sp.get("name"),
                "stage": attrs.get("stage"),
                "api": attrs.get("api"),
                "error": attrs.get("error") or sp.get("status_description"),
            })
    return {
        "started_at": trace_data.get("started_at"),
        "finished_at": trace_data.get("finished_at"),
        "span_count": trace_data.get("span_count", len(spans)),
        "stages": stages,
        "error_count": len(errors),
        "errors": errors,
    }


def _normalize_trace_spans(trace_data: dict[str, Any] | None) -> dict[str, Any]:
    if not trace_data or not trace_data.get("spans"):
        return {"started_at": None, "finished_at": None, "span_count": 0, "total_duration_ms": 0, "spans": []}
    raw_spans = trace_data["spans"]
    min_start = min(int(s.get("start_time_ns", 0)) for s in raw_spans)
    max_end = max(int(s.get("end_time_ns", 0)) for s in raw_spans)
    total_ms = round(max(1, max_end - min_start) / 1_000_000, 2)
    normalized: list[dict[str, Any]] = []
    for sp in sorted(raw_spans, key=lambda item: int(item.get("start_time_ns", 0))):
        attrs = sp.get("attributes") or {}
        start_ns = int(sp.get("start_time_ns", 0))
        normalized.append({
            "name": sp.get("name"),
            "trace_id": sp.get("trace_id"),
            "span_id": sp.get("span_id"),
            "parent_span_id": sp.get("parent_span_id"),
            "relative_start_ms": round(max(0, start_ns - min_start) / 1_000_000, 2),
            "duration_ms": sp.get("duration_ms", 0.0),
            "status": sp.get("status", "OK"),
            "status_description": sp.get("status_description", ""),
            "span_kind": attrs.get("span.kind", "unknown"),
            "stage": attrs.get("stage", "unknown"),
            "api": attrs.get("api"),
            "resource_id": attrs.get("resource_id"),
            "result_count": attrs.get("result_count"),
            "error": attrs.get("error"),
            "attributes": attrs,
        })
    return {
        "started_at": trace_data.get("started_at"),
        "finished_at": trace_data.get("finished_at"),
        "span_count": trace_data.get("span_count", len(normalized)),
        "total_duration_ms": total_ms,
        "spans": normalized,
    }


def create_app(
    outputs_dir: Path = OUTPUT_DIR,
    rules_path: Path = RULES_PATH,
    dist_dir: Path = FRONTEND_DIST_DIR,
    job_manager: CrawlJobManager | None = None,
) -> FastAPI:
    """Create the FastAPI application serving live crawler telemetry & UI."""
    app = FastAPI(title="AWS Agent Crawler — Executive Dashboard", version="1.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    jobs = job_manager or CrawlJobManager(ROOT_DIR)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "outputs_dir": str(outputs_dir),
            "has_inventory": (outputs_dir / "inventory.json").exists(),
            "dist_ready": (dist_dir / "index.html").exists(),
        }

    @app.get("/api/overview")
    def get_overview() -> dict[str, Any]:
        manifest = _read_json(outputs_dir / "manifest.json")
        inventory = _read_json(outputs_dir / "inventory.json")
        risk_report = _read_json(outputs_dir / "risk_report.json")
        logs_data = _read_json(outputs_dir / "logs.json")
        verification = _read_json(outputs_dir / "verification.json")
        trace_data = _read_json(outputs_dir / "crawler_trace.json")
        rules = load_rules(rules_path) if rules_path.exists() else []

        resources = (inventory or {}).get("resources", [])
        assessments = (risk_report or {}).get("assessments", [])
        agent_count = (risk_report or {}).get("agent_count", sum(1 for r in resources if r.get("kind") == "agent"))
        risky_count = (risk_report or {}).get("risky_count", sum(1 for a in assessments if a.get("risk_level") == "risky"))
        compliant_agents = max(0, agent_count - risky_count)

        severity_counts = {"high": 0, "medium": 0, "low": 0}
        remediation_queue: list[dict[str, Any]] = []
        for assessment in assessments:
            for rule in assessment.get("fired_rules", []):
                sev = str(rule.get("severity", "medium")).lower()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
                remediation_queue.append({
                    "agent_id": assessment["id"],
                    "agent_name": assessment["name"],
                    "agent_arn": assessment["arn"],
                    "rule_id": rule["rule_id"],
                    "title": rule["title"],
                    "severity": sev,
                    "owasp_id": rule["owasp_id"],
                    "owasp_name": rule["owasp_name"],
                    "atlas_ids": rule.get("atlas_ids", []),
                    "reason": rule["reason"],
                    "remediation": _remediation_hint(rule["rule_id"]),
                })
        severity_rank = {"high": 0, "medium": 1, "low": 2}
        remediation_queue.sort(key=lambda r: severity_rank.get(r["severity"], 9))

        total_rule_checks = agent_count * len(rules)
        total_fired = sum(severity_counts.values())
        passed_rule_checks = max(0, total_rule_checks - total_fired)

        return {
            "environment": {
                "account_id": (manifest or {}).get("account_id") or "748862858542",
                "region": (inventory or {}).get("region") or (manifest or {}).get("region") or "ap-southeast-2",
                "readonly_role": (manifest or {}).get("readonly_role_name") or "aws-agent-crawler-readonly",
                "bucket": (manifest or {}).get("bucket"),
                "trail_name": (manifest or {}).get("trail_name"),
                "guardrail_id": (manifest or {}).get("guardrail_id"),
                "discovered_at": (inventory or {}).get("discovered_at"),
                "classified_at": (risk_report or {}).get("classified_at"),
                "collected_at": (logs_data or {}).get("collected_at"),
                "verified_at": (verification or {}).get("verified_at"),
            },
            "posture": {
                "total_resources": (inventory or {}).get("total_resources", len(resources)),
                "agent_count": agent_count,
                "non_agent_count": (inventory or {}).get("non_agent_count", sum(1 for r in resources if r.get("kind") != "agent")),
                "compliant_agents": compliant_agents,
                "risky_agents": risky_count,
                "compliance_pct": round((compliant_agents / agent_count) * 100) if agent_count else 100,
                "total_rule_checks": total_rule_checks,
                "passed_rule_checks": passed_rule_checks,
                "rule_pass_pct": round((passed_rule_checks / total_rule_checks) * 100) if total_rule_checks else 100,
                "total_findings": total_fired,
                "severity_counts": severity_counts,
            },
            "manifest": manifest,
            "inventory": inventory,
            "risk_report": risk_report,
            "logs": logs_data,
            "verification": verification,
            "trace_summary": _summarize_trace(trace_data),
            "attack_paths": _build_attack_paths(resources, assessments),
            "governance_matrix": _build_governance_matrix(rules, assessments),
            "remediation_queue": remediation_queue,
        }

    @app.get("/api/trace")
    def get_trace() -> dict[str, Any]:
        return _normalize_trace_spans(_read_json(outputs_dir / "crawler_trace.json"))

    @app.get("/api/run-status")
    def get_run_status() -> dict[str, Any]:
        return jobs.snapshot()

    @app.post("/api/run-crawler")
    def run_crawler(payload: CrawlRunRequest | None = None) -> dict[str, Any]:
        req = payload or CrawlRunRequest()
        return jobs.start(wait_cloudtrail=req.wait_cloudtrail)

    assets_dir = dist_dir / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa_fallback(full_path: str) -> Any:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API route not found")
        candidate = dist_dir / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        index_file = dist_dir / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        raise HTTPException(
            status_code=503,
            detail="Frontend bundle not built yet. Run `npm --prefix frontend run build` first.",
        )

    return app


app = create_app()


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the AWS Agent Crawler Executive Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument("--open", action="store_true", help="Open dashboard in default browser")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}"
    print(f"AWS Agent Crawler Executive Dashboard -> {url}")
    if args.open:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
