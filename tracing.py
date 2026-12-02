"""OpenTelemetry self-tracing helper and 3-check trace verifier."""

from __future__ import annotations

import json
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import Status, StatusCode

EXPECTED_STAGES = ("discover", "classify", "logs")
# Control-plane APIs not logged as individual CloudTrail management events or skipped when denied
CLOUDTRAIL_IGNORED_PREFIXES = ("s3:ListObjects", "s3:GetObject")


class _InMemoryJsonExporter(SpanExporter):
    """Collects finished OpenTelemetry spans as clean JSON-serializable dicts."""

    def __init__(self) -> None:
        self.spans: list[dict[str, Any]] = []

    def export(self, spans: Any) -> SpanExportResult:
        for span in spans:
            self.spans.append(_span_to_dict(span))
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


def _span_to_dict(span: ReadableSpan) -> dict[str, Any]:
    ctx = span.get_span_context()
    parent = span.parent
    return {
        "name": span.name,
        "trace_id": format(ctx.trace_id, "032x"),
        "span_id": format(ctx.span_id, "016x"),
        "parent_span_id": format(parent.span_id, "016x") if parent else None,
        "start_time_ns": span.start_time,
        "end_time_ns": span.end_time,
        "duration_ms": round(((span.end_time or 0) - (span.start_time or 0)) / 1_000_000, 2),
        "status": span.status.status_code.name,
        "status_description": span.status.description or "",
        "attributes": dict(span.attributes or {}),
    }


class CrawlerTracer:
    """Wraps crawler stages and AWS API calls in OpenTelemetry spans."""

    def __init__(self, service_name: str = "aws-agent-crawler") -> None:
        self.started_at = datetime.now(timezone.utc)
        self.exporter = _InMemoryJsonExporter()
        self.provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
        self.provider.add_span_processor(SimpleSpanProcessor(self.exporter))
        self.tracer = self.provider.get_tracer(service_name)
        self.api_errors: list[dict[str, str]] = []

    @contextmanager
    def stage(self, stage_name: str) -> Iterator[Any]:
        """Trace a top-level pipeline stage."""
        with self.tracer.start_as_current_span(f"stage.{stage_name}") as span:
            span.set_attribute("span.kind", "stage")
            span.set_attribute("stage", stage_name)
            try:
                yield span
                span.set_status(Status(StatusCode.OK))
            except Exception as exc:
                span.set_attribute("error", str(exc))
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                raise

    def call_aws(
        self,
        stage_name: str,
        api_name: str,
        fn: Callable[[], Any],
        resource_id: str = "*",
        count_fn: Callable[[Any], int] | None = None,
        default: Any = None,
    ) -> tuple[Any, str | None]:
        """Invoke an AWS SDK call inside a traced OTel span; record errors without crashing."""
        with self.tracer.start_as_current_span(f"aws.{api_name}") as span:
            span.set_attribute("span.kind", "aws_api")
            span.set_attribute("stage", stage_name)
            span.set_attribute("api", api_name)
            span.set_attribute("resource_id", resource_id)
            try:
                result = fn()
                count = count_fn(result) if count_fn is not None else (len(result) if isinstance(result, (list, dict)) else 1)
                span.set_attribute("result_count", int(count))
                span.set_attribute("status", "ok")
                span.set_status(Status(StatusCode.OK))
                return result, None
            except Exception as exc:
                err = str(exc)
                span.set_attribute("result_count", 0)
                span.set_attribute("status", "error")
                span.set_attribute("error", err)
                span.set_status(Status(StatusCode.ERROR, err))
                self.api_errors.append({"stage": stage_name, "api": api_name, "resource_id": resource_id, "error": err})
                return default, err

    def save(self, trace_path: Path, s3_client: Any = None, bucket: str | None = None) -> dict[str, Any]:
        """Flush spans to local JSON and optionally upload to S3."""
        self.provider.force_flush()
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "started_at": self.started_at.isoformat(),
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "span_count": len(self.exporter.spans),
            "spans": self.exporter.spans,
        }
        trace_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if s3_client and bucket:
            try:
                s3_client.put_object(
                    Bucket=bucket,
                    Key="crawler-traces/crawler_trace.json",
                    Body=json.dumps(payload, indent=2).encode("utf-8"),
                    ContentType="application/json",
                )
                payload["s3_uri"] = f"s3://{bucket}/crawler-traces/crawler_trace.json"
            except Exception as exc:
                payload["s3_upload_error"] = str(exc)
        return payload


def check_completeness(spans: list[dict[str, Any]], required_stages: tuple[str, ...] = EXPECTED_STAGES) -> dict[str, Any]:
    """Check 1: Every stage has a span and expected child AWS API spans."""
    stage_spans = {s["attributes"].get("stage"): s for s in spans if s["attributes"].get("span.kind") == "stage"}
    missing_stages = [st for st in required_stages if st not in stage_spans]

    child_counts: dict[str, int] = {}
    for st in required_stages:
        parent = stage_spans.get(st)
        if not parent:
            child_counts[st] = 0
            continue
        pid = parent["span_id"]
        child_counts[st] = sum(1 for s in spans if s.get("parent_span_id") == pid)

    # classify operates purely locally on inventory.json, whereas discover and logs must have AWS child spans
    missing_children = [st for st in ("discover", "logs") if child_counts.get(st, 0) == 0]
    passed = not missing_stages and not missing_children
    return {
        "name": "completeness",
        "passed": passed,
        "missing_stages": missing_stages,
        "missing_child_spans": missing_children,
        "stage_child_counts": child_counts,
        "total_spans": len(spans),
        "reason": "All stages and AWS child spans present." if passed else f"Missing stages={missing_stages}, missing_children={missing_children}",
    }


def check_manifest_ground_truth(manifest: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    """Check 2: Discovered inventory matches manifest.json ground truth."""
    expected = {r["arn"]: r for r in manifest.get("resources", [])}
    found = {r["arn"]: r for r in inventory.get("resources", [])}

    missing = [arn for arn in expected if arn not in found]
    mismatched = []
    for arn, exp in expected.items():
        if arn not in found:
            continue
        got = found[arn]
        if got.get("kind") != exp.get("kind") or got.get("framework") != exp.get("framework"):
            mismatched.append({
                "arn": arn,
                "expected": {"kind": exp.get("kind"), "framework": exp.get("framework")},
                "got": {"kind": got.get("kind"), "framework": got.get("framework")},
            })

    extra_agents = [
        arn for arn, rec in found.items()
        if rec.get("kind") == "agent" and arn not in expected
    ]
    passed = not missing and not mismatched and not extra_agents
    return {
        "name": "manifest_ground_truth",
        "passed": passed,
        "expected_count": len(expected),
        "discovered_count": len(found),
        "missing_arns": missing,
        "mismatched_classifications": mismatched,
        "unexpected_agents": extra_agents,
        "reason": "Inventory matches manifest.json exactly." if passed else f"missing={missing}, mismatched={mismatched}, extra_agents={extra_agents}",
    }


def check_cloudtrail_ground_truth(
    spans: list[dict[str, Any]],
    ct_client: Any,
    session_name: str,
    started_at_iso: str,
    wait_seconds: int = 10,
) -> dict[str, Any]:
    """Check 3: Cross-check traced AWS API calls against independent CloudTrail events."""
    traced_ops = sorted({
        s["attributes"]["api"].split(":", 1)[-1]
        for s in spans
        if s["attributes"].get("span.kind") == "aws_api"
        and not any(s["attributes"]["api"].startswith(p) for p in CLOUDTRAIL_IGNORED_PREFIXES)
    })

    start_dt = datetime.fromisoformat(started_at_iso) - timedelta(minutes=2)
    ct_events: list[dict[str, Any]] = []
    lookup_error: str | None = None

    attempts = 2 if wait_seconds > 0 else 1
    for idx in range(attempts):
        try:
            resp = ct_client.lookup_events(
                LookupAttributes=[{"AttributeKey": "Username", "AttributeValue": session_name}],
                StartTime=start_dt,
                MaxResults=50,
            )
            ct_events = resp.get("Events", [])
            if ct_events or idx == attempts - 1:
                break
            time.sleep(wait_seconds)
        except Exception as exc:
            lookup_error = str(exc)
            break

    ct_ops = sorted({ev.get("EventName", "") for ev in ct_events if ev.get("EventName")})
    matched = sorted(set(traced_ops) & set(ct_ops))

    if lookup_error:
        return {
            "name": "cloudtrail_ground_truth",
            "passed": False,
            "traced_operations": traced_ops,
            "cloudtrail_operations": ct_ops,
            "matched_operations": matched,
            "cloudtrail_event_count": 0,
            "reason": f"CloudTrail lookup failed: {lookup_error}",
        }

    if not ct_events:
        return {
            "name": "cloudtrail_ground_truth",
            "passed": False,
            "pending_propagation": True,
            "traced_operations": traced_ops,
            "cloudtrail_operations": [],
            "matched_operations": [],
            "cloudtrail_event_count": 0,
            "reason": (
                f"No CloudTrail management events arrived yet for session '{session_name}' "
                "(AWS CloudTrail typically takes 2-8 minutes to deliver new events). Re-run `--stage verify` shortly."
            ),
        }

    passed = len(matched) > 0
    return {
        "name": "cloudtrail_ground_truth",
        "passed": passed,
        "pending_propagation": False,
        "traced_operations": traced_ops,
        "cloudtrail_operations": ct_ops,
        "matched_operations": matched,
        "cloudtrail_event_count": len(ct_events),
        "reason": f"Matched {len(matched)} CloudTrail operations ({matched[:6]}) against trace." if passed else "No traced API operations matched CloudTrail events.",
    }


def verify_run(
    manifest_path: Path,
    inventory_path: Path,
    trace_path: Path,
    verification_path: Path,
    ct_client: Any,
    session_name: str,
    wait_seconds: int = 10,
) -> dict[str, Any]:
    """Run all three verification checks and write outputs/verification.json."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    trace_data = json.loads(trace_path.read_text(encoding="utf-8"))
    spans = trace_data.get("spans", [])

    c1 = check_completeness(spans)
    c2 = check_manifest_ground_truth(manifest, inventory)
    c3 = check_cloudtrail_ground_truth(spans, ct_client, session_name, trace_data["started_at"], wait_seconds=wait_seconds)

    checks = [c1, c2, c3]
    result = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "all_passed": all(c["passed"] for c in checks),
        "checks": checks,
    }
    verification_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
