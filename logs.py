"""Collect execution logs from S3 (OTel for custom agents) and CloudTrail (managed agents)."""

from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3


def normalize_otel_s3_payload(agent_name: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse OTLP ResourceSpans JSON into normalized log records."""
    entries: list[dict[str, Any]] = []
    for rspan in payload.get("resourceSpans", []):
        for sspan in rspan.get("scopeSpans", []):
            for sp in sspan.get("spans", []):
                attrs = {
                    a["key"]: next(iter(a.get("value", {}).values()), None)
                    for a in sp.get("attributes", [])
                }
                start_ns = int(sp.get("startTimeUnixNano", 0))
                end_ns = int(sp.get("endTimeUnixNano", 0))
                ts = datetime.fromtimestamp(start_ns / 1_000_000_000, tz=timezone.utc).isoformat() if start_ns else ""
                dur_ms = round(max(0, end_ns - start_ns) / 1_000_000, 2)
                raw_status = (sp.get("status") or {}).get("code", "STATUS_CODE_OK")
                entries.append({
                    "agent_name": attrs.get("agent.name") or agent_name,
                    "framework": "custom",
                    "operation": sp.get("name", "agent.invoke"),
                    "timestamp": ts,
                    "duration_ms": dur_ms,
                    "status": "OK" if "OK" in raw_status else "ERROR",
                    "source": "otel_s3",
                    "detail": str(attrs.get("outcome.detail", "")),
                })
    return entries


def normalize_cloudtrail_record(agent_name: str, rec: dict[str, Any]) -> dict[str, Any]:
    """Convert a CloudTrail event (S3 JSON record or LookupEvents item) to the shared log schema."""
    if "eventName" in rec:
        err = rec.get("errorCode") or rec.get("errorMessage")
        return {
            "agent_name": agent_name,
            "framework": "managed",
            "operation": rec["eventName"],
            "timestamp": rec.get("eventTime", ""),
            "duration_ms": None,
            "status": "ERROR" if err else "OK",
            "source": "cloudtrail",
            "detail": f"eventSource={rec.get('eventSource', '')}; category={rec.get('eventCategory', '')}",
        }
    return {
        "agent_name": agent_name,
        "framework": "managed",
        "operation": rec.get("EventName", "Unknown"),
        "timestamp": rec["EventTime"].isoformat() if hasattr(rec.get("EventTime"), "isoformat") else str(rec.get("EventTime", "")),
        "duration_ms": None,
        "status": "OK",
        "source": "cloudtrail",
        "detail": f"eventId={rec.get('EventId', '')}; source={rec.get('EventSource', '')}",
    }


def _collect_otel_s3(agent: dict[str, Any], s3: Any, tracer: Any) -> list[dict[str, Any]]:
    meta = agent.get("metadata") or {}
    bucket = meta.get("otel_s3_bucket")
    prefix = meta.get("otel_s3_prefix")
    if not bucket or not prefix:
        return []

    objs, err = tracer.call_aws(
        "logs", "s3:ListObjectsV2",
        lambda: s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", []),
        resource_id=f"s3://{bucket}/{prefix}", default=[],
    )
    if err:
        return []

    logs: list[dict[str, Any]] = []
    for obj in objs:
        key = obj["Key"]
        if not key.endswith(".json"):
            continue
        raw, gerr = tracer.call_aws(
            "logs", "s3:GetObject",
            lambda k=key: s3.get_object(Bucket=bucket, Key=k)["Body"].read().decode("utf-8"),
            resource_id=key, default="",
        )
        if not gerr and raw:
            logs.extend(normalize_otel_s3_payload(agent["name"], json.loads(raw)))
    return logs


def _collect_cloudtrail_for_managed(
    agent: dict[str, Any], ct: Any, s3: Any, account_id: str, region: str, trail_bucket: str | None, tracer: Any
) -> tuple[list[dict[str, Any]], str | None]:
    entries: list[dict[str, Any]] = []
    # 1. Read CloudTrail S3 files (captures Data Events such as InvokeHarness / InvokeAgent)
    if trail_bucket:
        prefix = f"AWSLogs/{account_id}/CloudTrail/{region}/"
        objs, _ = tracer.call_aws(
            "logs", "s3:ListObjectsV2",
            lambda: s3.list_objects_v2(Bucket=trail_bucket, Prefix=prefix).get("Contents", []),
            resource_id=f"s3://{trail_bucket}/{prefix}", default=[],
        )
        for obj in sorted(objs, key=lambda x: x["LastModified"], reverse=True)[:15]:
            key = obj["Key"]
            if not key.endswith(".json.gz"):
                continue
            blob, gerr = tracer.call_aws(
                "logs", "s3:GetObject",
                lambda k=key: s3.get_object(Bucket=trail_bucket, Key=k)["Body"].read(),
                resource_id=key, default=b"",
            )
            if gerr or not blob:
                continue
            data = json.loads(gzip.decompress(blob).decode("utf-8"))
            backing_rt = (agent.get("metadata") or {}).get("backing_runtime_id") or ""
            for rec in data.get("Records", []):
                rec_str = json.dumps(rec)
                if agent["id"] in rec_str or agent["name"] in rec_str or agent["arn"] in rec_str or (backing_rt and backing_rt in rec_str):
                    entries.append(normalize_cloudtrail_record(agent["name"], rec))

    # 2. Also query CloudTrail LookupEvents for management events referencing the managed agent
    start_dt = datetime.now(timezone.utc) - timedelta(hours=12)
    events, _ = tracer.call_aws(
        "logs", "cloudtrail:LookupEvents",
        lambda: ct.lookup_events(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": agent["id"]}],
            StartTime=start_dt,
            MaxResults=20,
        ).get("Events", []),
        resource_id=agent["id"], default=[],
    )
    if not events:
        events, _ = tracer.call_aws(
            "logs", "cloudtrail:LookupEvents",
            lambda: ct.lookup_events(
                LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": "bedrock-agentcore.amazonaws.com"}],
                StartTime=start_dt,
                MaxResults=20,
            ).get("Events", []),
            resource_id=agent["name"], default=[],
        )
    backing_rt = (agent.get("metadata") or {}).get("backing_runtime_id") or ""
    for ev in events:
        ev_str = json.dumps(ev, default=str)
        if agent["id"] in ev_str or agent["name"] in ev_str or (backing_rt and backing_rt in ev_str):
            entries.append(normalize_cloudtrail_record(agent["name"], ev))

    note = None
    if not entries:
        note = "No CloudTrail events arrived yet for managed agent (AWS CloudTrail delivery can lag 2-8 minutes)."
    return entries, note


def run_collect_logs(
    session: boto3.Session,
    region: str,
    inventory_path: Path,
    logs_path: Path,
    tracer: Any,
) -> dict[str, Any]:
    """Collect normalized logs per agent based on log_source."""
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    agents = [r for r in inventory.get("resources", []) if r.get("kind") == "agent"]

    s3 = session.client("s3", region_name=region)
    ct = session.client("cloudtrail", region_name=region)
    account_id = tracer.call_aws("logs", "sts:GetCallerIdentity", lambda: session.client("sts").get_caller_identity()["Account"], default="")[0]

    # Find CloudTrail bucket dynamically from trail config
    trails, _ = tracer.call_aws("logs", "cloudtrail:DescribeTrails", lambda: ct.describe_trails(includeShadowTrails=False).get("trailList", []), default=[])
    trail_bucket = trails[0].get("S3BucketName") if trails else None

    all_logs: list[dict[str, Any]] = []
    notes: dict[str, str] = {}

    with tracer.stage("logs") as span:
        for agent in agents:
            src = agent.get("log_source")
            if src == "otel_s3":
                collected = _collect_otel_s3(agent, s3, tracer)
                if not collected:
                    notes[agent["name"]] = "No OTel JSON objects found in configured S3 prefix yet."
                all_logs.extend(collected)
            elif src == "cloudtrail":
                collected, note = _collect_cloudtrail_for_managed(agent, ct, s3, account_id, region, trail_bucket, tracer)
                if note:
                    notes[agent["name"]] = note
                all_logs.extend(collected)
            else:
                notes[agent["name"]] = "No logging path configured (log_source=none)."
        span.set_attribute("result_count", len(all_logs))

    out = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_log_entries": len(all_logs),
        "notes": notes,
        "logs": all_logs,
    }
    logs_path.parent.mkdir(parents=True, exist_ok=True)
    logs_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out
