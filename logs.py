"""Collect execution logs from S3 (OTel for custom agents) and CloudTrail (managed agents)."""

from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3


def _otel_attr_value(raw_val: dict[str, Any]) -> Any:
    if "arrayValue" in raw_val:
        return [_otel_attr_value(item) for item in (raw_val["arrayValue"] or {}).get("values", [])]
    return next(iter(raw_val.values()), None)


def _to_int(val: Any) -> int | None:
    if val is None:
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def normalize_otel_s3_payload(agent_name: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse OTLP ResourceSpans JSON into normalized log records."""
    entries: list[dict[str, Any]] = []
    for rspan in payload.get("resourceSpans", []):
        for sspan in rspan.get("scopeSpans", []):
            for sp in sspan.get("spans", []):
                attrs = {
                    a["key"]: _otel_attr_value(a.get("value") or {})
                    for a in sp.get("attributes", [])
                }
                start_ns = int(sp.get("startTimeUnixNano", 0))
                end_ns = int(sp.get("endTimeUnixNano", 0))
                ts = datetime.fromtimestamp(start_ns / 1_000_000_000, tz=timezone.utc).isoformat() if start_ns else ""
                dur_ms = round(max(0, end_ns - start_ns) / 1_000_000, 2)
                raw_status = (sp.get("status") or {}).get("code", "STATUS_CODE_OK")
                finish = attrs.get("gen_ai.response.finish_reasons")
                finish_reason = str(finish[0]) if isinstance(finish, list) and finish else (str(finish) if finish else None)
                entries.append({
                    "agent_name": attrs.get("agent.name") or agent_name,
                    "framework": "custom",
                    "operation": sp.get("name", "agent.invoke"),
                    "timestamp": ts,
                    "duration_ms": dur_ms,
                    "status": "OK" if "OK" in raw_status else "ERROR",
                    "source": "otel_s3",
                    "model_id": attrs.get("gen_ai.request.model"),
                    "input_tokens": _to_int(attrs.get("gen_ai.usage.input_tokens")),
                    "output_tokens": _to_int(attrs.get("gen_ai.usage.output_tokens")),
                    "finish_reason": finish_reason,
                    "detail": str(attrs.get("outcome.detail", "")),
                })
    return entries


def normalize_cloudtrail_record(agent_name: str, rec: dict[str, Any]) -> dict[str, Any]:
    """Convert a CloudTrail event (S3 JSON record or LookupEvents item) to the shared log schema."""
    if "eventName" in rec:
        err = rec.get("errorCode") or rec.get("errorMessage")
        req_params = rec.get("requestParameters")
        return {
            "agent_name": agent_name,
            "framework": "managed",
            "operation": rec["eventName"],
            "timestamp": rec.get("eventTime", ""),
            "duration_ms": None,
            "status": "ERROR" if err else "OK",
            "source": "cloudtrail",
            "model_id": req_params.get("modelId") if isinstance(req_params, dict) else None,
            "input_tokens": None,
            "output_tokens": None,
            "finish_reason": None,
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
        "model_id": None,
        "input_tokens": None,
        "output_tokens": None,
        "finish_reason": None,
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


def _cw_call(tracer: Any, api_name: str, fn: Any, resource_id: str = "*", default: Any = None) -> Any:
    if tracer is not None:
        res, _ = tracer.call_aws("logs", api_name, fn, resource_id=resource_id, default=default)
        return res
    try:
        return fn()
    except Exception:
        return default


def _sum_and_count(datapoints: list[dict[str, Any]]) -> tuple[float, float]:
    total = sum(float(dp.get("Sum", 0.0)) for dp in datapoints)
    count = sum(float(dp.get("SampleCount", 0.0)) for dp in datapoints)
    return total, count


def _match_agent_metric(metrics: list[dict[str, Any]], metric_name: str, agent: dict[str, Any]) -> dict[str, Any] | None:
    targets = {agent.get("arn"), agent.get("id")}
    backing_rt = (agent.get("metadata") or {}).get("backing_runtime_id")
    if backing_rt:
        targets.add(backing_rt)
    matches = []
    for m in metrics:
        if m.get("MetricName") != metric_name:
            continue
        dims = {d["Name"]: d["Value"] for d in m.get("Dimensions", [])}
        op = dims.get("Operation")
        if op and op != "InvokeAgentRuntime":
            continue
        if any(v in targets or (backing_rt and backing_rt in v) for v in dims.values()):
            matches.append(m)
    return min(matches, key=lambda m: len(m.get("Dimensions", []))) if matches else None


def _get_cw_stats(
    cw: Any, tracer: Any, metric: dict[str, Any] | None, start_dt: datetime, end_dt: datetime, resource_id: str
) -> tuple[float, float]:
    if not metric:
        return 0.0, 0.0
    dps = _cw_call(
        tracer,
        "cloudwatch:GetMetricStatistics",
        lambda: cw.get_metric_statistics(
            Namespace=metric["Namespace"],
            MetricName=metric["MetricName"],
            Dimensions=metric["Dimensions"],
            StartTime=start_dt,
            EndTime=end_dt,
            Period=86400,
            Statistics=["Sum", "SampleCount"],
        ).get("Datapoints", []),
        resource_id=resource_id,
        default=[],
    )
    return _sum_and_count(dps)


def collect_cloudwatch_performance(
    cw: Any,
    agents: list[dict[str, Any]],
    otel_logs: list[dict[str, Any]],
    tracer: Any = None,
    hours: int = 24,
) -> dict[str, dict[str, Any]]:
    """Aggregate runtime latency/error metrics from CloudWatch and token usage per agent."""
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours)
    ac_metrics = _cw_call(
        tracer, "cloudwatch:ListMetrics",
        lambda: cw.list_metrics(Namespace="AWS/Bedrock-AgentCore").get("Metrics", []),
        resource_id="AWS/Bedrock-AgentCore", default=[],
    )
    otel_cw_metrics = _cw_call(
        tracer, "cloudwatch:ListMetrics",
        lambda: cw.list_metrics(Namespace="bedrock-agentcore").get("Metrics", []),
        resource_id="bedrock-agentcore", default=[],
    )

    summary: dict[str, dict[str, Any]] = {}
    for agent in agents:
        name = agent["name"]
        inv_sum, _ = _get_cw_stats(cw, tracer, _match_agent_metric(ac_metrics, "Invocations", agent), start_dt, end_dt, name)
        lat_sum, lat_cnt = _get_cw_stats(cw, tracer, _match_agent_metric(ac_metrics, "Latency", agent), start_dt, end_dt, name)
        err_sum, _ = _get_cw_stats(cw, tracer, _match_agent_metric(ac_metrics, "Errors", agent), start_dt, end_dt, name)
        thr_sum, _ = _get_cw_stats(cw, tracer, _match_agent_metric(ac_metrics, "Throttles", agent), start_dt, end_dt, name)

        invocations = int(inv_sum) if inv_sum else int(lat_cnt)
        avg_latency_ms = round(lat_sum / lat_cnt, 2) if lat_cnt else None
        sources = ["cloudwatch:AWS/Bedrock-AgentCore"] if (invocations or avg_latency_ms is not None) else []

        model_id: str | None = None
        avg_in: float | None = None
        avg_out: float | None = None
        tot_in: int | None = None
        tot_out: int | None = None
        avg_llm_ms: float | None = None

        if agent.get("framework") == "custom":
            agent_logs = [x for x in otel_logs if x.get("agent_name") == name and x.get("source") == "otel_s3"]
            tok_logs = [x for x in agent_logs if x.get("input_tokens") is not None]
            if agent_logs:
                sources.append("otel_s3")
                model_id = next((x.get("model_id") for x in reversed(agent_logs) if x.get("model_id")), None)
                durs = [float(x["duration_ms"]) for x in agent_logs if x.get("duration_ms") is not None]
                avg_llm_ms = round(sum(durs) / len(durs), 2) if durs else None
            if tok_logs:
                tot_in = sum(int(x["input_tokens"]) for x in tok_logs)
                tot_out = sum(int(x["output_tokens"] or 0) for x in tok_logs)
                avg_in = round(tot_in / len(tok_logs), 2)
                avg_out = round(tot_out / len(tok_logs), 2)
        elif agent.get("framework") == "managed":
            in_m = next((m for m in otel_cw_metrics if m.get("MetricName") == "gen_ai.client.token.usage"
                         and any(d["Name"] == "gen_ai.token.type" and d["Value"] == "input" for d in m.get("Dimensions", []))), None)
            out_m = next((m for m in otel_cw_metrics if m.get("MetricName") == "gen_ai.client.token.usage"
                          and any(d["Name"] == "gen_ai.token.type" and d["Value"] == "output" for d in m.get("Dimensions", []))), None)
            dur_m = next((m for m in otel_cw_metrics if m.get("MetricName") == "gen_ai.client.operation.duration"), None)
            if in_m:
                model_id = next((d["Value"] for d in in_m.get("Dimensions", []) if d["Name"] == "gen_ai.request.model"), None)
                s_in, c_in = _get_cw_stats(cw, tracer, in_m, start_dt, end_dt, name)
                if c_in:
                    tot_in, avg_in = int(s_in), round(s_in / c_in, 2)
            if out_m:
                s_out, c_out = _get_cw_stats(cw, tracer, out_m, start_dt, end_dt, name)
                if c_out:
                    tot_out, avg_out = int(s_out), round(s_out / c_out, 2)
            if dur_m:
                s_dur, c_dur = _get_cw_stats(cw, tracer, dur_m, start_dt, end_dt, name)
                if c_dur:
                    avg_llm_ms = round((s_dur / c_dur) * 1000.0, 2)
            if any(v is not None for v in (tot_in, tot_out, avg_llm_ms)):
                sources.append("cloudwatch:bedrock-agentcore")

        summary[name] = {
            "framework": agent.get("framework"),
            "model_id": model_id,
            "invocations": invocations,
            "avg_latency_ms": avg_latency_ms,
            "avg_llm_duration_ms": avg_llm_ms,
            "errors": int(err_sum),
            "throttles": int(thr_sum),
            "avg_input_tokens": avg_in,
            "avg_output_tokens": avg_out,
            "total_input_tokens": tot_in,
            "total_output_tokens": tot_out,
            "telemetry_sources": sources,
        }
    return summary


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
    cw = session.client("cloudwatch", region_name=region)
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
        perf_summary = collect_cloudwatch_performance(cw, agents, all_logs, tracer)
        span.set_attribute("result_count", len(all_logs))

    out = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_log_entries": len(all_logs),
        "performance_summary": perf_summary,
        "notes": notes,
        "logs": all_logs,
    }
    logs_path.parent.mkdir(parents=True, exist_ok=True)
    logs_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out
