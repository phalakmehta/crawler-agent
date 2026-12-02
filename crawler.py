"""Auto-discover AWS AI agents and non-agent resources into a structured inventory."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3

DEFAULT_REGION = os.environ.get("AWS_REGION", "ap-southeast-2")
LLM_MARKERS = ("bedrock", "openai", "anthropic", "langchain", "strands", "agentcore", "llm_")


@dataclass
class ResourceRecord:
    """Fixed schema defined by PRD section 6.2."""

    id: str
    name: str
    arn: str
    region: str
    resource_type: str
    kind: str  # "agent" | "non-agent"
    framework: str  # "custom" | "managed" | "none"
    decision_reason: str
    iam_role: str | None
    role_permissions_summary: dict[str, Any] | None
    guardrail_attached: bool | None
    tools: list[str]
    network_exposure: str | None
    log_source: str  # "otel_s3" | "cloudtrail" | "none"
    discovered_at: str
    metadata: dict[str, Any] = field(default_factory=dict)
    field_notes: dict[str, str] = field(default_factory=dict)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _role_name_from_arn(role_arn: str | None) -> str | None:
    if not role_arn or ":role/" not in role_arn:
        return None
    return role_arn.split(":role/")[-1].split("/")[-1]


def _extract_actions(doc: dict[str, Any]) -> tuple[list[str], bool]:
    actions: list[str] = []
    has_wildcard = False
    for stmt in doc.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        raw = stmt.get("Action", [])
        items = [raw] if isinstance(raw, str) else list(raw)
        for act in items:
            actions.append(act)
            if act == "*" or act == "*:*" or act.endswith(":*"):
                has_wildcard = True
    return actions, has_wildcard


def _summarize_iam_role(iam: Any, role_arn: str | None, tracer: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Inspect inline and attached managed policies on an IAM role."""
    role_name = _role_name_from_arn(role_arn)
    if not role_name:
        return None, "IAM role ARN missing or unparseable"

    all_actions: list[str] = []
    has_wildcard = False
    inline_names, err = tracer.call_aws(
        "discover", "iam:ListRolePolicies",
        lambda: iam.list_role_policies(RoleName=role_name).get("PolicyNames", []),
        resource_id=role_name, default=[],
    )
    if err:
        return None, f"Could not inspect IAM role policies: {err}"

    for pname in inline_names:
        doc, perr = tracer.call_aws(
            "discover", "iam:GetRolePolicy",
            lambda p=pname: iam.get_role_policy(RoleName=role_name, PolicyName=p)["PolicyDocument"],
            resource_id=f"{role_name}/{pname}", default={},
        )
        if not perr and doc:
            acts, wc = _extract_actions(doc)
            all_actions.extend(acts)
            has_wildcard = has_wildcard or wc

    attached, aerr = tracer.call_aws(
        "discover", "iam:ListAttachedRolePolicies",
        lambda: iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", []),
        resource_id=role_name, default=[],
    )
    if not aerr:
        for pol in attached:
            if pol.get("PolicyName") == "AdministratorAccess":
                has_wildcard = True
                all_actions.append("*")
            else:
                all_actions.append(f"managed:{pol.get('PolicyName')}")

    return {
        "role_name": role_name,
        "has_wildcard_action": has_wildcard,
        "actions": sorted(set(all_actions))[:20],
        "inline_policy_count": len(inline_names),
        "attached_policy_count": len(attached),
    }, None


def _network_exposure(net_cfg: dict[str, Any] | None, env_vars: dict[str, str], auth_cfg: Any) -> str:
    mode = (net_cfg or {}).get("networkMode", "PUBLIC")
    if mode == "VPC":
        return "vpc-private"
    public_input = str(env_vars.get("PUBLIC_INPUT_ENABLED", "false")).lower() == "true"
    if public_input and not auth_cfg:
        return "public-unauthenticated"
    return "iam-sigv4-only"


def _discover_agentcore_runtimes(
    ac_ctrl: Any, iam: Any, valid_guardrails: set[str], region: str, tracer: Any, harness_runtime_ids: set[str] | None = None
) -> list[ResourceRecord]:
    records: list[ResourceRecord] = []
    runtimes, err = tracer.call_aws(
        "discover", "bedrock-agentcore:ListAgentRuntimes",
        lambda: ac_ctrl.list_agent_runtimes().get("agentRuntimes", []),
        default=[],
    )
    if err:
        return records

    skip_ids = harness_runtime_ids or set()
    for item in runtimes:
        rid = item["agentRuntimeId"]
        if rid in skip_ids:
            continue
        detail, derr = tracer.call_aws(
            "discover", "bedrock-agentcore:GetAgentRuntime",
            lambda r=rid: ac_ctrl.get_agent_runtime(agentRuntimeId=r),
            resource_id=rid, default={},
        )
        if derr or not detail:
            continue
        env_vars = detail.get("environmentVariables") or {}
        role_arn = detail.get("roleArn")
        perm_summary, perm_err = _summarize_iam_role(iam, role_arn, tracer)
        gid = env_vars.get("GUARDRAIL_ID", "")
        guardrail_ok = bool(gid and gid in valid_guardrails)
        raw_tools = [t.strip() for t in env_vars.get("AGENT_TOOLS", "").split(",") if t.strip()]
        otel_bucket = env_vars.get("OTEL_S3_BUCKET", "")
        otel_prefix = env_vars.get("OTEL_S3_PREFIX", "")

        notes: dict[str, str] = {}
        if perm_err:
            notes["role_permissions_summary"] = perm_err
        if not gid:
            notes["guardrail_attached"] = "No GUARDRAIL_ID configured in runtime environmentVariables"

        records.append(ResourceRecord(
            id=rid,
            name=detail.get("agentRuntimeName", rid),
            arn=detail.get("agentRuntimeArn", ""),
            region=region,
            resource_type="bedrock-agentcore-runtime",
            kind="agent",
            framework="custom",
            decision_reason="Bedrock AgentCore Runtime resource (custom agent code runtime)",
            iam_role=role_arn,
            role_permissions_summary=perm_summary,
            guardrail_attached=guardrail_ok,
            tools=raw_tools,
            network_exposure=_network_exposure(detail.get("networkConfiguration"), env_vars, detail.get("authorizerConfiguration")),
            log_source="otel_s3" if otel_bucket else "none",
            discovered_at=_now_iso(),
            metadata={"otel_s3_bucket": otel_bucket, "otel_s3_prefix": otel_prefix, "status": detail.get("status")},
            field_notes=notes,
        ))
    return records


def _discover_agentcore_harnesses(
    ac_ctrl: Any, iam: Any, valid_guardrails: set[str], region: str, tracer: Any
) -> tuple[list[ResourceRecord], set[str]]:
    records: list[ResourceRecord] = []
    backing_runtime_ids: set[str] = set()
    harnesses, err = tracer.call_aws(
        "discover", "bedrock-agentcore:ListHarnesses",
        lambda: ac_ctrl.list_harnesses().get("harnesses", []),
        default=[],
    )
    if err:
        return records, backing_runtime_ids

    for item in harnesses:
        hid = item["harnessId"]
        resp, derr = tracer.call_aws(
            "discover", "bedrock-agentcore:GetHarness",
            lambda h=hid: ac_ctrl.get_harness(harnessId=h),
            resource_id=hid, default={},
        )
        detail = resp.get("harness") or {}
        if derr or not detail:
            continue
        env_vars = detail.get("environmentVariables") or {}
        role_arn = detail.get("executionRoleArn")
        perm_summary, perm_err = _summarize_iam_role(iam, role_arn, tracer)

        bedrock_cfg = (detail.get("model") or {}).get("bedrockModelConfig") or {}
        gid = ((bedrock_cfg.get("additionalParams") or {}).get("guardrailConfig") or {}).get("guardrailIdentifier") or env_vars.get("GUARDRAIL_ID", "")
        guardrail_ok = bool(gid and gid in valid_guardrails)

        tools = [t.get("name") for t in (detail.get("tools") or []) if t.get("name")]
        rt_env = (detail.get("environment") or {}).get("agentCoreRuntimeEnvironment") or {}
        if rt_env.get("agentRuntimeId"):
            backing_runtime_ids.add(rt_env["agentRuntimeId"])
        net_cfg = rt_env.get("networkConfiguration")
        notes = {"role_permissions_summary": perm_err} if perm_err else {}

        records.append(ResourceRecord(
            id=hid,
            name=detail.get("harnessName", hid),
            arn=detail.get("arn", ""),
            region=region,
            resource_type="bedrock-agentcore-harness",
            kind="agent",
            framework="managed",
            decision_reason="Bedrock AgentCore Harness (AWS-managed agent orchestration)",
            iam_role=role_arn,
            role_permissions_summary=perm_summary,
            guardrail_attached=guardrail_ok,
            tools=tools,
            network_exposure=_network_exposure(net_cfg, env_vars, detail.get("authorizerConfiguration")),
            log_source="cloudtrail",
            discovered_at=_now_iso(),
            metadata={
                "status": detail.get("status"),
                "guardrail_id": gid,
                "backing_runtime_id": rt_env.get("agentRuntimeId"),
            },
            field_notes=notes,
        ))
    return records, backing_runtime_ids


def _discover_classic_bedrock_agents(
    ba: Any, iam: Any, valid_guardrails: set[str], region: str, tracer: Any
) -> list[ResourceRecord]:
    records: list[ResourceRecord] = []
    agents, err = tracer.call_aws(
        "discover", "bedrock:ListAgents",
        lambda: ba.list_agents().get("agentSummaries", []),
        default=[],
    )
    if err:
        return records

    for item in agents:
        aid = item["agentId"]
        detail = tracer.call_aws("discover", "bedrock:GetAgent", lambda a=aid: ba.get_agent(agentId=a).get("agent", {}), resource_id=aid, default={})[0]
        if not detail:
            continue
        role_arn = detail.get("agentResourceRoleArn")
        perm_summary, perm_err = _summarize_iam_role(iam, role_arn, tracer)
        gid = (detail.get("guardrailConfiguration") or {}).get("guardrailIdentifier", "")
        ags, _ = tracer.call_aws("discover", "bedrock:ListAgentActionGroups", lambda a=aid: ba.list_agent_action_groups(agentId=a, agentVersion="DRAFT").get("actionGroupSummaries", []), resource_id=aid, default=[])
        tools = [ag["actionGroupName"] for ag in ags]
        notes = {"role_permissions_summary": perm_err} if perm_err else {}
        records.append(ResourceRecord(
            id=aid,
            name=detail.get("agentName", aid),
            arn=detail.get("agentArn", ""),
            region=region,
            resource_type="bedrock-agent-classic",
            kind="agent",
            framework="managed",
            decision_reason="Amazon Bedrock Classic Agent (AWS-managed)",
            iam_role=role_arn,
            role_permissions_summary=perm_summary,
            guardrail_attached=bool(gid and gid in valid_guardrails),
            tools=tools,
            network_exposure="iam-sigv4-only",
            log_source="cloudtrail",
            discovered_at=_now_iso(),
            metadata={"guardrail_id": gid},
            field_notes=notes,
        ))
    return records


def classify_lambda(fn_cfg: dict[str, Any], perm_summary: dict[str, Any] | None) -> tuple[str, str, str]:
    """Visible rule deciding whether a Lambda function is an AI agent or a plain non-agent."""
    env_keys = " ".join((fn_cfg.get("Environment") or {}).get("Variables", {}).keys()).lower()
    desc = (fn_cfg.get("Description") or "").lower()
    actions = " ".join((perm_summary or {}).get("actions", [])).lower()

    if "bedrock" in actions or any(m in env_keys for m in LLM_MARKERS):
        return "agent", "custom", "Lambda invokes Bedrock/LLM APIs or has LLM environment markers"
    if "agent" in desc and "non-agent" not in desc:
        return "agent", "custom", "Lambda description indicates an agent workload"
    return "non-agent", "none", "Plain Lambda: no Bedrock/LLM IAM permissions, env vars, or agent markers"


def _discover_lambdas(lam: Any, iam: Any, region: str, tracer: Any) -> list[ResourceRecord]:
    records: list[ResourceRecord] = []
    fns, err = tracer.call_aws("discover", "lambda:ListFunctions", lambda: lam.list_functions().get("Functions", []), default=[])
    if err:
        return records

    for fn in fns:
        name = fn["FunctionName"]
        detail, _ = tracer.call_aws("discover", "lambda:GetFunction", lambda n=name: lam.get_function(FunctionName=n)["Configuration"], resource_id=name, default=fn)
        role_arn = detail.get("Role")
        perm_summary, perm_err = _summarize_iam_role(iam, role_arn, tracer)
        kind, framework, reason = classify_lambda(detail, perm_summary)
        notes = {"role_permissions_summary": perm_err} if perm_err else {}
        records.append(ResourceRecord(
            id=name,
            name=name,
            arn=detail.get("FunctionArn", ""),
            region=region,
            resource_type="lambda-function",
            kind=kind,
            framework=framework,
            decision_reason=reason,
            iam_role=role_arn,
            role_permissions_summary=perm_summary,
            guardrail_attached=False if kind == "agent" else None,
            tools=[],
            network_exposure="iam-sigv4-only",
            log_source="none",
            discovered_at=_now_iso(),
            field_notes=notes,
        ))
    return records


def _discover_s3_buckets(s3: Any, target_region: str, tracer: Any) -> list[ResourceRecord]:
    records: list[ResourceRecord] = []
    buckets, err = tracer.call_aws("discover", "s3:ListBuckets", lambda: s3.list_buckets().get("Buckets", []), default=[])
    if err:
        return records

    for b in buckets:
        name = b["Name"]
        loc_resp, lerr = tracer.call_aws("discover", "s3:GetBucketLocation", lambda n=name: s3.get_bucket_location(Bucket=n), resource_id=name, default={})
        bucket_region = (loc_resp or {}).get("LocationConstraint") or "us-east-1"
        if not lerr and bucket_region != target_region:
            continue
        pab, perr = tracer.call_aws("discover", "s3:GetPublicAccessBlock", lambda n=name: s3.get_public_access_block(Bucket=n).get("PublicAccessBlockConfiguration", {}), resource_id=name, default={})
        is_private = not perr and all(bool(pab.get(k)) for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"))
        records.append(ResourceRecord(
            id=name,
            name=name,
            arn=f"arn:aws:s3:::{name}",
            region=bucket_region,
            resource_type="s3-bucket",
            kind="non-agent",
            framework="none",
            decision_reason="S3 object storage bucket (non-compute storage resource)",
            iam_role=None,
            role_permissions_summary=None,
            guardrail_attached=None,
            tools=[],
            network_exposure="private" if is_private else "check-bucket-policy",
            log_source="none",
            discovered_at=_now_iso(),
            field_notes={"iam_role": "S3 buckets do not attach an execution IAM role"},
        ))
    return records


def run_discover(session: boto3.Session, region: str, inventory_path: Path, tracer: Any) -> dict[str, Any]:
    """Run auto-discovery across AgentCore, Bedrock, Registry, Lambda, and S3."""
    ac_ctrl = session.client("bedrock-agentcore-control", region_name=region)
    ba = session.client("bedrock-agent", region_name=region)
    bedrock = session.client("bedrock", region_name=region)
    ar_ctrl = session.client("agent-registry-control", region_name=region)
    lam = session.client("lambda", region_name=region)
    s3 = session.client("s3", region_name=region)
    iam = session.client("iam", region_name=region)

    with tracer.stage("discover") as span:
        guardrails, _ = tracer.call_aws("discover", "bedrock:ListGuardrails", lambda: bedrock.list_guardrails().get("guardrails", []), default=[])
        valid_guardrails = {g["id"] for g in guardrails}

        # Probe AI Registry transparently (Starter SCP may deny this)
        _, reg_err = tracer.call_aws("discover", "agent-registry:ListRegistries", lambda: ar_ctrl.list_registries().get("registries", []), default=[])
        registry_probe = {"available": reg_err is None, "note": reg_err or "Registry accessible"}

        # Also list AgentCore gateways & policy engines for complete context
        gateways, _ = tracer.call_aws("discover", "bedrock-agentcore:ListGateways", lambda: ac_ctrl.list_gateways().get("items", []), default=[])
        policies, _ = tracer.call_aws("discover", "bedrock-agentcore:ListPolicyEngines", lambda: ac_ctrl.list_policy_engines().get("policyEngines", []), default=[])

        records: list[ResourceRecord] = []
        harness_records, backing_runtime_ids = _discover_agentcore_harnesses(ac_ctrl, iam, valid_guardrails, region, tracer)
        records.extend(harness_records)
        records.extend(_discover_agentcore_runtimes(ac_ctrl, iam, valid_guardrails, region, tracer, backing_runtime_ids))
        records.extend(_discover_classic_bedrock_agents(ba, iam, valid_guardrails, region, tracer))
        records.extend(_discover_lambdas(lam, iam, region, tracer))
        records.extend(_discover_s3_buckets(s3, region, tracer))

        span.set_attribute("result_count", len(records))
        span.set_attribute("agent_count", sum(1 for r in records if r.kind == "agent"))

    inventory = {
        "discovered_at": _now_iso(),
        "region": region,
        "registry_probe": registry_probe,
        "agentcore_gateways_count": len(gateways),
        "agentcore_policy_engines_count": len(policies),
        "total_resources": len(records),
        "agent_count": sum(1 for r in records if r.kind == "agent"),
        "non_agent_count": sum(1 for r in records if r.kind == "non-agent"),
        "resources": [asdict(r) for r in records],
    }
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    inventory_path.write_text(json.dumps(inventory, indent=2), encoding="utf-8")
    return inventory
