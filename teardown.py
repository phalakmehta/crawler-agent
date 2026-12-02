"""Delete all AWS resources created by setup_env.py so ongoing cost stays zero."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

from setup_env import (
    DEFAULT_REGION,
    GUARDRAIL_NAME,
    MANAGED_HARNESS_NAME,
    MANIFEST_PATH,
    PLAIN_LAMBDA_NAME,
    READONLY_ROLE_NAME,
    RISKY_RUNTIME_NAME,
    SAFE_RUNTIME_NAME,
    TRAIL_NAME,
)

ROLE_NAMES = [
    READONLY_ROLE_NAME,
    "aws-agent-crawler-managed-role",
    "aws-agent-crawler-ac-safe-role",
    "aws-agent-crawler-ac-risky-role",
    "aws-agent-crawler-plain-lambda-role",
]


def _ignore_missing(label: str, fn: Any) -> None:
    try:
        fn()
        print(f"  Deleted {label}")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("NoSuchEntity", "ResourceNotFoundException", "TrailNotFoundException", "NoSuchBucket"):
            return
        print(f"  Warning deleting {label}: {exc}")


def _empty_and_delete_bucket(s3: Any, bucket: str) -> None:
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError:
        return
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)
    print(f"  Deleted S3 bucket {bucket}")


def run_teardown(region: str = DEFAULT_REGION) -> None:
    """Remove AgentCore runtimes, Bedrock Agent + Guardrail, Lambda, CloudTrail, IAM roles, and S3 bucket."""
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if Path(MANIFEST_PATH).exists() else {}
    region = manifest.get("region", region)
    session = boto3.Session(region_name=region)
    account_id = manifest.get("account_id") or session.client("sts").get_caller_identity()["Account"]
    bucket = manifest.get("bucket") or f"aws-agent-crawler-{account_id}-{region}"

    ac_ctrl = session.client("bedrock-agentcore-control")
    ba = session.client("bedrock-agent")
    bedrock = session.client("bedrock")
    lam = session.client("lambda")
    ct = session.client("cloudtrail")
    iam = session.client("iam")
    s3 = session.client("s3")

    print(f"[TEARDOWN] Cleaning up resources in {region} (account {account_id})...")
    for h in ac_ctrl.list_harnesses().get("harnesses", []):
        if h["harnessName"] == MANAGED_HARNESS_NAME:
            _ignore_missing(f"AgentCore harness {h['harnessName']}", lambda hid=h["harnessId"]: ac_ctrl.delete_harness(harnessId=hid))

    for rt in ac_ctrl.list_agent_runtimes().get("agentRuntimes", []):
        if rt["agentRuntimeName"] in (SAFE_RUNTIME_NAME, RISKY_RUNTIME_NAME):
            _ignore_missing(f"AgentCore runtime {rt['agentRuntimeName']}", lambda r=rt: ac_ctrl.delete_agent_runtime(agentRuntimeId=r["agentRuntimeId"]))

    for g in bedrock.list_guardrails().get("guardrails", []):
        if g.get("name") == GUARDRAIL_NAME:
            _ignore_missing(f"Guardrail {GUARDRAIL_NAME}", lambda gid=g["id"]: bedrock.delete_guardrail(guardrailIdentifier=gid))

    _ignore_missing(f"Lambda {PLAIN_LAMBDA_NAME}", lambda: lam.delete_function(FunctionName=PLAIN_LAMBDA_NAME))
    _ignore_missing(f"CloudTrail {TRAIL_NAME}", lambda: ct.delete_trail(Name=TRAIL_NAME))

    for role in ROLE_NAMES:
        try:
            for pname in iam.list_role_policies(RoleName=role).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=role, PolicyName=pname)
            iam.delete_role(RoleName=role)
            print(f"  Deleted IAM role {role}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                print(f"  Warning deleting role {role}: {exc}")

    _empty_and_delete_bucket(s3, bucket)
    print("[TEARDOWN] Complete.")


if __name__ == "__main__":
    run_teardown()
