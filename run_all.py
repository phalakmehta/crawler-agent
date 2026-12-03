"""Single-command entrypoint for the 5-stage AWS Agent Crawler demo."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import boto3

from crawler import run_discover
from logs import run_collect_logs
from risk import run_classify
from setup_env import DEFAULT_REGION, MANIFEST_PATH, OUTPUT_DIR, READONLY_ROLE_NAME, run_setup
from teardown import run_teardown
from tracing import CrawlerTracer, verify_run

INVENTORY_PATH = OUTPUT_DIR / "inventory.json"
RISK_REPORT_PATH = OUTPUT_DIR / "risk_report.json"
LOGS_PATH = OUTPUT_DIR / "logs.json"
TRACE_PATH = OUTPUT_DIR / "crawler_trace.json"
VERIFICATION_PATH = OUTPUT_DIR / "verification.json"
CRAWLER_SESSION_NAME = "aws-agent-crawler-session"

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"


def _assume_readonly_session(region: str, session_name: str = CRAWLER_SESSION_NAME) -> tuple[boto3.Session, str]:
    """Assume the least-privilege read-only crawler role if present; otherwise fall back cleanly."""
    base = boto3.Session(region_name=region)
    sts = base.client("sts")
    ident = sts.get_caller_identity()
    account_id = ident["Account"]
    role_arn = f"arn:aws:iam::{account_id}:role/{READONLY_ROLE_NAME}"
    try:
        creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
        ro_session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )
        return ro_session, session_name
    except Exception as exc:
        print(f"  Note: Using base identity instead of assumed role ({exc})")
        fallback_user = ident["Arn"].split("/")[-1]
        return base, fallback_user


def _print_summary(
    inventory: dict[str, Any] | None,
    risk_report: dict[str, Any] | None,
    logs_data: dict[str, Any] | None,
    verification: dict[str, Any] | None,
) -> None:
    print("\n=== SUMMARY TABLE ===")
    if inventory:
        risk_by_arn = {a["arn"]: a["risk_level"] for a in (risk_report or {}).get("assessments", [])}
        log_counts: dict[str, int] = {}
        for entry in (logs_data or {}).get("logs", []):
            log_counts[entry["agent_name"]] = log_counts.get(entry["agent_name"], 0) + 1
        manifest_arns = set()
        if MANIFEST_PATH.exists():
            manifest_arns = {r["arn"] for r in json.loads(MANIFEST_PATH.read_text(encoding="utf-8")).get("resources", [])}

        header = f"{'Resource':<28} {'Type':<28} {'Kind':<15} {'Risk':<11} {'Logs (src/n)':<18} {'Check'}"
        print(header)
        print("-" * len(header))
        for rec in inventory.get("resources", []):
            name = rec["name"][:27]
            rtype = rec["resource_type"][:27]
            kind_lbl = f"{rec['kind']}/{rec['framework']}" if rec["kind"] == "agent" else "non-agent"
            risk_lbl = risk_by_arn.get(rec["arn"], "n/a")
            src = rec.get("log_source", "none")
            cnt = log_counts.get(rec["name"], 0)
            log_lbl = f"{src} ({cnt})" if src != "none" else "none"
            ok = rec["arn"] in manifest_arns if manifest_arns else True
            mark = f"{GREEN}PASS{RESET}" if ok else f"{YELLOW}EXTRA{RESET}"
            print(f"{name:<28} {rtype:<28} {kind_lbl:<15} {risk_lbl:<11} {log_lbl:<18} {mark}")

    if verification:
        print("\n=== TRACE VERIFICATION ===")
        for chk in verification.get("checks", []):
            if chk["passed"]:
                badge = f"{GREEN}[PASS]{RESET}"
            elif chk.get("pending_propagation"):
                badge = f"{YELLOW}[WAIT]{RESET}"
            else:
                badge = f"{RED}[FAIL]{RESET}"
            print(f"  {badge} {chk['name']}: {chk['reason']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="AWS Agent Crawler end-to-end runner")
    parser.add_argument("--stage", choices=["setup", "discover", "classify", "logs", "verify"], help="Run a single stage")
    parser.add_argument("--skip-setup", action="store_true", help="Skip stage 1 and reuse existing resources")
    parser.add_argument("--teardown", action="store_true", help="Delete all demo AWS resources")
    parser.add_argument("--region", default=DEFAULT_REGION, help="AWS region (default: ap-southeast-2)")
    parser.add_argument("--wait-cloudtrail", type=int, default=10, help="Seconds to poll CloudTrail during verify")
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    if args.teardown:
        run_teardown(region=args.region)
        return 0

    stages = [args.stage] if args.stage else (
        ["discover", "classify", "logs", "verify"] if args.skip_setup else ["setup", "discover", "classify", "logs", "verify"]
    )

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if MANIFEST_PATH.exists() else {}
    if "setup" in stages:
        manifest = run_setup(region=args.region)
        print(f"  -> {MANIFEST_PATH}")

    ro_stages = [s for s in stages if s in ("discover", "classify", "logs", "verify")]
    if not ro_stages:
        return 0

    ro_session, session_name = _assume_readonly_session(args.region)
    tracer = CrawlerTracer() if any(s in ro_stages for s in ("discover", "classify", "logs")) else None

    inventory = json.loads(INVENTORY_PATH.read_text(encoding="utf-8")) if INVENTORY_PATH.exists() else None
    risk_report = json.loads(RISK_REPORT_PATH.read_text(encoding="utf-8")) if RISK_REPORT_PATH.exists() else None
    logs_data = json.loads(LOGS_PATH.read_text(encoding="utf-8")) if LOGS_PATH.exists() else None
    verification = None

    if "discover" in ro_stages:
        print(f"[2/5] DISCOVER: Auto-discovering resources in {args.region} as {session_name}...")
        inventory = run_discover(ro_session, args.region, INVENTORY_PATH, tracer)
        reg_note = inventory["registry_probe"]["note"]
        print(f"  Found {inventory['total_resources']} resources ({inventory['agent_count']} agents, {inventory['non_agent_count']} non-agents). Registry: {reg_note[:90]}")
        for rec in inventory["resources"]:
            print(f"    - {rec['name']} [{rec['kind']}/{rec['framework']}] -> {rec['decision_reason']}")
        print(f"  -> {INVENTORY_PATH}")

    if "classify" in ro_stages:
        print("[3/5] CLASSIFY: Applying OWASP Agentic + MITRE ATLAS rules...")
        risk_report = run_classify(INVENTORY_PATH, RISK_REPORT_PATH, tracer=tracer)
        print(f"  Evaluated {risk_report['agent_count']} agents ({risk_report['risky_count']} risky).")
        for item in risk_report["assessments"]:
            ids = ", ".join(f"{r['rule_id']}({r['owasp_id']}/{','.join(r['atlas_ids'])})" for r in item["fired_rules"]) or "none"
            print(f"    - {item['name']}: {item['risk_level'].upper()} | rules={ids}")
        print(f"  -> {RISK_REPORT_PATH}")

    if "logs" in ro_stages:
        print("[4/5] LOGS: Collecting S3 OTel traces (custom), CloudTrail (managed), and CloudWatch metrics...")
        logs_data = run_collect_logs(ro_session, args.region, INVENTORY_PATH, LOGS_PATH, tracer)
        print(f"  Collected {logs_data['total_log_entries']} normalized log entries.")
        for name, perf in (logs_data.get("performance_summary") or {}).items():
            print(
                f"    - Perf ({name}): inv={perf['invocations']}, "
                f"avg_lat_ms={perf['avg_latency_ms']}, "
                f"avg_tokens={perf['avg_input_tokens']}in/{perf['avg_output_tokens']}out, "
                f"errors={perf['errors']}"
            )
        for k, v in (logs_data.get("notes") or {}).items():
            print(f"    - Note ({k}): {v}")
        print(f"  -> {LOGS_PATH}")

    if tracer is not None:
        bucket = manifest.get("bucket")
        trace_info = tracer.save(TRACE_PATH, s3_client=ro_session.client("s3", region_name=args.region), bucket=bucket)
        print(f"  Saved {trace_info['span_count']} crawler self-trace spans -> {TRACE_PATH}")

    if "verify" in ro_stages:
        print("[5/5] VERIFY: Checking trace completeness, manifest match, and CloudTrail...")
        ct = ro_session.client("cloudtrail", region_name=args.region)
        verification = verify_run(
            MANIFEST_PATH, INVENTORY_PATH, TRACE_PATH, VERIFICATION_PATH,
            ct_client=ct, session_name=session_name, wait_seconds=args.wait_cloudtrail,
        )
        print(f"  -> {VERIFICATION_PATH}")

    _print_summary(inventory, risk_report, logs_data, verification)
    return 0


if __name__ == "__main__":
    if os.name == "nt":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
