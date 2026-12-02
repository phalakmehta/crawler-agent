# AWS Agent Crawler

An end-to-end Python crawler that discovers AI agents and non-agent resources in an AWS account (`ap-southeast-2`), classifies agent security posture against the **OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`)** and **MITRE ATLAS (`AML.T...`)**, collects execution logs from the right source per agent type (**S3 OpenTelemetry** for custom agents, **CloudTrail** for AWS-managed agents), and verifies its own OpenTelemetry self-trace against `manifest.json` and CloudTrail.

## Flow

```
[1/5] SETUP      ──▶ Creates real AWS resources + invokes agents ──▶ outputs/manifest.json
       │
[2/5] DISCOVER   ──▶ Auto-discovers AgentCore Runtimes, Harnesses,   ──▶ outputs/inventory.json
                     Bedrock Agents, Registry, Lambdas, S3 (read-only role)
       │
[3/5] CLASSIFY   ──▶ Evaluates risk_rules.yaml (OWASP + MITRE ATLAS) ──▶ outputs/risk_report.json
       │
[4/5] LOGS       ──▶ Custom agents: OTel JSON from S3
                     Managed agents: CloudTrail data & control events ──▶ outputs/logs.json
       │
[5/5] VERIFY     ──▶ Completeness + manifest match + CloudTrail match ──▶ outputs/verification.json
                                                                           outputs/crawler_trace.json
```

## Files

| File | Purpose (1-minute summary) |
| --- | --- |
| `setup_env.py` | Provisions 5 real AWS resources (`agentcore_safe_researcher`, `agentcore_risky_ops`, `bedrock_managed_harness`, `plain-healthcheck-lambda`, S3 + CloudTrail trail) and invokes every agent with `apac.amazon.nova-micro-v1:0`. |
| `crawler.py` | Assumes read-only role `aws-agent-crawler-readonly`, auto-discovers resources with zero hardcoded IDs, applies visible agent vs. non-agent rules, and saves `ResourceRecord` JSON. |
| `risk.py` | Evaluates `risk_rules.yaml` uniformly across discovered agents (`risky` if any `high` severity rule fires). |
| `risk_rules.yaml` | Declarative OWASP Agentic (`ASI01`, `ASI02`, `ASI03`, `ASI10`) + MITRE ATLAS (`AML.T0051`, `AML.T0053`, `AML.T0054`, `AML.T0086`) rule definitions. |
| `logs.py` | Collects OTel `ResourceSpans` JSON from S3 for custom agents and CloudTrail data/management logs for managed agents into one uniform log schema. |
| `tracing.py` | Wraps every stage and AWS API call in OpenTelemetry spans, uploads `crawler_trace.json` to S3, and runs the 3 ground-truth verification checks. |
| `run_all.py` | Single-command runner (`--stage`, `--skip-setup`, `--teardown`) printing banners, output paths, summary table, and check results. |
| `teardown.py` | Deletes every created AWS resource so account spend stays near zero. |

## Quick Start

```powershell
pip install -r requirements.txt
python run_all.py
```

### Useful Flags

```powershell
# Re-run discovery, classification, logs, and verification without re-running setup
python run_all.py --skip-setup

# Re-check CloudTrail verification a few minutes later once AWS flushes events
python run_all.py --stage verify --wait-cloudtrail 15

# Tear down all AWS resources right after your demo
python run_all.py --teardown
```

## Verified Account & Platform Findings (`ap-southeast-2`)
- **Starter Free Plan Region Lock:** AWS Starter Free Plan accounts lock to one home region (`ap-southeast-2` for India signup).
- **Classic Bedrock Agents Maintenance Mode:** `bedrock-agent:CreateAgent` entered Maintenance Mode on July 30, 2026 for accounts without prior usage; `setup_env.py` provisions AWS's managed successor **Amazon Bedrock AgentCore Harness** (`CreateHarness` / `InvokeHarness`), while `crawler.py` discovers both AgentCore Harnesses and classic Bedrock Agents.
- **AI Registry Starter SCP:** `agent-registry:ListRegistries` is explicitly denied by AWS Starter's Service Control Policy (`AccessDeniedException`); the crawler probes it inside `try/except`, records the real SCP denial in the trace and `inventory.json`, and continues cleanly.
- **CloudTrail Delivery Delay:** `InvokeHarness` data events (`AWS::BedrockAgentCore::Runtime`) and crawler management events typically arrive in CloudTrail within 2–8 minutes; `logs.py` and `tracing.py` surface pending propagation explicitly rather than faking results.
