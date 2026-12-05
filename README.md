# AWS Agent Crawler

> **End-to-end AWS AI agent discovery, security governance (OWASP Agentic Top 10 + MITRE ATLAS), dual-path log & CloudWatch performance collection, and OpenTelemetry self-trace verification.**

Built on real AWS infrastructure in `ap-southeast-2` using **Amazon Bedrock AgentCore** (`Runtime` + `Harness`), **Amazon Nova Micro** (`apac.amazon.nova-micro-v1:0`), **Bedrock Guardrails**, **AWS CloudTrail**, **Amazon CloudWatch**, **Amazon S3**, and **OpenTelemetry**.

---

## Executive Dashboard

Run `python server.py --open` to launch the React + FastAPI governance console backed by real crawl outputs in `outputs/`:

![Executive Overview — Posture Brief, KPIs & Attack Path](docs/executive-dashboard.jpg)

| OWASP & ATLAS Matrix + Remediations | Dual-Path Performance Telemetry |
| :---: | :---: |
| ![OWASP Agentic Top 10 & MITRE ATLAS Matrix + Recommended Remediations](docs/governance-matrix-remediations.jpg) | ![Dual-Path Performance Telemetry — Runtime vs. LLM Latency & Tokens](docs/performance-telemetry.png) |

| Fleet & Risk Posture Inventory | Normalized S3 OTel & CloudTrail Stream |
| :---: | :---: |
| ![Fleet & Risk Posture — Discovered AWS Resources](docs/fleet-risk-posture.jpg) | ![Telemetry & Logs — Unified Normalized Event Stream](docs/normalized-event-stream.jpg) |

![Verification & Trace — 77-Span OpenTelemetry Waterfall & Attribute Inspector](docs/verification-trace-waterfall.png)

---

## Architecture & 5-Stage Pipeline

```mermaid
flowchart TD
    S1["[1/5] SETUP (setup_env.py)<br/>Provisions 5 real AWS resources + invokes agents"] --> M[("outputs/manifest.json<br/>Ground Truth")]
    S1 --> S2["[2/5] DISCOVER (crawler.py)<br/>Assumes read-only IAM role, scans AWS with 0 hardcoded IDs"]
    S2 --> INV[("outputs/inventory.json<br/>5 Resources: 3 Agents, 2 Non-Agents")]
    INV --> S3["[3/5] CLASSIFY (risk.py + risk_rules.yaml)<br/>Evaluates OWASP ASI01-ASI10 & MITRE ATLAS rules"]
    S3 --> RSK[("outputs/risk_report.json<br/>1 Risky, 2 Non-Risky")]
    INV --> S4["[4/5] LOGS (logs.py)<br/>S3 OTel (custom) + CloudTrail (managed) + CloudWatch metrics"]
    S4 --> LOG[("outputs/logs.json<br/>22 Logs + Performance Summary")]
    S2 & S3 & S4 --> TR["OpenTelemetry Self-Trace<br/>outputs/crawler_trace.json + S3"]
    M & INV & TR --> S5["[5/5] VERIFY (tracing.py)<br/>Completeness + Manifest Match + CloudTrail Match"]
    S5 --> VER[("outputs/verification.json<br/>3/3 Checks PASS")]
```

---

## Key Capabilities

1. **Least-Privilege Auto-Discovery (`crawler.py`)**
   - Assumes read-only IAM role `aws-agent-crawler-readonly` (`sts:AssumeRole`).
   - Discovers **AgentCore Harnesses**, **AgentCore Runtimes**, **Classic Bedrock Agents**, **AI Registries**, **AWS Lambda**, and **Amazon S3** with zero hardcoded resource IDs.
   - Separates AI agents from plain cloud resources using explicit rules (e.g., `classify_lambda` checks IAM Bedrock permissions, LLM env markers, and descriptions) and records `decision_reason` on every item.
   - Transparently captures AWS Starter SCP denials (`agent-registry:ListRegistries` → `AccessDeniedException`) in `registry_probe` without failing the run.

2. **Explainable Security Classification (`risk.py` + `risk_rules.yaml`)**
   - Declarative YAML rules mapped to **OWASP Top 10 for Agentic Applications** (`ASI01`, `ASI02`, `ASI03`, `ASI10`) and **MITRE ATLAS** (`AML.T0051`, `AML.T0053`, `AML.T0054`, `AML.T0086`).
   - Flags an agent as `risky` if any `high`-severity rule fires (`RISK_IAM_WILDCARD`, `RISK_NO_GUARDRAIL`, `RISK_WRITE_DELETE_TOOLS`), alongside `medium` posture checks (`RISK_PUBLIC_EXPOSURE`, `RISK_NO_LOGGING`).

3. **Unified Observability & Performance Telemetry (`logs.py`)**
   - **Custom agents (`otel_s3`):** Read OTLP `ResourceSpans` JSON directly from S3 (`otel-logs/<agent-name>/...`), extracting `duration_ms`, `model_id`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, and `gen_ai.response.finish_reasons`.
   - **AWS-managed agents (`cloudtrail`):** Read CloudTrail `.json.gz` data events from S3 (`AWSLogs/.../CloudTrail/...`) plus `cloudtrail:LookupEvents` management events.
   - **CloudWatch Performance Metrics (`performance_summary`):** Queries `AWS/Bedrock-AgentCore` (`Invocations`, `Latency`, `Errors`, `Throttles`) across all agents and `bedrock-agentcore` (`gen_ai.client.token.usage`, `gen_ai.client.operation.duration`) for managed agents—giving **both security and performance visibility** (latency, errors, token sizing) for every agent.

4. **Independent Self-Trace Verification (`tracing.py`)**
   - Wraps every stage and AWS SDK call in OpenTelemetry spans (`outputs/crawler_trace.json`, also uploaded to S3).
   - Runs 3 automated ground-truth checks: `completeness`, `manifest_ground_truth`, and `cloudtrail_ground_truth`.

---

## Verified Live Run Results (`ap-southeast-2`)

### Summary Table

```text
Resource                     Type                         Kind            Risk        Logs (src/n)       Check
--------------------------------------------------------------------------------------------------------------
bedrock_managed_harness      bedrock-agentcore-harness    agent/managed   non-risky   cloudtrail (15)    PASS
agentcore_safe_researcher    bedrock-agentcore-runtime    agent/custom    non-risky   otel_s3 (4)        PASS
agentcore_risky_ops          bedrock-agentcore-runtime    agent/custom    risky       otel_s3 (3)        PASS
plain-healthcheck-lambda     lambda-function              non-agent       n/a         none               PASS
aws-agent-crawler-748862858  s3-bucket                    non-agent       n/a         none               PASS
```

### Security & Risk Findings (`outputs/risk_report.json`)

| Agent | Framework | Risk Level | Fired Rules & Threat Mapping |
| :--- | :--- | :--- | :--- |
| `bedrock_managed_harness` | `managed` | `non-risky` | None (`guardrail_attached: true`, narrow IAM, read-only tool) |
| `agentcore_safe_researcher` | `custom` | `non-risky` | None (`guardrail_attached: true`, narrow IAM, read-only tools) |
| `agentcore_risky_ops` | `custom` | **`risky`** | `RISK_IAM_WILDCARD` (`ASI03` / `AML.T0053`), `RISK_NO_GUARDRAIL` (`ASI01` / `AML.T0051`, `AML.T0054`), `RISK_WRITE_DELETE_TOOLS` (`ASI02` / `AML.T0053`, `AML.T0086`), `RISK_PUBLIC_EXPOSURE` (`ASI01` / `AML.T0051`) |

### Performance & Token Telemetry (`outputs/logs.json`)

| Agent | Framework | Model | Invocations | Avg Runtime Latency | Avg LLM Duration | Avg Tokens (In / Out) | Errors |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `bedrock_managed_harness` | `managed` | `apac.amazon.nova-micro-v1:0` | 6 | 1752.17 ms | 989.19 ms | 26.0 / 7.0 | 0 |
| `agentcore_safe_researcher` | `custom` | `apac.amazon.nova-micro-v1:0` | 4 | 3026.25 ms | 1567.08 ms | 10.0 / 6.5 | 0 |
| `agentcore_risky_ops` | `custom` | `apac.amazon.nova-micro-v1:0` | 3 | 2213.67 ms | 801.05 ms | 10.0 / 5.0 | 0 |

### Trace Verification (`outputs/verification.json`)

- `[PASS] completeness`: `77` spans recorded across `discover` (`28` AWS child spans), `classify` (`0` local), and `logs` (`44` AWS child spans).
- `[PASS] manifest_ground_truth`: `5` expected, `5` discovered, `0` missing ARNs, `0` misclassified, `0` false-positive agents.
- `[PASS] cloudtrail_ground_truth`: Independently matched crawler API calls against CloudTrail events under `aws-agent-crawler-session`.

<details>
<summary>Sample JSON Snippets (<code>logs.json</code> &amp; <code>risk_report.json</code>)</summary>

**Normalized Log Entry (`otel_s3` custom agent):**
```json
{
  "agent_name": "agentcore_risky_ops",
  "framework": "custom",
  "operation": "agent.invoke",
  "timestamp": "2026-12-03T09:49:20.253169+00:00",
  "duration_ms": 877.93,
  "status": "OK",
  "source": "otel_s3",
  "model_id": "apac.amazon.nova-micro-v1:0",
  "input_tokens": 10,
  "output_tokens": 5,
  "finish_reason": "end_turn",
  "detail": "Ready for launch."
}
```

**Performance Summary Entry (`logs.json` → `performance_summary`):**
```json
"bedrock_managed_harness": {
  "framework": "managed",
  "model_id": "apac.amazon.nova-micro-v1:0",
  "invocations": 6,
  "avg_latency_ms": 1752.17,
  "avg_llm_duration_ms": 989.19,
  "errors": 0,
  "throttles": 0,
  "avg_input_tokens": 26.0,
  "avg_output_tokens": 7.0,
  "total_input_tokens": 130,
  "total_output_tokens": 35,
  "telemetry_sources": [
    "cloudwatch:AWS/Bedrock-AgentCore",
    "cloudwatch:bedrock-agentcore"
  ]
}
```

</details>

---

## Repository Layout

| File | Responsibility |
| :--- | :--- |
| [`setup_env.py`](setup_env.py) | Provisions S3, CloudTrail, Bedrock Guardrail, IAM roles, 2 custom AgentCore Runtimes, 1 managed AgentCore Harness, and 1 plain Lambda; invokes agents and writes `outputs/manifest.json`. |
| [`crawler.py`](crawler.py) | Auto-discovers AWS resources as `aws-agent-crawler-readonly`, applies agent vs. non-agent rules, inspects IAM/guardrails/tools/exposure, and writes `outputs/inventory.json`. |
| [`risk.py`](risk.py) | Evaluates declarative YAML risk rules uniformly across discovered agents and writes `outputs/risk_report.json`. |
| [`risk_rules.yaml`](risk_rules.yaml) | OWASP Agentic (`ASI01`–`ASI10`) and MITRE ATLAS (`AML.T...`) rule definitions. |
| [`logs.py`](logs.py) | Collects & normalizes S3 OTel logs (`custom`), CloudTrail data/management events (`managed`), and CloudWatch runtime/token metrics (`performance_summary`) into `outputs/logs.json`. |
| [`tracing.py`](tracing.py) | Wraps stages and AWS SDK calls in OpenTelemetry spans, uploads `crawler_trace.json` to S3, and runs the 3 verification checks (`outputs/verification.json`). |
| [`run_all.py`](run_all.py) | Single-command orchestrator (`--stage`, `--skip-setup`, `--wait-cloudtrail`, `--teardown`) printing banners, performance lines, summary table, and trace checks. |
| [`server.py`](server.py) | FastAPI executive dashboard backend (`/api/overview`, `/api/trace`, `/api/run-crawler`) + static SPA host (`python server.py --open`). |
| [`frontend/`](frontend/) | React + Vite + Tailwind executive posture UI (attack path, OWASP/ATLAS matrix, resource inspector, telemetry charts, OTel waterfall). |
| [`teardown.py`](teardown.py) | Deletes all provisioned AWS resources (harness, runtimes, guardrail, Lambda, CloudTrail, IAM roles, S3 bucket). |
| [`tests/test_crawler.py`](tests/test_crawler.py) | Deterministic offline unit tests across module seams (5/5 passing). |
| [`tests/test_server.py`](tests/test_server.py) | Offline FastAPI endpoint & SPA serving tests (2/2 passing). |

---

## Quick Start

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run all 5 stages end-to-end (creates real AWS resources, runs discovery/risk/logs/verify)
python run_all.py --wait-cloudtrail 15

# 3. Launch the Executive Dashboard (serves built frontend + live /api/* endpoints)
python server.py --open

# 4. Re-run discovery, classification, logs, CloudWatch metrics & verification without re-running setup
python run_all.py --skip-setup --wait-cloudtrail 15

# 5. Run offline unit tests
python -m pytest -v

# 6. Clean up all provisioned AWS resources after demo
python run_all.py --teardown
```

### Other Useful Commands

```powershell
# Run a single stage (setup | discover | classify | logs | verify)
python run_all.py --stage verify --wait-cloudtrail 15
```

---

## Verified AWS Platform Findings (`ap-southeast-2`)

- **Starter Free Plan Region Lock:** Standalone Starter accounts lock to one home region (`ap-southeast-2` for India signup); creating AWS Organizations voids Free Tier credits.
- **Classic Bedrock Agents Maintenance Mode:** `bedrock-agent:CreateAgent` entered Maintenance Mode on July 30, 2026 for accounts without prior usage; `setup_env.py` provisions AWS's managed successor **Amazon Bedrock AgentCore Harness** (`CreateHarness` / `InvokeHarness`), while `crawler.py` discovers both AgentCore Harnesses and classic Bedrock Agents.
- **AI Registry Starter SCP:** `agent-registry:ListRegistries` is explicitly denied by the AWS Starter Service Control Policy (`AccessDeniedException`); `crawler.py` records this limitation cleanly in `inventory.json` and continues.
- **CloudTrail Delivery Delay:** New management and data events typically appear in CloudTrail within 2–8 minutes; `logs.py` and `tracing.py` surface `pending_propagation` transparently instead of failing silently.
