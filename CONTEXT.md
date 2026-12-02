# Project Context: AWS Agent Crawler

## Domain & Purpose
Single-account AWS AI agent governance & observability prototype. Discovers AI agents and non-agent cloud resources, normalizes them into a fixed inventory schema, classifies agent security risks against OWASP Agentic Top 10 and MITRE ATLAS, collects agent execution logs from the proper source per agent type, and verifies its own OpenTelemetry self-trace against ground truth (`manifest.json` + CloudTrail).

## Target Environment (Verified Live)
- **AWS Account:** `748862858542` (Standalone Free Plan Starter, `$100` credits, no Organizations CreateAccount)
- **Region:** `ap-southeast-2` (Sydney — assigned Starter home region; multi-region dropdown disabled)
- **Admin Setup Identity:** IAM user `crawler-dev` (used by `setup_env.py` and `teardown.py`)
- **Read-Only Crawler Role:** `aws-agent-crawler-readonly` (assumed or referenced for least-privilege crawling; CloudTrail verification matches the crawler's active IAM identity)
- **Bedrock Model:** `apac.amazon.nova-micro-v1:0` / `amazon.nova-micro-v1:0` (cheapest active text model in `ap-southeast-2`)
- **Starter SCP Limitation:** `agent-registry:ListRegistries` and `bedrock-agentcore:ListRegistries` are denied by the Starter SCP (`AccessDeniedException`); `crawler.py` probes registry APIs inside `try/except` and logs the real limitation transparently.

## Domain Vocabulary & Architecture
- **Custom Agent (`framework=custom`):** Hosted on **Amazon Bedrock AgentCore Runtime** (`bedrock-agentcore-control` / `bedrock-agentcore`) via S3 Python `.zip` `codeConfiguration`. Emits OpenTelemetry spans directly to S3 (`otel-logs/<agent-name>/...`).
- **Managed Agent (`framework=managed`):** Hosted on **Amazon Bedrock AgentCore Harness** (`bedrock-agentcore-control` / `bedrock-agentcore`, successor to Classic Bedrock Agents which entered Maintenance Mode on July 30, 2026) with an attached Bedrock Guardrail (`bedrock:CreateGuardrail`). `crawler.py` also discovers classic Bedrock Agents (`bedrock-agent`) if present. Invocations (`InvokeHarness` / `InvokeAgent`) are logged via a CloudTrail Trail with `AdvancedEventSelectors` for `AWS::BedrockAgentCore::Runtime` and `AWS::Bedrock::AgentAlias` data events -> S3 bucket (plus `LookupEvents` for control-plane events).
- **Non-Agent (`kind=non-agent`):** Plain AWS resources (e.g., plain Lambda function with no LLM SDK/Bedrock calls, S3 artifact bucket) discovered to prove agent vs. non-agent separation.
- **5 Pipeline Stages (`run_all.py`):**
  1. `setup` (`setup_env.py`) -> `outputs/manifest.json` (ground truth)
  2. `discover` (`crawler.py`) -> `outputs/inventory.json`
  3. `classify` (`risk.py` + `risk_rules.yaml`) -> `outputs/risk_report.json`
  4. `logs` (`logs.py`) -> `outputs/logs.json`
  5. `verify` (`tracing.py`) -> `outputs/crawler_trace.json` + `outputs/verification.json`

## Verified Security Taxonomy
- **OWASP Top 10 for Agentic Applications:** `ASI01` (Agent Goal Hijack), `ASI02` (Tool Misuse and Exploitation), `ASI03` (Identity and Privilege Abuse), `ASI10` (Rogue Agents)
- **MITRE ATLAS:** `AML.T0051` (LLM Prompt Injection), `AML.T0053` (AI Agent Tool Invocation), `AML.T0054` (LLM Jailbreak), `AML.T0086` (Exfiltration via AI Agent Tool Invocation)
