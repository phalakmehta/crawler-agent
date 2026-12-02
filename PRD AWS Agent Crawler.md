# PRD: AWS Agent Crawler

Phalak Mehta · Internship home assignment · December 2026

## 1. One-line summary

A single Python crawler that logs into an AWS account, finds every AI agent and non-agent resource in it, classifies each agent as risky or non-risky (OWASP agentic risks + MITRE ATLAS), collects each agent's logs the correct way (OpenTelemetry to S3 for custom agents, CloudTrail for AWS-managed agents), and traces its own work so we can prove the crawler did the right thing.

## 2. Goals and non-goals

**Goals**

- Run the whole thing end to end with one command and watch every step print to the screen.
- Use real AWS resources and real logs. No synthetic or hand-written data.
- Produce structured (JSON) output at every stage, so the output can be checked and re-used.
- Trace the crawler itself, and automatically check that the trace is correct.
- Keep the code small and readable (target: 8 small Python/YAML files listed in section 9, concise enough to explain every line in the interview).

**Non-goals**

- No web UI, no database, no scheduler, no multi-cloud, no ML models for risk scoring.
- No attempt to be a production security product. Rules are simple and explainable on purpose.

## 3. Interpreting the assignment (assumptions to confirm)

| Assignment line | How I will build it |
| --- | --- |
| "Get into an AWS account, spin up an AWS account" | Use one standalone AWS Free Plan account (`ap-southeast-2`, locked by AWS Starter defaults). Do **not** join or create an AWS Organization, as that voids Free Tier credits. The setup script provisions all test resources inside this account. |
| "Create some agents and non-agents" | Setup script creates a small, real set (see section 5) using `apac.amazon.nova-micro-v1:0` / `amazon.nova-micro-v1:0`. |
| "AgentCore, auto-discovery, AI registry" | The crawler discovers agents via `bedrock-agentcore-control` (`list_agent_runtimes`, `get_agent_runtime`, `list_gateways`, `list_memories`, `list_policy_engines`) and `bedrock-agent` (`list_agents`, `get_agent`, `list_agent_action_groups`), and probes `agent-registry-control` / `bedrock-agentcore` registry APIs. Live check on `ap-southeast-2` showed `list_registries` is explicitly denied by the AWS Starter SCP (`AccessDeniedException`), so the crawler records that limitation cleanly instead of failing. |
| "OWASP agentic risk, MITRE ATLAS" | A rule file maps findings to OWASP agentic threat IDs and ATLAS technique IDs. (The assignment says "meter atlas"; I read this as MITRE ATLAS.) |
| "Custom agents will not log directly" | Custom agents emit OpenTelemetry traces; an OTel collector/exporter writes them to an S3 bucket; the crawler reads from S3. |
| "Other agents: logs from CloudTrail" | AWS-managed agents are read via the CloudTrail LookupEvents API (or CloudTrail logs in S3). No OTel needed. |
| "Crawler has its own tracing, and check it is right" | The crawler wraps each step in an OpenTelemetry span, and a verifier cross-checks the trace against ground truth (section 7). |

## 4. High-level flow

The crawler runs five visible stages. Each stage prints what it is doing and writes a JSON file.

1. **Setup** (run once): create the real resources in the sandbox account and write `manifest.json`, the list of what was created. This is our ground truth.
2. **Discover**: list agents and non-agents from the account. Output: `inventory.json`.
3. **Classify**: apply risk rules to each agent. Output: `risk_report.json`.
4. **Collect logs**: custom agents via S3 (OTel), managed agents via CloudTrail. Output: `logs.json`.
5. **Self-check**: verify the crawler's own trace and compare inventory against the manifest. Output: `verification.json`.

The final console summary is one table: resource, type, agent or not, risk level, where its logs came from, and a pass/fail check mark.

## 5. Real environment created by the setup script

Keep it small. About five resources is enough to show every branch of the crawler.

| Resource | Kind | Why it exists | Log path |
| --- | --- | --- | --- |
| Custom agent on Bedrock AgentCore Runtime (instrumented with OpenTelemetry) | Agent, custom | Shows the OTel to S3 path | OTel then S3 |
| Second custom agent with a deliberately risky setup (broad IAM role, no guardrail, write-capable tool) | Agent, custom | Shows a risky classification | OTel then S3 |
| Bedrock AgentCore Harness (AWS-managed successor to Classic Bedrock Agents, with guardrail and narrow role) | Agent, AWS-managed | Shows a non-risky classification and the CloudTrail path | CloudTrail |
| Lambda function (plain, no LLM) | Non-agent | Proves the crawler can tell agents from non-agents | none |
| S3 bucket or EC2 instance | Non-agent | A second non-agent type | none |

After setup, the script invokes each agent a few times with real prompts, so that real traces and real CloudTrail events exist. Everything the crawler later reads comes from those real invocations.

## 6. Functional requirements

### 6.1 Discovery

- List AgentCore runtimes, AgentCore harnesses, and classic Bedrock agents with boto3 (list then describe).
- List non-agent resources (Lambda functions, S3 buckets, EC2) so the inventory shows both groups.
- Decide agent vs non-agent with a visible rule (for example: is it an AgentCore runtime or Bedrock agent, or does a Lambda call a Bedrock model). Print the reason next to every decision.
- Auto-discovery means no hard-coded resource IDs. The crawler finds them by listing.

### 6.2 Structured extraction

Every discovered resource is turned into one record with a fixed schema, defined once as a Python dataclass (or pydantic model):

- `id`, `name`, `arn`, `region`
- `kind` (agent or non-agent), `framework` (custom or managed)
- `iam_role`, `role_permissions_summary`
- `guardrail_attached` (true/false), `tools` (list), `network_exposure`
- `log_source` (otel\_s3 or cloudtrail or none)
- `discovered_at` (timestamp)

If a field cannot be read, store `null` and a reason. Never guess a value.

### 6.3 Risk classification (OWASP + MITRE ATLAS)

- A small `risk_rules.yaml` lists rules. Each rule has: a check on the record, a severity, one OWASP Top 10 for Agentic Applications ID (`ASI01`–`ASI10`), and one or more MITRE ATLAS technique IDs (`AML.T0051`, `AML.T0053`, `AML.T0054`, `AML.T0080`, `AML.T0086`).
- Example rules: IAM role has wildcard actions (`ASI03`, `AML.T0053`); no guardrail attached (`ASI01`, `AML.T0051`/`AML.T0054`); agent has a tool that can write or delete (`ASI02`, `AML.T0053`/`AML.T0086`); agent has public network exposure (`ASI01`/`ASI03`, `AML.T0051`); no logging path configured (`ASI10`, `AML.T0053`).
- An agent is **risky** if any high-severity rule fires, otherwise **non-risky**. Output lists which rules fired and why.
- Verified OWASP Agentic IDs against `genai.owasp.org` (`ASI01`–`ASI10`) and MITRE ATLAS IDs against `atlas.mitre.org`.

### 6.4 Log collection

- **Custom agents:** read OTel trace files from the S3 bucket, parse them, and extract agent name, operation, timestamp, duration, and status.
- **Managed agents:** read CloudTrail data events from the CloudTrail S3 log bucket (configured by setup for `AWS::BedrockAgentCore::Runtime` and `AWS::Bedrock::AgentAlias` so `InvokeHarness` / `InvokeAgent` is recorded) plus `LookupEvents` for control-plane activity, and normalize to the same fields.
- Both paths output the same `logs.json` shape, so downstream code does not care where logs came from.
- Note: `InvokeHarness` and `InvokeAgent` are CloudTrail **data events** (not logged in default 90-day `LookupEvents` history), and events can arrive with a delay of several minutes. The setup script enables a CloudTrail trail for both resource types, and the crawler reports clearly if data events are still arriving.

### 6.5 Crawler self-tracing

- Each stage and each AWS API call the crawler makes is wrapped in an OpenTelemetry span, with attributes such as `stage`, `api`, `resource_id`, and `result_count`.
- Spans are written to a local `crawler_trace.json` file and also uploaded to S3.
- Keep it to one small `tracing.py` helper with a decorator, so every function gets traced the same way.

## 7. How "right tracing" is verified

The requirement is not only to trace, but to check that the tracing is correct. The verifier runs three simple checks and prints pass or fail for each:

1. **Completeness:** every stage has a span, and every stage span has the expected child spans (for example, one span per AWS API call).
2. **Ground truth for discovery:** the inventory must match `manifest.json` from setup. Every resource we created was found, and nothing we did not create is labelled an agent. Report anything missing or extra.
3. **Ground truth for API calls:** the crawler's own AWS calls also show up in CloudTrail under its IAM role. The number and type of calls in the trace should match what CloudTrail recorded. This is an independent source, so it shows the trace is honest and not just self-reported.

Any failure is shown in red in the console with the exact reason. A visible failure that is explained is better than a hidden one, so the demo is allowed to show a failing check and how it was caught.

## 8. Transparency in the demo

- One command: `python run_all.py`. It runs the stages in order and prints a banner for each one, for example `[2/5] DISCOVER: listing Bedrock agents... found 2`.
- Each stage also prints the path of the JSON file it wrote, so the interviewer can open it.
- Flags: `--stage discover` to run a single stage, `--skip-setup` to reuse existing resources, and `--teardown` to delete everything.
- A short flow diagram in the README (setup, discover, classify, logs, verify) matching the console banners.
- I will say plainly in the demo what works, what is a limitation (for example, CloudTrail delay), and what I would do next.

## 9. Proposed code layout (kept small on purpose)

```
aws-agent-crawler/
  setup_env.py     # creates the real resources, writes manifest.json
  crawler.py       # discover + extract (boto3 + dataclass)
  risk.py          # loads risk_rules.yaml, classifies
  logs.py          # OTel-from-S3 and CloudTrail readers
  tracing.py       # OTel span helper + verifier
  risk_rules.yaml  # rule, severity, OWASP ID, ATLAS ID
  run_all.py       # runs the 5 stages, prints the summary
  teardown.py      # deletes everything created
  README.md        # flow diagram, how to run, what each file does
```

Stack: Python 3, boto3, opentelemetry-sdk, pyyaml. No frameworks beyond that.

## 10. Non-functional requirements

- **Simplicity:** one function per job, short functions, comments that explain why, not what.
- **Security:** the crawler uses a read-only IAM role (list, describe, get, CloudTrail lookup, S3 read). Setup uses a separate role. No access keys in code or in git; use environment variables or a profile.
- **Cost:** small resources only, and teardown after the demo. Set an AWS budget alert before starting.
- **Reliability:** each AWS call has a try/except that records the error in the trace and continues, so one failure does not stop the whole run.

## 11. Success criteria

- Fresh run from empty to final summary works with one command.
- The inventory matches the manifest exactly (all created agents and non-agents found, correct agent/non-agent label).
- At least one agent is classified risky and one non-risky, each with the fired rules and the OWASP and ATLAS IDs shown.
- Logs for custom agents come from S3 (OTel) and logs for the managed agent come from CloudTrail, both in the same output shape.
- The trace verifier shows all three checks, and I can explain how each one works.
- I can open any file and explain it in under a minute.

## 12. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| AgentCore or registry APIs differ from what I expect, or are not enabled in my region | Check the boto3 docs and region support on day one; fall back to Bedrock agents plus AgentCore runtime listing and say so openly |
| CloudTrail events are delayed | Invoke agents early in setup, wait and retry with a visible countdown, keep a saved real run as backup |
| AWS cost or leftover resources | Budget alert, small resources, `--teardown` |
| OTel pipeline takes too long to set up | Use the simplest exporter that writes to S3 (or the OTel collector's S3 exporter) and keep one pipeline for all custom agents |
| Over-building | This document is the scope. Anything not listed here is out of scope |

## 13. Suggested plan

1. **Day 1:** AWS account, IAM roles, budget alert, setup script, create the real resources, invoke agents.
2. **Day 2:** Discovery and structured extraction, then risk rules.
3. **Day 3:** Log collection (S3 and CloudTrail), then tracing and the verifier.
4. **Day 4:** `run_all.py`, console output polish, README and flow diagram, two full dry runs, practice explaining the code.

## 14. Questions the interviewer may ask (prepare answers)

- Why these risk rules, and how do they map to OWASP and ATLAS?
- How does the crawler know something is an agent and not a normal Lambda?
- Why OpenTelemetry for custom agents but CloudTrail for managed ones?
- How do you know your own trace is correct?
- What would you change to run this across many accounts or at larger scale?
- What did not work, and what would you do next?
