import {
  Activity,
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Cpu,
  ExternalLink,
  Info,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { OverviewResponse, ResourceRecord } from "../types";
import { formatMs } from "../utils";
import { Pill, RiskPill, SeverityPill } from "./Badge";

interface OverviewTabProps {
  data: OverviewResponse;
  onSelectResource: (resource: ResourceRecord) => void;
  onNavigate: (tab: "overview" | "inventory" | "telemetry" | "verification") => void;
}

export function OverviewTab({
  data,
  onSelectResource,
  onNavigate,
}: OverviewTabProps) {
  const { posture, environment, inventory, risk_report, logs, verification, attack_paths, governance_matrix, remediation_queue } =
    data;

  const resources = inventory?.resources ?? [];
  const agents = resources.filter((r) => r.kind === "agent");
  const assessmentByArn = new Map(
    (risk_report?.assessments ?? []).map((a) => [a.arn, a]),
  );
  const perfEntries = Object.entries(logs?.performance_summary ?? {});
  const maxLatency = Math.max(
    1,
    ...perfEntries.map(([, m]) => m.avg_latency_ms ?? 0),
  );
  const checks = verification?.checks ?? [];
  const passedChecks = checks.filter((c) => c.passed).length;

  return (
    <div className="space-y-6">
      {/* Executive Narrative Header */}
      <section className="card-surface rounded-2xl p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div className="max-w-3xl">
            <div className="flex flex-wrap items-center gap-2">
              <Pill tone="accent">
                <Sparkles className="h-3 w-3" />
                Executive Posture Brief
              </Pill>
              <Pill tone="neutral" mono>
                {environment.account_id} · {environment.region}
              </Pill>
              {inventory?.registry_probe && !inventory.registry_probe.available && (
                <Pill tone="amber">
                  <Info className="h-3 w-3" />
                  Starter SCP: AI Registry probe restricted (logged transparently)
                </Pill>
              )}
            </div>
            <h1 className="mt-3 text-xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-2xl">
              {posture.risky_agents > 0
                ? `${posture.risky_agents} critical AI agent exposure detected across ${posture.agent_count} discovered Bedrock AgentCore workloads.`
                : `All ${posture.agent_count} discovered AI agents meet baseline OWASP & ATLAS controls.`}
            </h1>
            <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-secondary)]">
              Read-only crawl under{" "}
              <code className="rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 text-xs">
                {environment.readonly_role}
              </code>{" "}
              verified{" "}
              <strong className="font-semibold text-[var(--text-primary)]">
                {posture.total_resources} AWS resources
              </strong>{" "}
              ({posture.agent_count} agents, {posture.non_agent_count} non-agents), normalized{" "}
              <strong className="font-semibold text-[var(--text-primary)]">
                {logs?.total_log_entries ?? 0} telemetry events
              </strong>{" "}
              across S3 OpenTelemetry and CloudTrail, and validated{" "}
              <strong className="font-semibold text-[var(--text-primary)]">
                {passedChecks}/{checks.length || 3} ground-truth checks
              </strong>
              .
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2 no-print">
            <button
              onClick={() => onNavigate("inventory")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3.5 py-2 text-xs font-medium text-[var(--text-primary)] transition hover:bg-[var(--bg-subtle)]"
            >
              Inspect Fleet
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => onNavigate("verification")}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-3.5 py-2 text-xs font-medium text-white transition hover:opacity-90"
            >
              Audit Proof ({passedChecks}/{checks.length || 3})
              <ExternalLink className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </section>

      {/* 4 Executive KPI Cards */}
      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {/* Card 1: Fleet Compliance */}
        <div className="card-surface rounded-2xl p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[var(--text-muted)]">
            <span>Fleet Posture Score</span>
            <ShieldCheck className="h-4 w-4 text-[var(--emerald)]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight tabular-nums text-[var(--text-primary)]">
              {posture.compliance_pct}%
            </span>
            <span className="text-xs text-[var(--text-muted)]">
              {posture.compliant_agents} of {posture.agent_count} agents compliant
            </span>
          </div>
          <div className="mt-3 flex h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
            <div
              className="h-full bg-[var(--emerald)] transition-all"
              style={{ width: `${posture.compliance_pct}%` }}
            />
            <div
              className="h-full bg-[var(--rose)] transition-all"
              style={{ width: `${100 - posture.compliance_pct}%` }}
            />
          </div>
          <div className="mt-2 flex justify-between font-mono text-[11px] text-[var(--text-muted)]">
            <span>
              {posture.passed_rule_checks}/{posture.total_rule_checks} rule checks passed
            </span>
            <span>{posture.rule_pass_pct}%</span>
          </div>
        </div>

        {/* Card 2: Active Findings */}
        <div className="card-surface rounded-2xl p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[var(--text-muted)]">
            <span>Policy Violations</span>
            <ShieldAlert className="h-4 w-4 text-[var(--rose)]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight tabular-nums text-[var(--text-primary)]">
              {posture.total_findings}
            </span>
            <span className="text-xs text-[var(--text-muted)]">
              on {posture.risky_agents} risky agent
            </span>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            <Pill tone="rose" mono>
              {posture.severity_counts.high ?? 0} HIGH
            </Pill>
            <Pill tone="amber" mono>
              {posture.severity_counts.medium ?? 0} MEDIUM
            </Pill>
            <Pill tone="neutral" mono>
              {risk_report?.rules_loaded ?? 5} RULES
            </Pill>
          </div>
        </div>

        {/* Card 3: Inventory & Ground Truth */}
        <div className="card-surface rounded-2xl p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[var(--text-muted)]">
            <span>Asset Classification</span>
            <Cpu className="h-4 w-4 text-[var(--accent)]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight tabular-nums text-[var(--text-primary)]">
              {posture.total_resources}
            </span>
            <span className="text-xs text-[var(--text-muted)]">resources verified</span>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            <Pill tone="accent" mono>
              {posture.agent_count} AI AGENTS
            </Pill>
            <Pill tone="neutral" mono>
              {posture.non_agent_count} NON-AGENTS
            </Pill>
          </div>
        </div>

        {/* Card 4: Observability & Audit Seal */}
        <div className="card-surface rounded-2xl p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[var(--text-muted)]">
            <span>Observability &amp; Trace Proof</span>
            <Activity className="h-4 w-4 text-[var(--emerald)]" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tracking-tight tabular-nums text-[var(--text-primary)]">
              {passedChecks}/{checks.length || 3}
            </span>
            <span className="text-xs font-medium text-[var(--emerald)]">
              {verification?.all_passed ? "All Checks PASS" : "Needs Attention"}
            </span>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            <Pill tone="neutral" mono>
              {logs?.total_log_entries ?? 0} LOGS
            </Pill>
            <Pill tone="neutral" mono>
              {data.trace_summary?.span_count ?? 0} OTEL SPANS
            </Pill>
          </div>
        </div>
      </section>

      {/* Hero Row: Toxic Combination Attack Path + Fleet Comparison */}
      <section className="grid gap-6 lg:grid-cols-12">
        {/* Attack Path (7 cols) */}
        <div className="card-surface flex flex-col justify-between rounded-2xl p-5 sm:p-6 lg:col-span-7">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--rose)]">
                  <AlertOctagon className="h-4 w-4" />
                  Toxic Combination Attack Path
                </div>
                <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
                  Uncontained Blast Radius Chain
                </h2>
              </div>
              {attack_paths[0] && (
                <button
                  onClick={() => {
                    const target = resources.find((r) => r.arn === attack_paths[0].arn);
                    if (target) onSelectResource(target);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-hairline)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] transition hover:bg-[var(--bg-subtle)] no-print"
                >
                  Inspect Agent
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {attack_paths.length > 0 ? (
              <div className="mt-5 space-y-5">
                {attack_paths.map((path) => (
                  <div key={path.arn} className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[var(--rose-soft)] px-3.5 py-2 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-[var(--rose)]">
                          {path.agent_name}
                        </span>
                        <Pill tone="neutral" mono>
                          {path.framework}
                        </Pill>
                      </div>
                      <span className="font-mono text-[11px] font-medium text-[var(--rose)]">
                        {path.fired_count} chained posture failures
                      </span>
                    </div>

                    {/* Visual Horizontal Chain */}
                    <div className="grid gap-2.5 sm:grid-cols-2 xl:flex xl:items-stretch xl:gap-2">
                      {path.steps.map((step, index) => (
                        <div key={step.rule_id} className="contents">
                          <button
                            type="button"
                            onClick={() => {
                              const target = resources.find((r) => r.arn === path.arn);
                              if (target) onSelectResource(target);
                            }}
                            className="flex flex-1 flex-col justify-between rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3.5 text-left transition hover:border-[var(--rose)] hover:bg-[var(--bg-hover)]"
                          >
                            <div>
                              <div className="flex items-center justify-between gap-1">
                                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                                  0{index + 1} · {step.stage}
                                </span>
                                <span
                                  className="h-2 w-2 rounded-full"
                                  style={{
                                    backgroundColor:
                                      step.severity === "high"
                                        ? "var(--rose)"
                                        : "var(--amber)",
                                  }}
                                />
                              </div>
                              <div className="mt-1.5 text-xs font-semibold leading-snug text-[var(--text-primary)]">
                                {step.detail}
                              </div>
                            </div>
                            <div className="mt-3 flex flex-wrap gap-1 border-t border-[var(--border-hairline)] pt-2">
                              <span className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[var(--accent)]">
                                {step.owasp_id}
                              </span>
                              {step.atlas_ids.slice(0, 1).map((atlas) => (
                                <span
                                  key={atlas}
                                  className="rounded bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]"
                                >
                                  {atlas}
                                </span>
                              ))}
                            </div>
                          </button>
                          {index < path.steps.length - 1 && (
                            <ArrowRight className="hidden h-4 w-4 shrink-0 self-center text-[var(--rose)] xl:block" />
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="mt-5 flex items-center gap-3 rounded-xl bg-[var(--emerald-soft)] p-4 text-sm text-[var(--emerald)]">
                <CheckCircle2 className="h-5 w-5 shrink-0" />
                <span>No toxic attack paths detected across active agents.</span>
              </div>
            )}
          </div>

          <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-hairline)] pt-3.5 text-xs text-[var(--text-muted)]">
            <span>
              Why this matters: Untrusted prompt input can reach destructive S3 actions without a
              guardrail or IAM boundary.
            </span>
            <span className="font-mono text-[11px]">Source: risk_report.json</span>
          </div>
        </div>

        {/* Agent Fleet Comparison (5 cols) */}
        <div className="card-surface rounded-2xl p-5 sm:p-6 lg:col-span-5">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                AI Agent Fleet
              </div>
              <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
                Hardened Baselines vs. Risky Runtime
              </h2>
            </div>
            <span className="font-mono text-xs text-[var(--text-muted)]">
              {agents.length} agents
            </span>
          </div>

          <div className="mt-4 space-y-2.5">
            {agents.map((agent) => {
              const assessment = assessmentByArn.get(agent.arn);
              const riskLevel = assessment?.risk_level ?? "non-risky";
              const wildcard = agent.role_permissions_summary?.has_wildcard_action ?? false;
              return (
                <button
                  key={agent.arn}
                  type="button"
                  onClick={() => onSelectResource(agent)}
                  className="group flex w-full flex-col gap-2.5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3.5 text-left transition hover:border-[var(--accent)] hover:bg-[var(--bg-hover)]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="truncate font-mono text-xs font-semibold text-[var(--text-primary)] group-hover:text-[var(--accent)]">
                          {agent.name}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                        {agent.resource_type} · {agent.framework}
                      </div>
                    </div>
                    <RiskPill level={riskLevel} />
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    <Pill tone={agent.guardrail_attached ? "emerald" : "rose"} mono>
                      <Lock className="h-3 w-3" />
                      {agent.guardrail_attached ? "Guardrail On" : "No Guardrail"}
                    </Pill>
                    <Pill tone={wildcard ? "rose" : "neutral"} mono>
                      {wildcard ? "IAM: *" : "IAM: Scoped"}
                    </Pill>
                    <Pill tone="neutral" mono>
                      {agent.log_source}
                    </Pill>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Middle Row: OWASP & MITRE Matrix + Remediation & Verification Seal */}
      <section className="grid gap-6 lg:grid-cols-12">
        {/* Governance Matrix (7 cols) */}
        <div className="card-surface rounded-2xl p-5 sm:p-6 lg:col-span-7">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Governance Coverage
              </div>
              <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
                OWASP Agentic Top 10 &amp; MITRE ATLAS Controls
              </h2>
            </div>
            <span className="font-mono text-xs text-[var(--text-muted)]">
              {governance_matrix.length} rules
            </span>
          </div>

          <div className="mt-4 overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border-hairline)] text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  <th className="py-2.5 pr-3 font-medium">Control Rule</th>
                  <th className="py-2.5 pr-3 font-medium">OWASP</th>
                  <th className="py-2.5 pr-3 font-medium">MITRE ATLAS</th>
                  <th className="py-2.5 pr-3 font-medium">Severity</th>
                  <th className="py-2.5 font-medium text-right">Fleet Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {governance_matrix.map((row) => (
                  <tr key={row.rule_id} className="transition hover:bg-[var(--bg-subtle)]">
                    <td className="py-3 pr-3">
                      <div className="font-medium text-[var(--text-primary)]">{row.title}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-[var(--text-muted)]">
                        {row.rule_id}
                      </div>
                    </td>
                    <td className="py-3 pr-3">
                      <Pill tone="accent" mono>
                        {row.owasp_id}
                      </Pill>
                    </td>
                    <td className="py-3 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {row.atlas_ids.map((id) => (
                          <span
                            key={id}
                            className="rounded border border-[var(--border-hairline)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
                          >
                            {id}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 pr-3">
                      <SeverityPill severity={row.severity} />
                    </td>
                    <td className="py-3 text-right">
                      {row.status === "violated" ? (
                        <Pill tone="rose" mono>
                          {row.fail_count}/{row.evaluated_agents} Failed
                        </Pill>
                      ) : (
                        <Pill tone="emerald" mono>
                          {row.evaluated_agents}/{row.evaluated_agents} Pass
                        </Pill>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Prioritized Remediation Queue & Verification Seal (5 cols) */}
        <div className="space-y-6 lg:col-span-5">
          <div className="card-surface rounded-2xl p-5 sm:p-6">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  Action Queue
                </div>
                <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
                  Recommended Remediations
                </h2>
              </div>
              <span className="font-mono text-xs text-[var(--text-muted)]">
                {remediation_queue.length} open
              </span>
            </div>

            <div className="mt-4 space-y-2.5">
              {remediation_queue.map((item) => (
                <button
                  key={`${item.agent_id}-${item.rule_id}`}
                  type="button"
                  onClick={() => {
                    const target = resources.find((r) => r.arn === item.agent_arn);
                    if (target) onSelectResource(target);
                  }}
                  className="w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 text-left transition hover:border-[var(--accent)]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityPill severity={item.severity} />
                    <span className="font-mono text-[11px] text-[var(--text-muted)]">
                      {item.owasp_id} · {item.agent_name}
                    </span>
                  </div>
                  <div className="mt-1.5 text-xs font-semibold text-[var(--text-primary)]">
                    {item.title}
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                    {item.remediation}
                  </p>
                </button>
              ))}
              {remediation_queue.length === 0 && (
                <div className="rounded-xl bg-[var(--emerald-soft)] p-3.5 text-xs text-[var(--emerald)]">
                  No open remediations required.
                </div>
              )}
            </div>
          </div>

          {/* Ground-Truth Audit Seal */}
          <div className="card-surface rounded-2xl p-5">
            <div className="flex items-center justify-between">
              <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Independent Verification Seal
              </div>
              <Pill tone={verification?.all_passed ? "emerald" : "amber"} mono>
                {verification?.all_passed ? "VERIFIED PASS" : "PARTIAL"}
              </Pill>
            </div>
            <div className="mt-3 space-y-2">
              {checks.map((chk) => (
                <div
                  key={chk.name}
                  className="flex items-start justify-between gap-3 rounded-lg bg-[var(--bg-subtle)] px-3 py-2 text-xs"
                >
                  <div className="flex items-start gap-2">
                    <CheckCircle2
                      className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${
                        chk.passed ? "text-[var(--emerald)]" : "text-[var(--amber)]"
                      }`}
                    />
                    <div>
                      <div className="font-mono font-medium text-[var(--text-primary)]">
                        {chk.name}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)]">{chk.reason}</div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Bottom Row: CloudWatch & OTel Performance Snapshot */}
      <section className="card-surface rounded-2xl p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              Dual-Path Performance Telemetry
            </div>
            <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
              Runtime Latency vs. LLM Inference &amp; Token Usage (CloudWatch + OTel S3)
            </h2>
          </div>
          <button
            onClick={() => onNavigate("telemetry")}
            className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-hairline)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] transition hover:bg-[var(--bg-subtle)] no-print"
          >
            Explore 22 Logs
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="mt-5 grid gap-4 md:grid-cols-3">
          {perfEntries.map(([agentName, metric]) => {
            const rtPct = Math.round(((metric.avg_latency_ms ?? 0) / maxLatency) * 100);
            const llmPct = Math.round(((metric.avg_llm_duration_ms ?? 0) / maxLatency) * 100);
            return (
              <div
                key={agentName}
                className="subtle-surface flex flex-col justify-between rounded-xl p-4"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold text-[var(--text-primary)]">
                      {agentName}
                    </span>
                    <Pill tone="neutral" mono>
                      {metric.framework}
                    </Pill>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-[var(--text-muted)]">
                    {metric.model_id || "apac.amazon.nova-micro-v1:0"}
                  </div>

                  {/* Proportional Dual Latency Bars */}
                  <div className="mt-4 space-y-2.5 text-[11px]">
                    <div>
                      <div className="mb-1 flex justify-between text-[var(--text-secondary)]">
                        <span>Avg Runtime Latency</span>
                        <span className="font-mono font-semibold tabular-nums">
                          {formatMs(metric.avg_latency_ms)}
                        </span>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--bg-surface)]">
                        <div
                          className="h-full rounded-full bg-[var(--accent)]"
                          style={{ width: `${rtPct}%` }}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="mb-1 flex justify-between text-[var(--text-secondary)]">
                        <span>Avg LLM Duration</span>
                        <span className="font-mono font-semibold tabular-nums">
                          {formatMs(metric.avg_llm_duration_ms)}
                        </span>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--bg-surface)]">
                        <div
                          className="h-full rounded-full bg-[var(--emerald)]"
                          style={{ width: `${llmPct}%` }}
                        />
                      </div>
                    </div>
                  </div>
                </div>

                <div className="mt-4 grid grid-cols-3 gap-2 border-t border-[var(--border-hairline)] pt-3 text-center">
                  <div>
                    <div className="text-[10px] text-[var(--text-muted)]">Invocations</div>
                    <div className="font-mono text-xs font-semibold tabular-nums">
                      {metric.invocations}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-[var(--text-muted)]">Tokens In/Out</div>
                    <div className="font-mono text-xs font-semibold tabular-nums">
                      {metric.avg_input_tokens ?? "—"} / {metric.avg_output_tokens ?? "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-[var(--text-muted)]">Errors</div>
                    <div className="font-mono text-xs font-semibold text-[var(--emerald)] tabular-nums">
                      {metric.errors}
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
