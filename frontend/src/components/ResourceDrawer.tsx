import { useEffect } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  X,
} from "lucide-react";
import type { LogEntry, PerformanceMetric, ResourceRecord, RiskAssessment } from "../types";
import { formatMs, formatRelativeOrTime, isWriteOrDeleteTool } from "../utils";
import { Pill, RiskPill, SeverityPill } from "./Badge";

interface ResourceDrawerProps {
  resource: ResourceRecord | null;
  assessment: RiskAssessment | null;
  performance: PerformanceMetric | null;
  logs: LogEntry[];
  onClose: () => void;
}

export function ResourceDrawer({
  resource,
  assessment,
  performance,
  logs,
  onClose,
}: ResourceDrawerProps) {
  useEffect(() => {
    if (!resource) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [resource, onClose]);

  if (!resource) return null;

  const isAgent = resource.kind === "agent";
  const riskLevel = assessment ? assessment.risk_level : isAgent ? "non-risky" : "n/a";
  const actions = resource.role_permissions_summary?.actions ?? [];
  const wildcard = resource.role_permissions_summary?.has_wildcard_action ?? false;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-[2px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={`Inspect ${resource.name}`}
    >
      <div
        className="flex h-full w-full max-w-2xl flex-col overflow-hidden border-l border-[var(--border-hairline)] bg-[var(--bg-surface)] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[var(--border-hairline)] px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <RiskPill level={riskLevel} />
              <Pill tone={isAgent ? "accent" : "neutral"} mono>
                {isAgent ? `${resource.kind}/${resource.framework}` : "non-agent"}
              </Pill>
              <Pill tone="neutral" mono>
                {resource.resource_type}
              </Pill>
            </div>
            <h2 className="mt-2 truncate text-xl font-semibold tracking-tight text-[var(--text-primary)]">
              {resource.name}
            </h2>
            <p className="mt-1 break-all font-mono text-[11px] text-[var(--text-muted)]">
              {resource.arn}
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-[var(--border-hairline)] p-2 text-[var(--text-muted)] transition hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
            aria-label="Close inspector"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
          {/* Classification Decision */}
          <section className="subtle-surface rounded-xl p-4">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              Discovery Classification Proof
            </div>
            <p className="mt-1.5 text-sm leading-relaxed text-[var(--text-primary)]">
              {resource.decision_reason}
            </p>
            <div className="mt-3 grid grid-cols-2 gap-3 border-t border-[var(--border-hairline)] pt-3 text-xs sm:grid-cols-4">
              <div>
                <div className="text-[var(--text-muted)]">Region</div>
                <div className="mt-0.5 font-mono font-medium">{resource.region}</div>
              </div>
              <div>
                <div className="text-[var(--text-muted)]">Exposure</div>
                <div className="mt-0.5 font-mono font-medium">
                  {resource.network_exposure || "—"}
                </div>
              </div>
              <div>
                <div className="text-[var(--text-muted)]">Guardrail</div>
                <div className="mt-0.5 font-medium">
                  {resource.guardrail_attached === true
                    ? "Attached"
                    : resource.guardrail_attached === false
                      ? "Missing"
                      : "N/A"}
                </div>
              </div>
              <div>
                <div className="text-[var(--text-muted)]">Log Path</div>
                <div className="mt-0.5 font-mono font-medium">{resource.log_source}</div>
              </div>
            </div>
          </section>

          {/* Fired Risk Rules */}
          {isAgent && (
            <section>
              <div className="mb-2.5 flex items-center justify-between">
                <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  {assessment && assessment.fired_count > 0 ? (
                    <ShieldAlert className="h-4 w-4 text-[var(--rose)]" />
                  ) : (
                    <ShieldCheck className="h-4 w-4 text-[var(--emerald)]" />
                  )}
                  OWASP Agentic &amp; MITRE ATLAS Findings
                </h3>
                <span className="font-mono text-xs text-[var(--text-muted)]">
                  {assessment?.fired_count ?? 0} fired
                </span>
              </div>

              {assessment && assessment.fired_rules.length > 0 ? (
                <div className="space-y-2.5">
                  {assessment.fired_rules.map((rule) => (
                    <div
                      key={rule.rule_id}
                      className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <SeverityPill severity={rule.severity} />
                          <span className="text-sm font-semibold text-[var(--text-primary)]">
                            {rule.title}
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-[var(--text-muted)]">
                          {rule.rule_id}
                        </span>
                      </div>
                      <p className="mt-2 text-xs leading-relaxed text-[var(--text-secondary)]">
                        {rule.reason}
                      </p>
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        <Pill tone="accent" mono>
                          OWASP {rule.owasp_id}: {rule.owasp_name}
                        </Pill>
                        {rule.atlas_ids.map((atlas) => (
                          <Pill key={atlas} tone="neutral" mono>
                            ATLAS {atlas}
                          </Pill>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="flex items-center gap-3 rounded-xl border border-[var(--border-hairline)] bg-[var(--emerald-soft)] p-4 text-xs text-[var(--emerald)]">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  <span>
                    All 5 OWASP Agentic &amp; MITRE ATLAS posture rules passed cleanly for this
                    agent.
                  </span>
                </div>
              )}
            </section>
          )}

          {/* IAM Permissions */}
          <section>
            <div className="mb-2.5 flex items-center justify-between">
              <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                <KeyRound className="h-4 w-4" />
                Execution IAM Role &amp; Actions
              </h3>
              {wildcard && (
                <Pill tone="rose" mono>
                  <AlertTriangle className="h-3 w-3" />
                  WILDCARD *
                </Pill>
              )}
            </div>
            {resource.iam_role ? (
              <div className="subtle-surface rounded-xl p-4">
                <div className="break-all font-mono text-xs text-[var(--text-primary)]">
                  {resource.iam_role}
                </div>
                {actions.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {actions.map((act) => (
                      <span
                        key={act}
                        className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                          act === "*" || act.endsWith(":*")
                            ? "border-transparent bg-[var(--rose-soft)] font-semibold text-[var(--rose)]"
                            : "border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                        }`}
                      >
                        {act}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="subtle-surface rounded-xl p-3.5 text-xs text-[var(--text-muted)]">
                {resource.field_notes?.iam_role || "No execution IAM role attached."}
              </div>
            )}
          </section>

          {/* Tools & Guardrail Metadata */}
          {isAgent && (
            <section className="grid gap-4 sm:grid-cols-2">
              <div className="subtle-surface rounded-xl p-4">
                <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  <Wrench className="h-3.5 w-3.5" />
                  Registered Tools ({resource.tools.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {resource.tools.length > 0 ? (
                    resource.tools.map((tool) => {
                      const riskyTool = isWriteOrDeleteTool(tool);
                      return (
                        <Pill key={tool} tone={riskyTool ? "rose" : "emerald"} mono>
                          {tool}
                        </Pill>
                      );
                    })
                  ) : (
                    <span className="text-xs text-[var(--text-muted)]">None discovered</span>
                  )}
                </div>
              </div>

              <div className="subtle-surface rounded-xl p-4">
                <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  <Lock className="h-3.5 w-3.5" />
                  Runtime Metadata
                </div>
                <dl className="space-y-1.5 text-xs">
                  {Object.entries(resource.metadata || {}).map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2">
                      <dt className="font-mono text-[var(--text-muted)]">{k}</dt>
                      <dd className="truncate font-mono text-[var(--text-primary)]">{String(v)}</dd>
                    </div>
                  ))}
                  {Object.keys(resource.metadata || {}).length === 0 && (
                    <span className="text-[var(--text-muted)]">No metadata recorded</span>
                  )}
                </dl>
              </div>
            </section>
          )}

          {/* Performance & Recent Logs */}
          {performance && (
            <section>
              <h3 className="mb-2.5 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                <Terminal className="h-4 w-4" />
                Live Telemetry Summary
              </h3>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <div className="subtle-surface rounded-xl p-3">
                  <div className="text-[11px] text-[var(--text-muted)]">Invocations</div>
                  <div className="mt-1 font-mono text-base font-semibold tabular-nums">
                    {performance.invocations}
                  </div>
                </div>
                <div className="subtle-surface rounded-xl p-3">
                  <div className="text-[11px] text-[var(--text-muted)]">Avg Runtime</div>
                  <div className="mt-1 font-mono text-base font-semibold tabular-nums">
                    {formatMs(performance.avg_latency_ms)}
                  </div>
                </div>
                <div className="subtle-surface rounded-xl p-3">
                  <div className="text-[11px] text-[var(--text-muted)]">Avg LLM</div>
                  <div className="mt-1 font-mono text-base font-semibold tabular-nums">
                    {formatMs(performance.avg_llm_duration_ms)}
                  </div>
                </div>
                <div className="subtle-surface rounded-xl p-3">
                  <div className="text-[11px] text-[var(--text-muted)]">Avg Tokens</div>
                  <div className="mt-1 font-mono text-sm font-semibold tabular-nums">
                    {performance.avg_input_tokens ?? "—"} / {performance.avg_output_tokens ?? "—"}
                  </div>
                </div>
              </div>
            </section>
          )}

          {logs.length > 0 && (
            <section>
              <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Recent Normalized Logs ({logs.length})
              </div>
              <div className="divide-y divide-[var(--border-hairline)] rounded-xl border border-[var(--border-hairline)]">
                {logs.slice(0, 5).map((entry, idx) => (
                  <div key={`${entry.timestamp}-${idx}`} className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-medium text-[var(--text-primary)]">
                          {entry.operation}
                        </span>
                        <Pill tone={entry.source === "otel_s3" ? "accent" : "neutral"} mono>
                          {entry.source}
                        </Pill>
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-[var(--text-muted)]">
                        {entry.detail}
                      </div>
                    </div>
                    <div className="shrink-0 text-right font-mono text-[11px] text-[var(--text-muted)]">
                      <div>{formatMs(entry.duration_ms)}</div>
                      <div>{formatRelativeOrTime(entry.timestamp)}</div>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
