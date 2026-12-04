import { useMemo, useState } from "react";
import { AlertCircle, ChevronRight, Lock, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import type { OverviewResponse, ResourceRecord } from "../types";
import { Pill, RiskPill } from "./Badge";

interface InventoryTabProps {
  data: OverviewResponse;
  onSelectResource: (resource: ResourceRecord) => void;
}

type FilterMode = "all" | "agent" | "risky" | "non-agent";

export function InventoryTab({ data, onSelectResource }: InventoryTabProps) {
  const [filter, setFilter] = useState<FilterMode>("all");
  const [query, setQuery] = useState("");

  const resources = data.inventory?.resources ?? [];
  const assessmentByArn = useMemo(
    () => new Map((data.risk_report?.assessments ?? []).map((a) => [a.arn, a])),
    [data.risk_report],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return resources.filter((res) => {
      const assessment = assessmentByArn.get(res.arn);
      const isRisky = assessment?.risk_level === "risky";
      if (filter === "agent" && res.kind !== "agent") return false;
      if (filter === "non-agent" && res.kind !== "non-agent") return false;
      if (filter === "risky" && !isRisky) return false;
      if (!q) return true;
      return (
        res.name.toLowerCase().includes(q) ||
        res.resource_type.toLowerCase().includes(q) ||
        res.decision_reason.toLowerCase().includes(q) ||
        res.arn.toLowerCase().includes(q)
      );
    });
  }, [resources, assessmentByArn, filter, query]);

  const counts = {
    all: resources.length,
    agent: resources.filter((r) => r.kind === "agent").length,
    risky: resources.filter((r) => assessmentByArn.get(r.arn)?.risk_level === "risky").length,
    "non-agent": resources.filter((r) => r.kind === "non-agent").length,
  };

  const probe = data.inventory?.registry_probe;

  return (
    <div className="space-y-6">
      {/* Filter & Search Bar */}
      <div className="card-surface flex flex-col justify-between gap-4 rounded-2xl p-4 sm:flex-row sm:items-center">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ["all", `All Resources (${counts.all})`],
              ["agent", `AI Agents (${counts.agent})`],
              ["risky", `Risky (${counts.risky})`],
              ["non-agent", `Non-Agents (${counts["non-agent"]})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`rounded-xl px-3 py-1.5 text-xs font-medium transition ${
                filter === key
                  ? "bg-[var(--accent)] text-white"
                  : "bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by resource, ARN, reason..."
            className="w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] py-1.5 pl-9 pr-3 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
          />
        </div>
      </div>

      {/* Inventory Table */}
      <div className="card-surface overflow-hidden rounded-2xl">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                <th className="px-5 py-3 font-medium">Resource</th>
                <th className="px-4 py-3 font-medium">Classification &amp; Proof</th>
                <th className="px-4 py-3 font-medium">Guardrail &amp; IAM</th>
                <th className="px-4 py-3 font-medium">Exposure &amp; Logs</th>
                <th className="px-4 py-3 font-medium">Posture</th>
                <th className="px-5 py-3 text-right font-medium">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {filtered.map((res) => {
                const assessment = assessmentByArn.get(res.arn);
                const riskLevel =
                  res.kind === "agent" ? assessment?.risk_level ?? "non-risky" : "n/a";
                const wildcard = res.role_permissions_summary?.has_wildcard_action ?? false;
                return (
                  <tr
                    key={res.arn}
                    onClick={() => onSelectResource(res)}
                    className="cursor-pointer transition hover:bg-[var(--bg-subtle)]"
                  >
                    <td className="px-5 py-4">
                      <div className="font-mono font-semibold text-[var(--text-primary)]">
                        {res.name}
                      </div>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        <Pill tone="neutral" mono>
                          {res.resource_type}
                        </Pill>
                      </div>
                    </td>

                    <td className="max-w-xs px-4 py-4">
                      <div className="flex items-center gap-1.5">
                        <Pill tone={res.kind === "agent" ? "accent" : "neutral"} mono>
                          {res.kind === "agent" ? `agent/${res.framework}` : "non-agent"}
                        </Pill>
                      </div>
                      <p className="mt-1.5 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                        {res.decision_reason}
                      </p>
                    </td>

                    <td className="px-4 py-4">
                      <div className="flex flex-col gap-1.5">
                        <div>
                          {res.guardrail_attached === true ? (
                            <Pill tone="emerald" mono>
                              <ShieldCheck className="h-3 w-3" />
                              Guardrail Attached
                            </Pill>
                          ) : res.guardrail_attached === false ? (
                            <Pill tone="rose" mono>
                              <ShieldAlert className="h-3 w-3" />
                              No Guardrail
                            </Pill>
                          ) : (
                            <span className="text-[11px] text-[var(--text-muted)]">N/A</span>
                          )}
                        </div>
                        {res.role_permissions_summary ? (
                          <div>
                            <Pill tone={wildcard ? "rose" : "neutral"} mono>
                              <Lock className="h-3 w-3" />
                              {wildcard
                                ? "IAM: * (Wildcard)"
                                : `IAM: ${res.role_permissions_summary.actions.length} scoped actions`}
                            </Pill>
                          </div>
                        ) : (
                          <span className="text-[11px] text-[var(--text-muted)]">No IAM role</span>
                        )}
                      </div>
                    </td>

                    <td className="px-4 py-4">
                      <div className="flex flex-col gap-1.5 font-mono text-[11px]">
                        <span
                          className={
                            res.network_exposure === "public-unauthenticated"
                              ? "font-semibold text-[var(--amber)]"
                              : "text-[var(--text-secondary)]"
                          }
                        >
                          {res.network_exposure || "—"}
                        </span>
                        <span className="text-[var(--text-muted)]">logs: {res.log_source}</span>
                      </div>
                    </td>

                    <td className="px-4 py-4">
                      <div className="flex flex-col items-start gap-1">
                        <RiskPill level={riskLevel} />
                        {assessment && assessment.fired_count > 0 && (
                          <span className="font-mono text-[11px] text-[var(--rose)]">
                            {assessment.fired_count} rules fired
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="px-5 py-4 text-right">
                      <span className="inline-flex items-center gap-1 font-medium text-[var(--accent)]">
                        Details
                        <ChevronRight className="h-3.5 w-3.5" />
                      </span>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-10 text-center text-xs text-[var(--text-muted)]">
                    No resources match your current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Starter SCP Registry Probe Disclosure */}
      {probe && (
        <div className="card-surface rounded-2xl p-5">
          <div className="flex items-start gap-3">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--amber)]" />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-primary)]">
                  AWS AI Registry Probe (<code className="normal-case">agent-registry:ListRegistries</code>)
                </h3>
                <Pill tone={probe.available ? "emerald" : "amber"} mono>
                  {probe.available ? "AVAILABLE" : "STARTER SCP RESTRICTED"}
                </Pill>
              </div>
              <p className="mt-2 break-all rounded-xl bg-[var(--bg-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-secondary)]">
                {probe.note}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
