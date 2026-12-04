import { useMemo, useState } from "react";
import { Activity, Clock, Database, Search } from "lucide-react";
import type { OverviewResponse } from "../types";
import { formatMs, formatRelativeOrTime } from "../utils";
import { Pill } from "./Badge";

interface TelemetryTabProps {
  data: OverviewResponse;
}

export function TelemetryTab({ data }: TelemetryTabProps) {
  const [sourceFilter, setSourceFilter] = useState<"all" | "otel_s3" | "cloudtrail">("all");
  const [agentFilter, setAgentFilter] = useState<string>("all");
  const [query, setQuery] = useState("");

  const logs = data.logs?.logs ?? [];
  const perfEntries = Object.entries(data.logs?.performance_summary ?? {});
  const maxLatency = Math.max(1, ...perfEntries.map(([, p]) => p.avg_latency_ms ?? 0));
  const maxTokens = Math.max(
    1,
    ...perfEntries.map(([, p]) => (p.avg_input_tokens ?? 0) + (p.avg_output_tokens ?? 0)),
  );

  const agentNames = useMemo(
    () => Array.from(new Set(logs.map((l) => l.agent_name))),
    [logs],
  );

  const filteredLogs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs.filter((entry) => {
      if (sourceFilter !== "all" && entry.source !== sourceFilter) return false;
      if (agentFilter !== "all" && entry.agent_name !== agentFilter) return false;
      if (!q) return true;
      return (
        entry.agent_name.toLowerCase().includes(q) ||
        entry.operation.toLowerCase().includes(q) ||
        entry.detail.toLowerCase().includes(q) ||
        (entry.model_id || "").toLowerCase().includes(q)
      );
    });
  }, [logs, sourceFilter, agentFilter, query]);

  const otelCount = logs.filter((l) => l.source === "otel_s3").length;
  const ctCount = logs.filter((l) => l.source === "cloudtrail").length;

  return (
    <div className="space-y-6">
      {/* CloudWatch & OTel Comparative Analytics */}
      <section className="grid gap-6 lg:grid-cols-2">
        {/* Latency & LLM Duration */}
        <div className="card-surface rounded-2xl p-5 sm:p-6">
          <div className="flex items-center justify-between">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                <Clock className="h-4 w-4" />
                Latency Profile (CloudWatch)
              </div>
              <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
                End-to-End Runtime vs. LLM Inference
              </h2>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-[var(--text-muted)]">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[var(--accent)]" />
                Runtime
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[var(--emerald)]" />
                LLM Call
              </span>
            </div>
          </div>

          <div className="mt-5 space-y-4">
            {perfEntries.map(([name, metric]) => {
              const rtW = Math.round(((metric.avg_latency_ms ?? 0) / maxLatency) * 100);
              const llmW = Math.round(((metric.avg_llm_duration_ms ?? 0) / maxLatency) * 100);
              return (
                <div key={name} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-[var(--text-primary)]">
                        {name}
                      </span>
                      <Pill tone="neutral" mono>
                        {metric.invocations} runs
                      </Pill>
                    </div>
                    <span className="font-mono text-[11px] text-[var(--text-muted)]">
                      {formatMs(metric.avg_latency_ms)} / {formatMs(metric.avg_llm_duration_ms)}
                    </span>
                  </div>
                  <div className="space-y-1">
                    <div className="h-2.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                      <div
                        className="h-full rounded-full bg-[var(--accent)]"
                        style={{ width: `${rtW}%` }}
                      />
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                      <div
                        className="h-full rounded-full bg-[var(--emerald)]"
                        style={{ width: `${llmW}%` }}
                      />
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Token Economics & Telemetry Sources */}
        <div className="card-surface rounded-2xl p-5 sm:p-6">
          <div className="flex items-center justify-between">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                <Activity className="h-4 w-4" />
                GenAI Token Economics
              </div>
              <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
                Avg Input / Output Tokens per Invocation
              </h2>
            </div>
            <Pill tone="neutral" mono>
              apac.amazon.nova-micro-v1:0
            </Pill>
          </div>

          <div className="mt-5 space-y-4">
            {perfEntries.map(([name, metric]) => {
              const inTok = metric.avg_input_tokens ?? 0;
              const outTok = metric.avg_output_tokens ?? 0;
              const inW = Math.round((inTok / maxTokens) * 100);
              const outW = Math.round((outTok / maxTokens) * 100);
              return (
                <div key={name} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-[var(--text-primary)]">
                      {name}
                    </span>
                    <span className="font-mono text-[11px] text-[var(--text-muted)]">
                      avg {inTok} in · {outTok} out (total {metric.total_input_tokens}/
                      {metric.total_output_tokens})
                    </span>
                  </div>
                  <div className="flex h-3 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                    <div
                      className="h-full bg-[var(--accent)]"
                      style={{ width: `${inW}%` }}
                      title={`Input: ${inTok}`}
                    />
                    <div
                      className="h-full bg-[var(--amber)]"
                      style={{ width: `${outW}%` }}
                      title={`Output: ${outTok}`}
                    />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {metric.telemetry_sources.map((src) => (
                      <span
                        key={src}
                        className="rounded border border-[var(--border-hairline)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]"
                      >
                        {src}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Normalized Dual-Path Log Explorer */}
      <section className="card-surface overflow-hidden rounded-2xl">
        <div className="flex flex-col justify-between gap-4 border-b border-[var(--border-hairline)] p-5 sm:flex-row sm:items-center">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              <Database className="h-4 w-4" />
              Normalized Event Stream (<code className="normal-case">logs.json</code>)
            </div>
            <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
              Unified Schema Across S3 OpenTelemetry &amp; CloudTrail
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ["all", `All (${logs.length})`],
                ["otel_s3", `OTel S3 (${otelCount})`],
                ["cloudtrail", `CloudTrail (${ctCount})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setSourceFilter(key)}
                className={`rounded-xl px-3 py-1.5 text-xs font-medium transition ${
                  sourceFilter === key
                    ? "bg-[var(--accent)] text-white"
                    : "bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {label}
              </button>
            ))}

            <select
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
              aria-label="Filter by agent"
              className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-1.5 text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
            >
              <option value="all">All Agents</option>
              {agentNames.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search operation, detail..."
                className="w-48 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] py-1.5 pl-8 pr-3 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                <th className="px-5 py-3 font-medium">Timestamp</th>
                <th className="px-4 py-3 font-medium">Agent</th>
                <th className="px-4 py-3 font-medium">Source</th>
                <th className="px-4 py-3 font-medium">Operation</th>
                <th className="px-4 py-3 font-medium">Duration</th>
                <th className="px-4 py-3 font-medium">Tokens</th>
                <th className="px-5 py-3 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {filteredLogs.map((entry, idx) => (
                <tr
                  key={`${entry.timestamp}-${entry.operation}-${idx}`}
                  className="transition hover:bg-[var(--bg-subtle)]"
                >
                  <td className="whitespace-nowrap px-5 py-3 font-mono text-[11px] text-[var(--text-muted)]">
                    {formatRelativeOrTime(entry.timestamp)}
                  </td>
                  <td className="px-4 py-3 font-mono font-medium text-[var(--text-primary)]">
                    {entry.agent_name}
                  </td>
                  <td className="px-4 py-3">
                    <Pill tone={entry.source === "otel_s3" ? "accent" : "neutral"} mono>
                      {entry.source}
                    </Pill>
                  </td>
                  <td className="px-4 py-3 font-mono text-[var(--text-primary)]">
                    {entry.operation}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono tabular-nums text-[var(--text-secondary)]">
                    {formatMs(entry.duration_ms)}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono tabular-nums text-[var(--text-secondary)]">
                    {entry.input_tokens !== null || entry.output_tokens !== null
                      ? `${entry.input_tokens ?? "—"} / ${entry.output_tokens ?? "—"}`
                      : "—"}
                  </td>
                  <td className="max-w-xs truncate px-5 py-3 text-[11px] text-[var(--text-secondary)]" title={entry.detail}>
                    {entry.detail || "—"}
                  </td>
                </tr>
              ))}
              {filteredLogs.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-5 py-8 text-center text-xs text-[var(--text-muted)]">
                    No normalized logs match the active filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
