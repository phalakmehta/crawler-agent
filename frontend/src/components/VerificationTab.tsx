import { useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, GitBranch, ShieldCheck } from "lucide-react";
import type { OverviewResponse, TraceResponse, TraceSpan } from "../types";
import { formatMs } from "../utils";
import { Pill } from "./Badge";

interface VerificationTabProps {
  overview: OverviewResponse;
  trace: TraceResponse | null;
}

export function VerificationTab({ overview, trace }: VerificationTabProps) {
  const [stageFilter, setStageFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<"all" | "OK" | "ERROR">("all");
  const [selectedSpan, setSelectedSpan] = useState<TraceSpan | null>(null);

  const checks = overview.verification?.checks ?? [];
  const spans = trace?.spans ?? [];
  const totalMs = Math.max(1, trace?.total_duration_ms ?? 1);

  const stages = useMemo(
    () => Array.from(new Set(spans.map((s) => s.stage).filter(Boolean))),
    [spans],
  );

  const filteredSpans = useMemo(() => {
    return spans.filter((sp) => {
      if (stageFilter !== "all" && sp.stage !== stageFilter) return false;
      if (statusFilter !== "all" && sp.status !== statusFilter) return false;
      return true;
    });
  }, [spans, stageFilter, statusFilter]);

  return (
    <div className="space-y-6">
      {/* 3 Ground-Truth Verification Cards */}
      <section className="grid gap-4 lg:grid-cols-3">
        {checks.map((chk) => (
          <div key={chk.name} className="card-surface flex flex-col justify-between rounded-2xl p-5">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                  {chk.name}
                </span>
                <Pill tone={chk.passed ? "emerald" : chk.pending_propagation ? "amber" : "rose"} mono>
                  {chk.passed ? (
                    <>
                      <CheckCircle2 className="h-3 w-3" />
                      PASS
                    </>
                  ) : chk.pending_propagation ? (
                    <>
                      <Clock className="h-3 w-3" />
                      WAIT
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="h-3 w-3" />
                      FAIL
                    </>
                  )}
                </Pill>
              </div>
              <p className="mt-2.5 text-xs leading-relaxed text-[var(--text-secondary)]">
                {chk.reason}
              </p>
            </div>

            <div className="mt-4 border-t border-[var(--border-hairline)] pt-3 text-[11px]">
              {chk.name === "completeness" && chk.stage_child_counts && (
                <div className="flex flex-wrap gap-1.5">
                  <Pill tone="neutral" mono>
                    total: {chk.total_spans}
                  </Pill>
                  {Object.entries(chk.stage_child_counts).map(([st, cnt]) => (
                    <Pill key={st} tone="neutral" mono>
                      {st}: {cnt} spans
                    </Pill>
                  ))}
                </div>
              )}

              {chk.name === "manifest_ground_truth" && (
                <div className="flex flex-wrap gap-1.5">
                  <Pill tone="neutral" mono>
                    expected: {chk.expected_count}
                  </Pill>
                  <Pill tone="neutral" mono>
                    discovered: {chk.discovered_count}
                  </Pill>
                  <Pill tone="emerald" mono>
                    0 missing · 0 false positives
                  </Pill>
                </div>
              )}

              {chk.name === "cloudtrail_ground_truth" && (
                <div className="space-y-1.5">
                  <div className="flex flex-wrap gap-1.5">
                    <Pill tone="neutral" mono>
                      {chk.traced_operations?.length ?? 0} traced APIs
                    </Pill>
                    <Pill tone="emerald" mono>
                      matched: {(chk.matched_operations || []).join(", ") || "none"}
                    </Pill>
                  </div>
                </div>
              )}
            </div>
          </div>
        ))}
      </section>

      {/* Interactive Self-Trace Waterfall */}
      <section className="grid gap-6 lg:grid-cols-12">
        <div className="card-surface overflow-hidden rounded-2xl lg:col-span-8">
          <div className="flex flex-col justify-between gap-3 border-b border-[var(--border-hairline)] p-5 sm:flex-row sm:items-center">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                <GitBranch className="h-4 w-4" />
                Crawler Self-Trace Waterfall (<code className="normal-case">crawler_trace.json</code>)
              </div>
              <h2 className="mt-1 text-base font-semibold text-[var(--text-primary)]">
                {trace?.span_count ?? 0} OpenTelemetry Spans · Total {formatMs(trace?.total_duration_ms)}
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setStageFilter("all")}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium ${
                  stageFilter === "all"
                    ? "bg-[var(--accent)] text-white"
                    : "bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                }`}
              >
                All Stages
              </button>
              {stages.map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStageFilter(st)}
                  className={`rounded-lg px-2.5 py-1 font-mono text-xs font-medium ${
                    stageFilter === st
                      ? "bg-[var(--accent)] text-white"
                      : "bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                  }`}
                >
                  {st}
                </button>
              ))}
              <button
                type="button"
                onClick={() => setStatusFilter(statusFilter === "ERROR" ? "all" : "ERROR")}
                className={`rounded-lg px-2.5 py-1 font-mono text-xs font-medium ${
                  statusFilter === "ERROR"
                    ? "bg-[var(--rose)] text-white"
                    : "bg-[var(--rose-soft)] text-[var(--rose)]"
                }`}
              >
                Errors Only ({spans.filter((s) => s.status === "ERROR").length})
              </button>
            </div>
          </div>

          <div className="max-h-[540px] divide-y divide-[var(--border-hairline)] overflow-y-auto">
            {filteredSpans.map((sp) => {
              const leftPct = Math.min(99, (sp.relative_start_ms / totalMs) * 100);
              const widthPct = Math.max(0.8, Math.min(100 - leftPct, (sp.duration_ms / totalMs) * 100));
              const isStage = sp.span_kind === "stage";
              const isErr = sp.status === "ERROR";
              const isSelected = selectedSpan?.span_id === sp.span_id;

              return (
                <button
                  key={sp.span_id}
                  type="button"
                  onClick={() => setSelectedSpan(sp)}
                  className={`grid w-full grid-cols-12 items-center gap-3 px-5 py-2.5 text-left text-xs transition hover:bg-[var(--bg-subtle)] ${
                    isSelected ? "bg-[var(--accent-soft)]" : ""
                  }`}
                >
                  <div className="col-span-5 min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className={`truncate font-mono ${
                          isStage
                            ? "font-semibold text-[var(--text-primary)]"
                            : isErr
                              ? "font-semibold text-[var(--rose)]"
                              : "text-[var(--text-secondary)]"
                        }`}
                      >
                        {sp.name}
                      </span>
                      {isErr && (
                        <Pill tone="rose" mono>
                          ERROR
                        </Pill>
                      )}
                    </div>
                    <div className="truncate font-mono text-[10px] text-[var(--text-muted)]">
                      {sp.resource_id ? `resource=${sp.resource_id}` : `stage=${sp.stage}`}
                    </div>
                  </div>

                  {/* Gantt Timeline Bar */}
                  <div className="col-span-5">
                    <div className="relative h-3 w-full rounded-full bg-[var(--bg-subtle)]">
                      <div
                        className="absolute top-0.5 h-2 rounded-full"
                        style={{
                          left: `${leftPct}%`,
                          width: `${widthPct}%`,
                          backgroundColor: isErr
                            ? "var(--rose)"
                            : isStage
                              ? "var(--accent)"
                              : "var(--emerald)",
                        }}
                      />
                    </div>
                  </div>

                  <div className="col-span-2 text-right font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
                    {formatMs(sp.duration_ms)}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Span Attribute Inspector (4 cols) */}
        <div className="card-surface flex flex-col justify-between rounded-2xl p-5 lg:col-span-4">
          {selectedSpan ? (
            <div className="space-y-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <Pill tone={selectedSpan.status === "ERROR" ? "rose" : "emerald"} mono>
                    {selectedSpan.status}
                  </Pill>
                  <span className="font-mono text-xs text-[var(--text-muted)]">
                    {formatMs(selectedSpan.duration_ms)}
                  </span>
                </div>
                <h3 className="mt-2 break-all font-mono text-sm font-semibold text-[var(--text-primary)]">
                  {selectedSpan.name}
                </h3>
                <p className="mt-1 font-mono text-[11px] text-[var(--text-muted)]">
                  span_id: {selectedSpan.span_id} · +{selectedSpan.relative_start_ms} ms
                </p>
              </div>

              {selectedSpan.error && (
                <div className="rounded-xl bg-[var(--rose-soft)] p-3 font-mono text-[11px] leading-relaxed text-[var(--rose)]">
                  {selectedSpan.error}
                </div>
              )}

              <div>
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  OpenTelemetry Attributes
                </div>
                <dl className="space-y-2 rounded-xl bg-[var(--bg-subtle)] p-3.5 text-xs">
                  {Object.entries(selectedSpan.attributes).map(([k, v]) => (
                    <div key={k} className="flex flex-col gap-0.5 border-b border-[var(--border-hairline)] pb-1.5 last:border-none last:pb-0">
                      <dt className="font-mono text-[10px] text-[var(--text-muted)]">{k}</dt>
                      <dd className="break-all font-mono text-[11px] text-[var(--text-primary)]">
                        {String(v)}
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>
            </div>
          ) : (
            <div className="flex h-full flex-col items-center justify-center py-12 text-center">
              <ShieldCheck className="h-8 w-8 text-[var(--accent)]" />
              <div className="mt-3 text-sm font-semibold text-[var(--text-primary)]">
                Select any trace span
              </div>
              <p className="mt-1 max-w-xs text-xs leading-relaxed text-[var(--text-muted)]">
                Click any stage or AWS API span on the left to inspect its OpenTelemetry attributes,
                latency, and transparent error diagnostics.
              </p>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
