import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Layers,
  Moon,
  Play,
  Printer,
  RefreshCw,
  ShieldCheck,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import { api } from "./api";
import { Pill } from "./components/Badge";
import { InventoryTab } from "./components/InventoryTab";
import { OverviewTab } from "./components/OverviewTab";
import { ResourceDrawer } from "./components/ResourceDrawer";
import { TelemetryTab } from "./components/TelemetryTab";
import { VerificationTab } from "./components/VerificationTab";
import type { CrawlStatus, OverviewResponse, ResourceRecord, TraceResponse } from "./types";
import { formatRelativeOrTime } from "./utils";

type TabId = "overview" | "inventory" | "telemetry" | "verification";

export function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [trace, setTrace] = useState<TraceResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedResource, setSelectedResource] = useState<ResourceRecord | null>(null);
  const [crawlStatus, setCrawlStatus] = useState<CrawlStatus | null>(null);
  const [showRunLog, setShowRunLog] = useState(false);

  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem("crawler-theme");
    return saved === "dark";
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("crawler-theme", dark ? "dark" : "light");
  }, [dark]);

  const loadData = useCallback(async () => {
    setError(null);
    try {
      const [ov, tr] = await Promise.all([api.getOverview(), api.getTrace()]);
      setOverview(ov);
      setTrace(tr);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
    void api.getRunStatus().then(setCrawlStatus).catch(() => undefined);
  }, [loadData]);

  // Poll live crawler run status while running
  useEffect(() => {
    if (crawlStatus?.status !== "running") return;
    const timer = window.setInterval(async () => {
      try {
        const next = await api.getRunStatus();
        setCrawlStatus(next);
        if (next.status !== "running") {
          window.clearInterval(timer);
          if (next.status === "succeeded") {
            void loadData();
          }
        }
      } catch {
        window.clearInterval(timer);
      }
    }, 1200);
    return () => window.clearInterval(timer);
  }, [crawlStatus?.status, loadData]);

  const handleTriggerRun = async () => {
    setShowRunLog(true);
    try {
      const status = await api.triggerCrawl(10);
      setCrawlStatus(status);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not trigger live audit.");
    }
  };

  const selectedAssessment = useMemo(() => {
    if (!selectedResource || !overview?.risk_report) return null;
    return overview.risk_report.assessments.find((a) => a.arn === selectedResource.arn) ?? null;
  }, [selectedResource, overview]);

  const selectedPerf = useMemo(() => {
    if (!selectedResource || !overview?.logs?.performance_summary) return null;
    return overview.logs.performance_summary[selectedResource.name] ?? null;
  }, [selectedResource, overview]);

  const selectedLogs = useMemo(() => {
    if (!selectedResource || !overview?.logs?.logs) return [];
    return overview.logs.logs.filter((l) => l.agent_name === selectedResource.name);
  }, [selectedResource, overview]);

  const tabs: Array<{ id: TabId; label: string; icon: typeof ShieldCheck }> = [
    { id: "overview", label: "Executive Overview", icon: ShieldCheck },
    { id: "inventory", label: "Fleet & Risk Posture", icon: Layers },
    { id: "telemetry", label: "Telemetry & Logs", icon: Activity },
    { id: "verification", label: "Verification & Trace", icon: Terminal },
  ];

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Sticky Executive Command Bar */}
      <header className="sticky top-0 z-30 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)]/90 backdrop-blur-md no-print">
        <div className="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-3.5 sm:px-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {/* Custom Interlocking Signal Geometric Mark */}
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[var(--accent)] text-white shadow-sm">
                <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M7 5h10M7 5v14M7 12h7" strokeLinecap="round" />
                  <path d="M17 19H9M17 19V9" strokeLinecap="round" opacity="0.65" />
                </svg>
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold tracking-tight text-[var(--text-primary)]">
                    AWS Agent Crawler
                  </span>
                  <Pill tone="neutral" mono>
                    {overview?.environment.region || "ap-southeast-2"}
                  </Pill>
                </div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  Agentic Posture &amp; Observability · Last audit{" "}
                  {formatRelativeOrTime(overview?.environment.verified_at)}
                </div>
              </div>
            </div>
          </div>

          {/* Navigation Tabs */}
          <nav className="flex flex-wrap items-center gap-1 rounded-xl bg-[var(--bg-subtle)] p-1">
            {tabs.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  tab === id
                    ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm"
                    : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            ))}
          </nav>

          {/* Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleTriggerRun}
              disabled={crawlStatus?.status === "running"}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[var(--accent)] px-3 py-1.5 text-xs font-medium text-white transition hover:opacity-90 disabled:opacity-60"
            >
              {crawlStatus?.status === "running" ? (
                <>
                  <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                  Crawling AWS...
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5" />
                  Re-run Audit
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] transition hover:bg-[var(--bg-subtle)]"
            >
              <Printer className="h-3.5 w-3.5" />
              Export Brief
            </button>

            <button
              type="button"
              onClick={() => setDark((d) => !d)}
              className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-2 text-[var(--text-secondary)] transition hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
              aria-label="Toggle color theme"
              title={dark ? "Switch to Editorial Light" : "Switch to Obsidian Dark"}
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </header>

      {/* Live Crawl Output Banner */}
      {showRunLog && crawlStatus && crawlStatus.status !== "idle" && (
        <div className="mx-auto max-w-7xl px-4 pt-4 sm:px-6 no-print">
          <div className="card-surface rounded-2xl p-4">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs">
                <Pill
                  tone={
                    crawlStatus.status === "succeeded"
                      ? "emerald"
                      : crawlStatus.status === "failed"
                        ? "rose"
                        : "accent"
                  }
                  mono
                >
                  {crawlStatus.status.toUpperCase()}
                </Pill>
                <span className="font-medium text-[var(--text-primary)]">
                  Live Read-Only Audit (<code>python run_all.py --skip-setup</code>)
                </span>
                {crawlStatus.error && (
                  <span className="text-[var(--rose)]">{crawlStatus.error}</span>
                )}
              </div>
              <button
                type="button"
                onClick={() => setShowRunLog(false)}
                className="rounded-lg p-1 text-[var(--text-muted)] hover:bg-[var(--bg-subtle)]"
                aria-label="Dismiss run log"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <pre className="mt-2.5 max-h-36 overflow-y-auto rounded-xl bg-[var(--bg-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-secondary)]">
              {crawlStatus.logs.join("\n") || "Waiting for output..."}
            </pre>
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {loading && (
          <div className="card-surface flex items-center justify-center rounded-2xl p-12 text-sm text-[var(--text-muted)]">
            Loading AWS Agent Crawler telemetry...
          </div>
        )}

        {error && (
          <div className="mb-6 rounded-2xl border border-[var(--rose)] bg-[var(--rose-soft)] p-4 text-xs text-[var(--rose)]">
            {error}
          </div>
        )}

        {!loading && overview && (
          <>
            {tab === "overview" && (
              <OverviewTab
                data={overview}
                onSelectResource={setSelectedResource}
                onNavigate={setTab}
              />
            )}
            {tab === "inventory" && (
              <InventoryTab data={overview} onSelectResource={setSelectedResource} />
            )}
            {tab === "telemetry" && <TelemetryTab data={overview} />}
            {tab === "verification" && <VerificationTab overview={overview} trace={trace} />}
          </>
        )}
      </main>

      {/* Slide-Over Resource Inspector */}
      <ResourceDrawer
        resource={selectedResource}
        assessment={selectedAssessment}
        performance={selectedPerf}
        logs={selectedLogs}
        onClose={() => setSelectedResource(null)}
      />
    </div>
  );
}

export default App;
