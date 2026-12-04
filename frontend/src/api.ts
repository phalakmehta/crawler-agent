import type { CrawlStatus, OverviewResponse, TraceResponse } from "./types";

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const detail = await res.text().catch(() => res.statusText);
    throw new Error(detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getOverview: () => fetchJson<OverviewResponse>("/api/overview"),
  getTrace: () => fetchJson<TraceResponse>("/api/trace"),
  getRunStatus: () => fetchJson<CrawlStatus>("/api/run-status"),
  triggerCrawl: (waitCloudtrail = 10) =>
    fetchJson<CrawlStatus>("/api/run-crawler", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ wait_cloudtrail: waitCloudtrail }),
    }),
};
