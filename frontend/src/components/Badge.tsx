import type { ReactNode } from "react";

type Tone = "neutral" | "accent" | "emerald" | "amber" | "rose";

const TONE_STYLES: Record<Tone, string> = {
  neutral: "bg-[var(--bg-subtle)] text-[var(--text-secondary)] border-[var(--border-hairline)]",
  accent: "bg-[var(--accent-soft)] text-[var(--accent)] border-transparent",
  emerald: "bg-[var(--emerald-soft)] text-[var(--emerald)] border-transparent",
  amber: "bg-[var(--amber-soft)] text-[var(--amber)] border-transparent",
  rose: "bg-[var(--rose-soft)] text-[var(--rose)] border-transparent",
};

export function Pill({
  tone = "neutral",
  mono = false,
  children,
}: {
  tone?: Tone;
  mono?: boolean;
  children: ReactNode;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium leading-4 ${
        mono ? "font-mono" : ""
      } ${TONE_STYLES[tone]}`}
    >
      {children}
    </span>
  );
}

export function SeverityPill({ severity }: { severity: string }) {
  const sev = severity.toLowerCase();
  const tone: Tone = sev === "high" ? "rose" : sev === "medium" ? "amber" : "neutral";
  return (
    <Pill tone={tone} mono>
      <span
        className="h-1.5 w-1.5 rounded-full"
        style={{
          backgroundColor:
            sev === "high"
              ? "var(--rose)"
              : sev === "medium"
                ? "var(--amber)"
                : "var(--text-muted)",
        }}
      />
      {sev.toUpperCase()}
    </Pill>
  );
}

export function RiskPill({ level }: { level: "risky" | "non-risky" | "n/a" }) {
  if (level === "risky") {
    return (
      <Pill tone="rose">
        <span className="h-1.5 w-1.5 rounded-full bg-[var(--rose)]" />
        Risky
      </Pill>
    );
  }
  if (level === "non-risky") {
    return (
      <Pill tone="emerald">
        <span className="h-1.5 w-1.5 rounded-full bg-[var(--emerald)]" />
        Compliant
      </Pill>
    );
  }
  return <Pill tone="neutral">Non-Agent</Pill>;
}
