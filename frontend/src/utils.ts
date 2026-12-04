export function formatRelativeOrTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${ms.toFixed(1)} ms`;
}

export function shortArn(arn: string | null | undefined): string {
  if (!arn) return "—";
  const parts = arn.split(":");
  return parts[parts.length - 1] || arn;
}

export function isWriteOrDeleteTool(toolName: string): boolean {
  const lower = toolName.toLowerCase();
  return ["write", "delete", "remove", "put", "drop", "modify", "update"].some((m) =>
    lower.includes(m),
  );
}
