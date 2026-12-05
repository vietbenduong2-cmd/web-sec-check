import type { Result } from "./scan";
import type { Severity } from "./types";

const colors: Record<Severity | "bold" | "dim" | "reset", string> = {
  high: "\x1b[31m",
  medium: "\x1b[33m",
  low: "\x1b[36m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  reset: "\x1b[0m",
};

function count(result: Result) {
  const by = (severity: Severity) => result.findings.filter((f) => f.severity === severity).length;
  return { high: by("high"), medium: by("medium"), low: by("low"), total: result.findings.length };
}

function plural(n: number, word: string) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

export function text(result: Result, color: boolean) {
  const paint = (code: string, value: string) => (color ? `${code}${value}${colors.reset}` : value);
  const lines: string[] = [];
  let current = "";
  for (const f of result.findings) {
    if (f.file !== current) {
      if (current) lines.push("");
      current = f.file;
      lines.push(paint(colors.bold, f.file));
    }
    lines.push(`  ${`${f.line}:${f.column}`.padEnd(8)}${paint(colors[f.severity], f.severity.padEnd(8))}${f.ruleId}  ${f.message}`);
    lines.push(paint(colors.dim, `          fix: ${f.fix}`));
    lines.push(paint(colors.dim, `          > ${f.snippet}`));
  }
  const c = count(result);
  if (lines.length) lines.push("");
  lines.push(
    c.total
      ? `${plural(c.total, "finding")} (${c.high} high, ${c.medium} medium, ${c.low} low) in ${plural(result.files, "file")}`
      : `No findings in ${plural(result.files, "file")}`,
  );
  return `${lines.join("\n")}\n`;
}

export function json(result: Result, version: string) {
  return `${JSON.stringify({ tool: "web-sec-check", version, filesScanned: result.files, summary: count(result), findings: result.findings }, null, 2)}\n`;
}
