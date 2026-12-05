export type Severity = "low" | "medium" | "high";

export const ranks: Record<Severity, number> = { low: 1, medium: 2, high: 3 };

export interface Hit {
  id: string;
  severity: Severity;
  at: number;
  message: string;
  mask?: [number, number];
}

export interface Finding {
  ruleId: string;
  rule: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  message: string;
  fix: string;
  snippet: string;
}

export interface Project {
  helmet: boolean;
}
