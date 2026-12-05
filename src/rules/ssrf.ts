import type { Hit } from "../types";
import { type Arg, type Decl, type Source, calls, decls, head, props } from "../source";
import { taint } from "../taint";

const sinks =
  /(?<![\w$.])(fetch|axios|got|request)\s*\(|(?<![\w$.])((?:globalThis|window|self)\s*\.\s*fetch|(?:axios|got|https?|undici)\s*\.\s*(?:get|post|put|patch|delete|head|options|request|stream|fetch))\s*\(/g;
const fixed = /^(?:[a-z][a-z0-9+.-]*:\/\/[^/?#\s]+[/?#]|\/(?![/\\]))/i;

function target(src: Source, first: Arg | undefined) {
  if (!first) return null;
  if (!first.masked.startsWith("{")) return first;
  const map = props(src, first).map;
  return map.get("url") ?? map.get("baseurl") ?? map.get("hostname") ?? map.get("host") ?? null;
}

function base(name: string, list: Decl[], depth: number): string | null {
  if (/^(?:process\.env|import\.meta\.env)\.[\w$]+$/.test(name)) return "https://env.invalid";
  const decl = list.findLast((d) => d.name === name);
  if (!decl || depth > 3) return null;
  return lead(decl.value, list, depth + 1);
}

function lead(expr: Arg, list: Decl[], depth = 0): string | null {
  const start = head(expr);
  if (start) return start;
  const code = expr.code.trim();
  const inner = /^`\$\{\s*([\w$.]+)\s*\}([^`$]*)/.exec(code);
  if (inner) {
    const value = base(inner[1], list, depth);
    return value === null ? null : value + inner[2];
  }
  const sum = /^([\w$.]+)\s*(?:\+\s*(["'`])([^"'`$]*))?/.exec(code);
  if (sum) {
    const value = base(sum[1], list, depth);
    return value === null ? null : value + (sum[3] ?? "");
  }
  return null;
}

export function ssrf(src: Source): Hit[] {
  if (/^\s*["']use client["']/.test(src.code)) return [];
  const found = calls(src, sinks);
  if (!found.length) return [];
  const list = decls(src);
  const t = taint(src, true);
  const undici = /["']undici["']/.test(src.code);
  const hits: Hit[] = [];
  for (const call of found) {
    if (call.name === "request" && !undici) continue;
    const url = target(src, call.args[0]);
    if (!url || !t.dirty(url.masked)) continue;
    const start = lead(url, list);
    if (start !== null && fixed.test(start)) continue;
    hits.push({ id: "WSC003", severity: "high", at: call.start, message: `${call.name}() sends a request to a URL built from request data` });
  }
  return hits;
}
