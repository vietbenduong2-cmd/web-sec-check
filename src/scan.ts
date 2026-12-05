import { readdir, readFile, stat } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { info, rules } from "./rules/index";
import { type Source, load, position } from "./source";
import type { Finding, Hit, Project } from "./types";

const extensions = new Set([".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"]);
const skipped = new Set(["node_modules", ".git", "dist", "build", "coverage", ".next", ".nuxt", ".output", "out", "vendor", ".turbo", ".cache", ".svelte-kit", ".vercel"]);
const limit = 1024 * 1024;
const helmets = /(?:from\s*|require\s*\(\s*)["'](?:helmet|koa-helmet|@fastify\/helmet|elysia-helmet|@elysiajs\/helmet|hono\/secure-headers)["']/;
const helmetOff = /(?:noSniff|xContentTypeOptions)\s*:\s*false/;
const marker = /web-sec-check-ignore(?:[ \t]+(WSC\d{3}(?:[ \t]*,[ \t]*WSC\d{3})*))?/g;

export interface Options {
  ignore?: string[];
  cwd?: string;
}

export interface Result {
  files: number;
  findings: Finding[];
}

function posix(path: string) {
  return path.split(sep).join("/");
}

function wanted(name: string) {
  if (/\.min\.[cm]?js$/.test(name) || /\.d\.[cm]?ts$/.test(name)) return false;
  const dot = name.lastIndexOf(".");
  return dot > 0 && extensions.has(name.slice(dot));
}

async function walk(dir: string, out: string[]) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!skipped.has(entry.name)) await walk(full, out);
    } else if (entry.isFile() && wanted(entry.name)) {
      out.push(full);
    }
  }
}

function marks(src: Source) {
  const out = new Map<number, Set<string> | null>();
  for (const m of src.text.matchAll(marker)) {
    const at = m.index ?? 0;
    if (src.code[at] === src.text[at]) continue;
    out.set(position(src.starts, at).line, m[1] ? new Set(m[1].split(/[ \t]*,[ \t]*/)) : null);
  }
  return out;
}

function muted(list: Map<number, Set<string> | null>, line: number, id: string) {
  for (const at of [line, line - 1]) {
    if (!list.has(at)) continue;
    const ids = list.get(at);
    if (!ids || ids.has(id)) return true;
  }
  return false;
}

function snippet(src: Source, line: number, mask?: [number, number]) {
  const from = src.starts[line - 1];
  const end = line < src.starts.length ? src.starts[line] - 1 : src.text.length;
  let text = src.text.slice(from, end);
  if (mask) {
    const a = Math.max(mask[0], from) - from;
    const b = Math.min(mask[1], end) - from;
    if (b > a) {
      const keep = Math.min(4, Math.floor((b - a) / 4));
      text = text.slice(0, a + keep) + "****" + text.slice(b);
    }
  }
  text = text.trim();
  return text.length > 160 ? `${text.slice(0, 157)}...` : text;
}

export async function scan(paths: string[], options: Options = {}): Promise<Result> {
  const cwd = options.cwd ?? process.cwd();
  const globs = (options.ignore ?? []).map((pattern) => new Bun.Glob(pattern));
  const files = new Map<string, { path: string; file: string }>();
  for (const path of paths) {
    const root = resolve(cwd, path);
    const found: string[] = [];
    const isDir = (await stat(root)).isDirectory();
    if (isDir) await walk(root, found);
    else if (wanted(root)) found.push(root);
    const base = isDir ? root : dirname(root);
    for (const full of found) {
      const rel = posix(relative(base, full));
      const shown = relative(cwd, full);
      const file = posix(shown.startsWith("..") || isAbsolute(shown) ? full : shown);
      if (globs.some((glob) => glob.match(rel) || glob.match(file))) continue;
      if (!files.has(full)) files.set(full, { path: rel, file });
    }
  }

  const sources: Source[] = [];
  for (const [full, { path, file }] of files) {
    if ((await stat(full)).size > limit) continue;
    sources.push(load(path, file, await readFile(full, "utf8")));
  }

  const project: Project = {
    helmet: sources.some((src) => helmets.test(src.code)) && !sources.some((src) => helmetOff.test(src.code)),
  };
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const src of sources) {
    const quiet = marks(src);
    const hits: Hit[] = rules.flatMap((rule) => rule(src, project));
    for (const hit of hits) {
      const { line, column } = position(src.starts, hit.at);
      const key = `${src.file}:${line}:${column}:${hit.id}`;
      if (seen.has(key) || muted(quiet, line, hit.id)) continue;
      seen.add(key);
      findings.push({
        ruleId: hit.id,
        rule: info[hit.id].name,
        severity: hit.severity,
        file: src.file,
        line,
        column,
        message: hit.message,
        fix: info[hit.id].fix,
        snippet: snippet(src, line, hit.mask),
      });
    }
  }
  findings.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId)));
  return { files: sources.length, findings };
}
