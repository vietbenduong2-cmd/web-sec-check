import { readFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scan } from "../src/scan";
import type { Finding, Severity } from "../src/types";

export const root = join(import.meta.dir, "..");
export const fixtures = join(import.meta.dir, "fixtures");

export function run(...parts: string[]) {
  return scan([parts.join("/")], { cwd: fixtures });
}

export function lineOf(file: string, needle: string) {
  const lines = readFileSync(join(fixtures, file), "utf8").split("\n");
  const index = lines.findIndex((line) => line.includes(needle));
  if (index < 0) throw new Error(`${needle} is not in ${file}`);
  return index + 1;
}

export function hits(findings: Finding[], file?: string) {
  return findings
    .filter((f) => !file || f.file === file)
    .map((f) => `${f.line} ${f.ruleId} ${f.severity}`)
    .sort();
}

export function want(file: string, list: [string, string, Severity][]) {
  return list.map(([needle, id, severity]) => `${lineOf(file, needle)} ${id} ${severity}`).sort();
}

export async function temp(files: Record<string, string>) {
  const dir = await mkdtemp(join(tmpdir(), "web-sec-check-"));
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(dir, name)), { recursive: true });
    await writeFile(join(dir, name), text);
  }
  return dir;
}

export async function check(files: Record<string, string>, ignore: string[] = []) {
  const dir = await temp(files);
  try {
    return await scan(["."], { cwd: dir, ignore });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
