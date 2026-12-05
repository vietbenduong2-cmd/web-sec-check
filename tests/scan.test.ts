import { expect, test } from "bun:test";
import { join } from "node:path";
import { scan } from "../src/scan";
import { check, hits, root } from "./helpers";

const exec = 'const { exec } = require("child_process");\n';

test("a marker on the line before mutes the finding", async () => {
  const { findings } = await check({ "a.js": `${exec}// web-sec-check-ignore\nexec("ls " + dir);\n` });
  expect(findings).toEqual([]);
});

test("a marker on the same line mutes the finding", async () => {
  const { findings } = await check({ "a.js": `${exec}exec("ls " + dir); // web-sec-check-ignore WSC004\n` });
  expect(findings).toEqual([]);
});

test("a marker for another rule does not mute the finding", async () => {
  const { findings } = await check({ "a.js": `${exec}exec("ls " + dir); // web-sec-check-ignore WSC003, WSC005\n` });
  expect(hits(findings)).toEqual(["2 WSC004 medium"]);
});

test("a marker inside a string does not mute the finding", async () => {
  const { findings } = await check({ "a.js": `${exec}exec("ls " + dir, "web-sec-check-ignore");\n` });
  expect(hits(findings)).toEqual(["2 WSC004 medium"]);
});

test("a marker two lines above does not mute the finding", async () => {
  const { findings } = await check({ "a.js": `${exec}/* web-sec-check-ignore */\n\nexec("ls " + dir);\n` });
  expect(hits(findings)).toEqual(["4 WSC004 medium"]);
});

test("skips dependency, build and minified files and type declarations", async () => {
  const body = `${exec}exec("ls " + dir);\n`;
  const result = await check({
    "node_modules/pkg/index.js": body,
    "dist/app.js": body,
    "public/app.min.js": body,
    "types/app.d.ts": body,
    "README.md": body,
    "src/app.ts": body,
  });
  expect(result.files).toBe(1);
  expect(result.findings.map((f) => f.file)).toEqual(["src/app.ts"]);
});

test("ignore globs skip matching files", async () => {
  const body = `${exec}exec("ls " + dir);\n`;
  const result = await check({ "src/app.ts": body, "scripts/build.ts": body }, ["scripts/**"]);
  expect(result.files).toBe(1);
  expect(result.findings.map((f) => f.file)).toEqual(["src/app.ts"]);
});

test("findings carry the rule, fix and snippet", async () => {
  const { findings } = await check({ "a.js": `${exec}  exec("ls " + dir);\n` });
  expect(findings).toEqual([
    {
      ruleId: "WSC004",
      rule: "shell-command-injection",
      severity: "medium",
      file: "a.js",
      line: 2,
      column: 3,
      message: "exec() runs a shell command built from variables",
      fix: expect.stringContaining("execFile()"),
      snippet: 'exec("ls " + dir);',
    },
  ]);
});

test("findings are sorted by file and line", async () => {
  const body = `${exec}exec("ls " + a);\nexec("ls " + b);\n`;
  const { findings } = await check({ "b.js": body, "a.js": body });
  expect(findings.map((f) => `${f.file}:${f.line}`)).toEqual(["a.js:2", "a.js:3", "b.js:2", "b.js:3"]);
});

test("a single file path is scanned", async () => {
  const result = await scan([join(root, "src", "cli.ts")], { cwd: root });
  expect(result.files).toBe(1);
});

test("the scanner source has no findings", async () => {
  const result = await scan(["src"], { cwd: root });
  expect(result.files).toBeGreaterThan(5);
  expect(result.findings).toEqual([]);
});
