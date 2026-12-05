import { expect, test } from "bun:test";
import { rm } from "node:fs/promises";
import pkg from "../package.json" with { type: "json" };
import { root, temp } from "./helpers";

async function cli(...args: string[]) {
  const proc = Bun.spawn([process.execPath, "src/cli.ts", ...args], {
    cwd: root,
    env: { ...process.env, NO_COLOR: "" },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { out, err, code };
}

test("--version prints the package version", async () => {
  const { out, code } = await cli("--version");
  expect(code).toBe(0);
  expect(out.trim()).toBe(pkg.version);
});

test("--help prints usage", async () => {
  const { out, code } = await cli("-h");
  expect(code).toBe(0);
  expect(out).toContain("Usage: web-sec-check");
  expect(out).toContain("--fail-on");
});

test("exit code 0 and a summary when nothing is found", async () => {
  const { out, code } = await cli("tests/fixtures/ssrf/negative");
  expect(code).toBe(0);
  expect(out.trim()).toBe("No findings in 4 files");
});

test("text report lists file, line, rule, severity and fix", async () => {
  const { out, code } = await cli("tests/fixtures/shell/positive/esm-import.ts");
  expect(code).toBe(1);
  expect(out).toContain("tests/fixtures/shell/positive/esm-import.ts");
  expect(out).toMatch(/7:3\s+high\s+WSC004  childProcess\.execSync\(\) runs a shell command built from request data/);
  expect(out).toContain("fix: Use execFile()");
  expect(out).toContain("> childProcess.execSync(`nslookup ${host}`);");
  expect(out).toContain("2 findings (2 high, 0 medium, 0 low) in 1 file");
  expect(out).not.toContain("\x1b[");
});

test("--json prints a parsable report and exits 1 on findings", async () => {
  const { out, code } = await cli("tests/fixtures/cookies/positive", "--json");
  expect(code).toBe(1);
  const report = JSON.parse(out);
  expect(report.tool).toBe("web-sec-check");
  expect(report.version).toBe(pkg.version);
  expect(report.filesScanned).toBe(3);
  expect(report.summary).toEqual({ high: 0, medium: 11, low: 1, total: 12 });
  expect(Object.keys(report.findings[0]).sort()).toEqual(["column", "file", "fix", "line", "message", "rule", "ruleId", "severity", "snippet"]);
});

test("--fail-on sets the lowest severity that fails", async () => {
  expect((await cli("tests/fixtures/cookies/positive", "--fail-on", "high")).code).toBe(0);
  expect((await cli("tests/fixtures/cookies/positive", "--fail-on", "medium")).code).toBe(1);
  expect((await cli("tests/fixtures/serve/positive/express-download.js", "--fail-on=high")).code).toBe(1);
});

test("--ignore can repeat", async () => {
  const { out, code } = await cli("tests/fixtures/shell", "--ignore", "positive/exec-template.js", "--ignore", "**/esm-import.ts", "--json");
  const report = JSON.parse(out);
  expect(code).toBe(1);
  expect(report.filesScanned).toBe(3);
  expect(new Set(report.findings.map((f: { file: string }) => f.file))).toEqual(new Set(["tests/fixtures/shell/positive/bun-spawn.ts"]));
});

test("a path outside the working folder is shown as an absolute path", async () => {
  const dir = await temp({ "a.js": 'const { exec } = require("child_process");\nexec("ls " + dir);\n' });
  try {
    const { out } = await cli(dir, "--json");
    expect(JSON.parse(out).findings[0].file).toBe(`${dir.replaceAll("\\", "/")}/a.js`);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("usage errors exit 2", async () => {
  const bad = await cli("--fail-on", "critical");
  expect(bad.code).toBe(2);
  expect(bad.err).toContain('Invalid --fail-on value "critical"');
  const unknown = await cli("--nope");
  expect(unknown.code).toBe(2);
  expect(unknown.err).toContain("Usage:");
  const missing = await cli("does/not/exist");
  expect(missing.code).toBe(2);
  expect(missing.err).toContain("Path not found: does/not/exist");
});
