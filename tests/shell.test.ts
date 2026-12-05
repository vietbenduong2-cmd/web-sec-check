import { expect, test } from "bun:test";
import { check, hits, run, want } from "./helpers";

const positive = await run("shell", "positive");
const negative = await run("shell", "negative");

test("exec, execSync, promisify, spawn with shell and sh -c", () => {
  const file = "shell/positive/exec-template.js";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["execAsync(`convert", "WSC004", "medium"],
      ['exec("git log "', "WSC004", "high"],
      ["run(command)", "WSC004", "medium"],
      ['cp.spawn("rm"', "WSC004", "high"],
      ['cp.spawnSync("sh"', "WSC004", "medium"],
    ]),
  );
});

test("Bun.spawn with bash -c and execSync with a template", () => {
  const file = "shell/positive/bun-spawn.ts";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["Bun.spawn(", "WSC004", "medium"],
      ["--version", "WSC004", "medium"],
    ]),
  );
});

test("namespace and renamed ESM imports with request data", () => {
  const file = "shell/positive/esm-import.ts";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["childProcess.execSync(", "WSC004", "high"],
      ['sh("ping', "WSC004", "high"],
    ]),
  );
});

test("messages say where the command comes from", () => {
  const messages = positive.findings.map((f) => f.message);
  expect(messages).toContain("exec() runs a shell command built from request data");
  expect(messages).toContain("run() runs a shell command built from variables");
  expect(messages).toContain("cp.spawn() with shell: true runs a command built from request data");
  expect(messages).toContain("cp.spawnSync() passes a script to sh -c built from variables");
});

test("no findings for literal commands, execFile, quoted values and other exec methods", () => {
  expect(negative.files).toBe(2);
  expect(negative.findings).toEqual([]);
});

test("does not flag exec from a module that is not child_process", async () => {
  const { findings } = await check({
    "run.js": 'const { exec } = require("./db");\nexec(`DELETE FROM ${table}`);\n',
  });
  expect(findings).toEqual([]);
});

test("flags a template command built in an earlier assignment", async () => {
  const { findings } = await check({
    "run.js": 'const { execSync } = require("child_process");\napp.post("/x", (req, res) => {\n  const cmd = "zip " + req.body.name;\n  execSync(cmd);\n});\n',
  });
  expect(hits(findings)).toEqual(["4 WSC004 high"]);
});
