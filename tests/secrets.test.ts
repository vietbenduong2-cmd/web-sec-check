import { afterAll, expect, test } from "bun:test";
import { rm } from "node:fs/promises";
import { scan } from "../src/scan";
import { check, hits, run, temp, want } from "./helpers";

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const hex = "0123456789abcdef";

function chars(n: number, set = alnum) {
  let out = "";
  let x = n * 31 + set.length;
  for (let i = 0; i < n; i++) {
    x = (x * 1103515245 + 12345) % 2147483648;
    out += set[(x >>> 16) % set.length];
  }
  return out;
}

const tokens: Record<string, [string, "high" | "medium"]> = {
  aws: ["AKIA" + chars(16, upper), "high"],
  github: ["ghp_" + chars(36), "high"],
  slack: ["xoxb-" + chars(12, "0123456789") + "-" + chars(24), "high"],
  webhook: ["https://hooks.slack.com/services/T" + chars(8, upper) + "/B" + chars(9, upper) + "/" + chars(24), "high"],
  stripe: ["sk_live_" + chars(24), "high"],
  google: ["AIza" + chars(35), "medium"],
  openai: ["sk-proj-" + chars(40), "high"],
  anthropic: ["sk-ant-api03-" + chars(90), "high"],
  npm: ["npm_" + chars(36), "high"],
  sendgrid: ["SG." + chars(22) + "." + chars(43), "high"],
  twilio: ["SK" + chars(32, hex), "high"],
  database: ["postgres://app:" + chars(18) + "@db.internal:5432/app", "high"],
};

const files: Record<string, string> = {};
for (const [name, [token]] of Object.entries(tokens)) files[`${name}.ts`] = `export const value = "${token}";\n`;
files["key.ts"] = "export const pem = `-----BEGIN RSA " + "PRIVATE KEY-----\n" + chars(64) + "\n-----END RSA " + "PRIVATE KEY-----`;\n";
const dir = await temp(files);
const known = await scan(["."], { cwd: dir });

afterAll(() => rm(dir, { recursive: true, force: true }));

test("generic secrets in config objects, typed constants and env fallbacks", async () => {
  const file = "secrets/positive/config.ts";
  const { findings } = await run("secrets", "positive");
  expect(hits(findings, file)).toEqual(
    want(file, [
      ["jwtSecret", "WSC005", "medium"],
      ["password:", "WSC005", "medium"],
      ["const apiKey", "WSC005", "medium"],
      ["sessionSecret", "WSC005", "medium"],
      ['"x-api-key"', "WSC005", "medium"],
    ]),
  );
  expect(findings[0].message).toBe('Hardcoded secret in "jwtSecret"');
});

test("no findings for labels, env lookups, placeholders, flags and test folders", async () => {
  const { files, findings } = await run("secrets", "negative");
  expect(files).toBe(2);
  expect(findings).toEqual([]);
});

for (const [name, [token, severity]] of Object.entries(tokens)) {
  test(`known token: ${name}`, () => {
    const found = known.findings.filter((f) => f.file === `${name}.ts`);
    expect(found.map((f) => `${f.ruleId} ${f.severity}`)).toEqual([`WSC005 ${severity}`]);
    expect(found[0].snippet).toContain("****");
    expect(found[0].snippet).not.toContain(token);
  });
}

test("known token: private key block", () => {
  const found = known.findings.filter((f) => f.file === "key.ts");
  expect(found.map((f) => `${f.line} ${f.ruleId} ${f.severity}`)).toEqual(["1 WSC005 high"]);
  expect(found[0].message).toBe("Hardcoded private key");
});

test("known tokens are found in test folders too", async () => {
  const { findings } = await check({ "tests/setup.ts": files["github.ts"] });
  expect(findings.map((f) => f.ruleId)).toEqual(["WSC005"]);
});

test("no findings for example keys, test keys and local or templated database URLs", async () => {
  const { findings } = await check({
    "a.ts": `export const a = "${"AKIA" + "IOSFODNN7" + "EXAMPLE"}";\n`,
    "b.ts": `export const b = "${"sk_test_" + chars(24)}";\n`,
    "c.ts": `export const c = "postgres://app:${chars(18)}@localhost:5432/app";\n`,
    "d.ts": "export const d = `postgres://${user}:${pass}@db.internal/app`;\n",
    "e.ts": 'export const e = "postgres://admin:admin@db.internal/app";\n',
    "f.ts": 'export const f = "mysql://root:changeme@db.internal/app";\n',
  });
  expect(findings).toEqual([]);
});
