import { expect, test } from "bun:test";
import { check, hits, run, want } from "./helpers";

const positive = await run("ssrf", "positive");
const negative = await run("ssrf", "negative");

test("express handlers with fetch and axios", () => {
  const file = "ssrf/positive/express-proxy.js";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["fetch(req.query.url)", "WSC003", "high"],
      ["axios.post(callback", "WSC003", "high"],
      ["axios({ method", "WSC003", "high"],
      ['"https://api.example.com" + req.query.path', "WSC003", "high"],
    ]),
  );
});

test("Next.js route handler with searchParams", () => {
  const file = "ssrf/positive/next-route.ts";
  expect(hits(positive.findings, file)).toEqual(want(file, [["fetch(target!)", "WSC003", "high"]]));
});

test("Hono handler with got and https.get options", () => {
  const file = "ssrf/positive/hono-app.ts";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["got(site!)", "WSC003", "high"],
      ["https.get({ hostname", "WSC003", "high"],
    ]),
  );
});

test("Elysia handler with a destructured body", () => {
  const file = "ssrf/positive/elysia-app.ts";
  expect(hits(positive.findings, file)).toEqual(want(file, [["fetch((body as", "WSC003", "high"]]));
});

test("message names the call", () => {
  expect(positive.findings[0].message).toMatch(/^[\w.]+\(\) sends a request to a URL built from request data$/);
});

test("no findings for fixed origins, validated URLs, client code and strings", () => {
  expect(negative.files).toBe(4);
  expect(negative.findings).toEqual([]);
});

test("follows request data through variables", async () => {
  const { findings } = await check({
    "proxy.js": "app.get('/p', async (req, res) => {\n  const a = req.query.u;\n  const b = a;\n  res.send(await fetch(b));\n});\n",
  });
  expect(hits(findings)).toEqual(["4 WSC003 high"]);
});

test("flags a request-controlled origin in a template", async () => {
  const { findings } = await check({
    "proxy.js": "app.get('/p', async (req, res) => {\n  res.send(await fetch(`${req.query.base}/v1/items`));\n});\n",
  });
  expect(hits(findings)).toEqual(["2 WSC003 high"]);
});

test("flags a protocol-relative URL", async () => {
  const { findings } = await check({
    "proxy.js": "app.get('/p', async (req, res) => {\n  res.send(await fetch(\"//\" + req.query.host + \"/x\"));\n});\n",
  });
  expect(hits(findings)).toEqual(["2 WSC003 high"]);
});

test("does not flag a request path on a fixed origin", async () => {
  const { findings } = await check({
    "proxy.js": "app.get('/p', async (req, res) => {\n  res.send(await fetch(`https://api.example.com/items/${req.query.id}`));\n});\n",
  });
  expect(findings).toEqual([]);
});
