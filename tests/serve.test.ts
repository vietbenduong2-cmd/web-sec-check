import { expect, test } from "bun:test";
import { check, hits, run, want } from "./helpers";

const positive = await run("serve", "positive");
const negative = await run("serve", "negative");

test("express.static and res.sendFile", () => {
  const file = "serve/positive/express-download.js";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["express.static(", "WSC001", "low"],
      ["req.params.name", "WSC001", "medium"],
      ["req.params.name", "WSC002", "high"],
      ['"index.html"', "WSC001", "low"],
    ]),
  );
});

test("Bun.file response with nosniff but no sandbox", () => {
  const file = "serve/positive/bun-server.ts";
  expect(hits(positive.findings, file)).toEqual(want(file, [["Bun.file(", "WSC002", "high"]]));
});

test("Elysia static plugin on an upload folder and Bun.file from params", () => {
  const file = "serve/positive/elysia-files.ts";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["staticPlugin(", "WSC001", "medium"],
      ["staticPlugin(", "WSC002", "high"],
      ["Bun.file(", "WSC001", "medium"],
      ["Bun.file(", "WSC002", "high"],
    ]),
  );
});

test("createReadStream piped to the response", () => {
  const file = "serve/positive/node-stream.js";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["fs.createReadStream(", "WSC001", "medium"],
      ["fs.createReadStream(", "WSC002", "high"],
    ]),
  );
});

test("koa-static and koa-send", () => {
  const file = "serve/positive/koa-app.js";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ['serve("uploads")', "WSC001", "medium"],
      ['serve("uploads")', "WSC002", "high"],
      ["send(ctx, ctx.path", "WSC001", "medium"],
      ["send(ctx, ctx.path", "WSC002", "high"],
    ]),
  );
});

test("@fastify/static on a media folder", () => {
  const file = "serve/positive/fastify-app.ts";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["app.register(fastifyStatic", "WSC001", "medium"],
      ["app.register(fastifyStatic", "WSC002", "high"],
    ]),
  );
});

test("messages name the sink", () => {
  const messages = positive.findings.map((f) => f.message);
  expect(messages).toContain("express.static() serves files without X-Content-Type-Options: nosniff");
  expect(messages).toContain("res.sendFile() serves a file path from request data inline; HTML, SVG or XML files run on this origin");
});

test("no findings for helmet, sandbox, attachment and files that are not served", () => {
  expect(negative.files).toBe(5);
  expect(negative.findings).toEqual([]);
});

test("helmet with noSniff turned off does not count", async () => {
  const { findings } = await check({
    "app.js": 'const helmet = require("helmet");\napp.use(helmet({ noSniff: false }));\napp.use(express.static("public"));\n',
  });
  expect(hits(findings)).toEqual(["3 WSC001 low"]);
});

test("Bun.file read in a route is not a file response", async () => {
  const { findings } = await check({
    "server.ts": 'Bun.serve({ async fetch() { const data = await Bun.file("data.json").json(); return Response.json(data); } });\n',
  });
  expect(findings).toEqual([]);
});
