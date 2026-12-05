import { Hono } from "hono";
import https from "node:https";
import got from "got";

const app = new Hono();

app.get("/fetch", async (c) => {
  const site = c.req.query("site");
  const body = await got(site!).text();
  return c.text(body);
});

app.get("/ping", (c) => {
  https.get({ hostname: c.req.query("host"), path: "/health" }, () => {});
  return c.text("ok");
});

export default app;
