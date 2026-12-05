import { expect, test } from "bun:test";
import { check, hits, run, want } from "./helpers";

const positive = await run("cookies", "positive");
const negative = await run("cookies", "negative");

test("express res.cookie", () => {
  const file = "cookies/positive/express-cookies.js";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ['res.cookie("session"', "WSC007", "medium"],
      ['res.cookie("theme"', "WSC006", "low"],
      ['res.cookie("refresh_token"', "WSC007", "medium"],
      ["res.cookie(req.body.name", "WSC006", "medium"],
    ]),
  );
});

test("hono setCookie, cookie serialize, next/headers and a raw Set-Cookie header", () => {
  const file = "cookies/positive/framework-cookies.ts";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ['setCookie(c, "auth"', "WSC006", "medium"],
      ['setCookie(c, "auth"', "WSC007", "medium"],
      ['serialize("jwt"', "WSC007", "medium"],
      ['store.set("sid"', "WSC007", "medium"],
      ['"Set-Cookie"', "WSC006", "medium"],
      ['"Set-Cookie"', "WSC007", "medium"],
    ]),
  );
});

test("Elysia cookie.name.set", () => {
  const file = "cookies/positive/elysia-cookie.ts";
  expect(hits(positive.findings, file)).toEqual(
    want(file, [
      ["cookie.session.set(", "WSC006", "medium"],
      ["cookie.session.set(", "WSC007", "medium"],
    ]),
  );
});

test("messages name the cookie", () => {
  const messages = positive.findings.map((f) => f.message);
  expect(messages).toContain('Cookie "refresh_token" is set with httpOnly: false, so page scripts can read it');
  expect(messages).toContain('Cookie "theme" is set with SameSite=None, so browsers send it on cross-site requests');
  expect(messages).toContain("A cookie is set with SameSite=None, so browsers send it on cross-site requests");
});

test("no findings for safe options, spreads, CSRF cookies and koa defaults", () => {
  expect(negative.files).toBe(1);
  expect(negative.findings).toEqual([]);
});

test("next/headers cookies().set without options misses HttpOnly", async () => {
  const { findings } = await check({
    "action.ts": 'import { cookies } from "next/headers";\nexport async function login() {\n  (await cookies()).set("session", "abc");\n}\n',
  });
  expect(hits(findings)).toEqual(["3 WSC007 medium"]);
});

test("options from an unknown object are not judged for HttpOnly", async () => {
  const { findings } = await check({
    "app.js": 'import { base } from "./options";\nres.cookie("session", "abc", { ...base, maxAge: 60 });\n',
  });
  expect(findings).toEqual([]);
});
