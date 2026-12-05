import express from "express";
import Koa from "koa";

const app = express();
const secure = { httpOnly: true, secure: true, sameSite: "lax" as const };

app.post("/login", (_req, res) => {
  res.cookie("session", "abc", secure);
  res.cookie("theme", "dark");
  res.cookie("XSRF-TOKEN", "csrf", { httpOnly: false, sameSite: "strict" });
  res.cookie("token", "abc", { ...secure, maxAge: 1000 });
  res.end();
});

const koa = new Koa();
koa.use(async (ctx) => {
  ctx.cookies.set("session", "abc", { sameSite: "lax" });
});

export function raw(res: Response) {
  res.headers.append("Set-Cookie", "sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax");
}
