import { Hono } from "hono";
import { setCookie } from "hono/cookie";
import { serialize } from "cookie";
import { cookies } from "next/headers";

const app = new Hono();
const options = { path: "/", sameSite: "None" as const, secure: true };

app.get("/a", (c) => {
  setCookie(c, "auth", "token", options);
  return c.text("ok");
});

export function header() {
  return serialize("jwt", "value", { path: "/" });
}

export async function action() {
  const store = await cookies();
  store.set("sid", "value", { secure: true });
}

export function raw(res: Response) {
  res.headers.append("Set-Cookie", "access_token=abc; Path=/; SameSite=None; Secure");
}
