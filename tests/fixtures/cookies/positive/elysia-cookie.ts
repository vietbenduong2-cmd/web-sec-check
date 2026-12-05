import { Elysia } from "elysia";

new Elysia()
  .get("/login", ({ cookie }) => {
    cookie.session.set({ value: "abc", sameSite: "none", secure: true });
    return "ok";
  })
  .listen(3000);
