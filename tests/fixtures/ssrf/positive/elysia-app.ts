import { Elysia } from "elysia";

new Elysia()
  .post("/preview", async ({ body }) => {
    const page = await fetch((body as { link: string }).link);
    return page.text();
  })
  .listen(3000);
