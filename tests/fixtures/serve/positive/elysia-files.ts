import { Elysia } from "elysia";
import { staticPlugin } from "@elysiajs/static";

new Elysia()
  .use(staticPlugin({ assets: "user-uploads", prefix: "/u" }))
  .get("/download/:name", ({ params }) => Bun.file(`./data/${params.name}`))
  .listen(3000);
