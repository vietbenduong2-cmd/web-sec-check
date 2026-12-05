const Koa = require("koa");
const serve = require("koa-static");
const send = require("koa-send");

const app = new Koa();
app.use(serve("uploads"));
app.use(async (ctx) => {
  await send(ctx, ctx.path, { root: "public" });
});
app.listen(3000);
