import Fastify from "fastify";
import fastifyStatic from "@fastify/static";
import path from "node:path";

const app = Fastify();
app.register(fastifyStatic, { root: path.join(__dirname, "media") });
app.listen({ port: 3000 });
