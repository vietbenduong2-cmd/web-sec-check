const dir = "./converted";

Bun.serve({
  port: 3000,
  async fetch(request) {
    const url = new URL(request.url);
    const name = url.searchParams.get("file") ?? "";
    const file = Bun.file(`${dir}/${name}`);
    if (!(await file.exists())) {
      return new Response("Not found", { status: 404 });
    }
    return new Response(file, {
      headers: { "X-Content-Type-Options": "nosniff" },
    });
  },
});
