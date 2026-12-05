Bun.serve({
  fetch(request) {
    const name = new URL(request.url).searchParams.get("file") ?? "";
    return new Response(Bun.file(`./uploads/${name}`), {
      headers: {
        "Content-Disposition": "attachment",
        "X-Content-Type-Options": "nosniff",
      },
    });
  },
});
