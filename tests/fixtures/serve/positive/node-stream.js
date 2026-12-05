import http from "node:http";
import fs from "node:fs";

http
  .createServer((req, res) => {
    const name = new URL(req.url, "http://localhost").searchParams.get("f");
    fs.createReadStream(`./files/${name}`).pipe(res);
  })
  .listen(8080);
