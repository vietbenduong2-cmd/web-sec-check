import { createReadStream } from "node:fs";
import { createGzip } from "node:zlib";

export async function loadConfig() {
  return Bun.file("config.json").json();
}

export function compress(path: string) {
  return createReadStream(path).pipe(createGzip());
}
