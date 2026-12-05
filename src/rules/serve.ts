import type { Hit, Project } from "../types";
import { type Arg, type Decl, type Source, calls, decls, esc, imported, object } from "../source";
import { taint } from "../taint";

const folders = /upload|user|media|storage|files|data|output|converted|attachment/i;
const sandboxed = /["'`][^"'`\n]*\bsandbox\b|\bsandbox\s*:|default-src\s+'none'|script-src\s+'none'|\.\s*attachment\s*\(|["'`]\s*attachment\b/i;

interface Sink {
  at: number;
  name: string;
  user: boolean;
  folder: boolean;
}

function served(src: Source, list: Decl[], start: number, close: number, before: RegExp, use: (name: string) => string) {
  if (before.test(src.masked.slice(Math.max(0, start - 60), start))) return true;
  const decl = list.find(
    (d) => d.value.end === close + 1 && (d.value.start === start || /^await\s+$/.test(src.masked.slice(d.value.start, start))),
  );
  return !!decl && new RegExp(use(esc(decl.name))).test(src.masked);
}

export function serve(src: Source, project: Project): Hit[] {
  if (!/sendFile|static|Bun\s*\.\s*file|createReadStream|koa-send|@koa\/send/i.test(src.code)) return [];
  const list = decls(src);
  const t = taint(src, false);
  const sinks: Sink[] = [];
  const dirty = (a?: Arg) => !!a && t.dirty(a.masked);
  const folder = (a?: Arg) => !!a && folders.test(a.code);
  const root = (a?: Arg) => object(src, a, list)?.map.get("root");

  for (const call of calls(src, /(?<![\w$.])([\w$]+\s*\.\s*sendFile)\s*\(/g)) {
    const second = call.args[1];
    const base = second && /^["'`]/.test(second.code) ? second : root(second);
    sinks.push({ at: call.start, name: `${call.name}()`, user: dirty(call.args[0]), folder: folder(base) });
  }

  const statics = [String.raw`express\s*\.\s*static`, "serveStatic", "staticPlugin", ...imported(src, "koa-static").map(esc)];
  for (const call of calls(src, new RegExp(String.raw`(?<![\w$.])(${statics.join("|")})\s*\(`, "g"))) {
    const first = call.args[0];
    const shape = first?.masked.startsWith("{") ? object(src, first, list) : null;
    const target = shape ? (shape.map.get("root") ?? shape.map.get("assets") ?? shape.map.get("path")) : first;
    sinks.push({ at: call.start, name: `${call.name}()`, user: false, folder: folder(target) });
  }

  const plugins = imported(src, String.raw`(?:@fastify\/static|fastify-static)`);
  if (plugins.length) {
    for (const call of calls(src, /(?<![\w$.])([\w$]+\s*\.\s*register)\s*\(/g)) {
      const plugin = call.args[0]?.code ?? "";
      if (!plugins.includes(plugin)) continue;
      sinks.push({ at: call.start, name: `${call.name}(${plugin})`, user: false, folder: folder(root(call.args[1])) });
    }
  }

  const senders = imported(src, String.raw`(?:koa-send|@koa\/send)`);
  if (senders.length) {
    for (const call of calls(src, new RegExp(String.raw`(?<![\w$.])(${senders.map(esc).join("|")})\s*\(`, "g"))) {
      sinks.push({ at: call.start, name: `${call.name}()`, user: dirty(call.args[1]), folder: folder(root(call.args[2])) });
    }
  }

  for (const call of calls(src, /(?<![\w$.])(Bun\s*\.\s*file)\s*\(/g)) {
    if (/^\s*[.[]/.test(src.masked.slice(call.close + 1, call.close + 20))) continue;
    const ok = served(
      src,
      list,
      call.start,
      call.close,
      /(?:return|=>|Response\s*\(|\.\s*send\s*\()\s*$/,
      (name) => String.raw`(?:return\s+|Response\s*\(\s*|\.\s*send\s*\(\s*)${name}(?![\w$])`,
    );
    if (ok) sinks.push({ at: call.start, name: "Bun.file()", user: dirty(call.args[0]), folder: false });
  }

  for (const call of calls(src, /(?<![\w$.])((?:fs\s*\.\s*)?createReadStream)\s*\(/g)) {
    const piped = /^\s*\.\s*pipe\s*\(\s*(?:res|response|reply\s*\.\s*raw)(?![\w$])/.test(src.masked.slice(call.close + 1, call.close + 80));
    const ok =
      piped ||
      served(
        src,
        list,
        call.start,
        call.close,
        /(?:\.\s*body\s*=|\.\s*send\s*\()\s*$/,
        (name) =>
          String.raw`${name}\s*\.\s*pipe\s*\(\s*(?:res|response|reply\s*\.\s*raw)(?![\w$])|\.\s*body\s*=\s*${name}(?![\w$])|\.\s*send\s*\(\s*${name}(?![\w$])|pipeline\s*\(\s*${name}\s*,\s*(?:res|response)(?![\w$])`,
      );
    if (ok) sinks.push({ at: call.start, name: `${call.name}()`, user: dirty(call.args[0]), folder: false });
  }

  if (!sinks.length) return [];
  const nosniff = project.helmet || /["'`]\s*nosniff\s*["'`]/i.test(src.code);
  const sandbox = sandboxed.test(src.code);
  const hits: Hit[] = [];
  for (const sink of sinks) {
    const risky = sink.user || sink.folder;
    if (!nosniff) {
      hits.push({
        id: "WSC001",
        severity: risky ? "medium" : "low",
        at: sink.at,
        message: `${sink.name} serves files without X-Content-Type-Options: nosniff`,
      });
    }
    if (risky && !sandbox) {
      hits.push({
        id: "WSC002",
        severity: "high",
        at: sink.at,
        message: sink.user
          ? `${sink.name} serves a file path from request data inline; HTML, SVG or XML files run on this origin`
          : `${sink.name} serves a user content folder inline; HTML, SVG or XML files run on this origin`,
      });
    }
  }
  return hits;
}
