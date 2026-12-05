import type { Hit } from "../types";
import { type Arg, type Shape, type Source, calls, closing, decls, esc, imported, literal, named, object, piece, split, stop } from "../source";

const sensitive = /sess|token|auth|jwt|login|remember|refresh|access|credential|(?:^|[^a-z])sid(?:$|[^a-z])/i;
const csrf = /csrf|xsrf/i;

interface Sink {
  at: number;
  name: string | null;
  opts: Arg | undefined;
  open: boolean;
}

export function cookies(src: Source): Hit[] {
  if (!/cookie/i.test(src.code)) return [];
  const list = decls(src);
  const next = /from\s*["']next\//.test(src.code);
  const sinks: Sink[] = [];
  const hits: Hit[] = [];

  for (const call of calls(src, /(?<![\w$])((?:res|response|resp)\s*\.\s*cookie)\s*\(/g)) {
    sinks.push({ at: call.start, name: literal(call.args[0]), opts: call.args[2], open: true });
  }
  for (const call of calls(src, /(?<![\w$.])([\w$]+\s*\.\s*setCookie)\s*\(/g)) {
    sinks.push({ at: call.start, name: literal(call.args[0]), opts: call.args[2], open: true });
  }
  for (const call of calls(src, /(?<![\w$.])(setCookie|setSignedCookie)\s*\(/g)) {
    sinks.push({ at: call.start, name: literal(call.args[1]), opts: call.args[call.name === "setCookie" ? 3 : 4], open: true });
  }

  const serializers = [...named(src, "cookie")].filter(([, name]) => name === "serialize").map(([local]) => esc(local));
  const spaces = imported(src, "cookie");
  if (spaces.length) serializers.push(String.raw`(?:${spaces.map(esc).join("|")})\s*\.\s*serialize`);
  if (serializers.length) {
    for (const call of calls(src, new RegExp(String.raw`(?<![\w$.])(${serializers.join("|")})\s*\(`, "g"))) {
      sinks.push({ at: call.start, name: literal(call.args[0]), opts: call.args[2], open: true });
    }
  }

  const stores = list.filter((d) => /^(?:await\s+)?cookies\s*\(\s*\)$/.test(d.value.masked)).map((d) => esc(d.name));
  const setters = [String.raw`(?:[\w$]+\s*\.\s*)?cookies\s*(?:\(\s*\)\s*\)?)?\s*\.\s*set`];
  if (stores.length) setters.push(String.raw`(?:${stores.join("|")})\s*\.\s*set`);
  for (const call of calls(src, new RegExp(String.raw`(?<![\w$.])(${setters.join("|")})\s*\(`, "g"))) {
    const first = call.args[0];
    if (first?.masked.startsWith("{")) {
      sinks.push({ at: call.start, name: literal(object(src, first, list)?.map.get("name")), opts: first, open: next });
    } else {
      sinks.push({ at: call.start, name: literal(first), opts: call.args[2], open: next });
    }
  }

  for (const call of calls(src, /(?<![\w$.])cookie\s*\.\s*([\w$]+)\s*\.\s*set\s*\(/g)) {
    sinks.push({ at: call.start, name: call.name, opts: call.args[0], open: true });
  }

  const judge = (at: number, name: string | null, none: boolean, http: "true" | "false" | "missing" | "unknown", open: boolean) => {
    const label = name ? `Cookie "${name}"` : "A cookie";
    const risky = name === null || sensitive.test(name);
    if (none) {
      hits.push({
        id: "WSC006",
        severity: risky ? "medium" : "low",
        at,
        message: `${label} is set with SameSite=None, so browsers send it on cross-site requests`,
      });
    }
    if (!risky || (name && csrf.test(name))) return;
    if (http === "false") {
      hits.push({ id: "WSC007", severity: "medium", at, message: `${label} is set with httpOnly: false, so page scripts can read it` });
    } else if (http === "missing" && open && name) {
      hits.push({ id: "WSC007", severity: "medium", at, message: `${label} is set without HttpOnly, so page scripts can read it` });
    }
  };

  for (const sink of sinks) {
    const shape: Shape | null = sink.opts ? object(src, sink.opts, list) : { map: new Map(), complete: true };
    if (!shape) {
      judge(sink.at, sink.name, false, "unknown", sink.open);
      continue;
    }
    const none = /^["'`]none["'`]/i.test(shape.map.get("samesite")?.code ?? "");
    const value = shape.map.get("httponly");
    const http = value ? (/^(?:false|0)$/.test(value.code) ? "false" : "true") : shape.complete ? "missing" : "unknown";
    judge(sink.at, sink.name, none, http, sink.open);
  }

  for (const x of src.code.matchAll(/["']set-cookie["']\s*[,:]\s*/gi)) {
    const from = (x.index ?? 0) + x[0].length;
    const value = piece(src, from, stop(src.masked, from));
    const entries = value.masked.startsWith("[") ? split(src, value.start + 1, closing(src.masked, value.start)) : [value];
    for (const entry of entries) {
      const quote = entry.code[0];
      if (quote !== '"' && quote !== "'" && quote !== "`") continue;
      const body = entry.code.slice(1, -1);
      const eq = body.indexOf("=");
      const name = eq > 0 && !body.slice(0, eq).includes("${") ? body.slice(0, eq).trim() : null;
      judge(entry.start, name, /;\s*samesite\s*=\s*none/i.test(body), /;\s*httponly/i.test(body) ? "true" : "missing", true);
    }
  }
  return hits;
}
