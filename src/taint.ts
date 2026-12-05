import { type Decl, type Source, calls, decls, esc } from "./source";

const strong = new RegExp(
  [
    String.raw`(?<![\w$.])(?:req|request|ctx|context|event)\s*\.\s*(?:query|body|params|headers|cookies|url|originalUrl|path|href|queryStringParameters|pathParameters|multiValueQueryStringParameters)(?![\w$])`,
    String.raw`(?<![\w$.])ctx\s*\.\s*request\s*\.\s*(?:query|body|url|href|headers|path)(?![\w$])`,
    String.raw`(?<![\w$.])c\s*\.\s*req\s*\.\s*(?:query|queries|param|json|parseBody|header|url|path|formData|text|valid)(?![\w$])`,
    String.raw`(?<![\w$.])(?:req|request)\s*\.\s*(?:json|formData|text)\s*\(`,
    String.raw`(?<![\w$.])(?:getQuery|readBody|getRouterParam|getRouterParams|getValidatedQuery|readValidatedBody)\s*\(`,
  ].join("|"),
);
const weak = /(?<![\w$.])(?:searchParams|formData)\s*\.\s*get(?:All)?\s*\(/;
const checker = String.raw`(?<![\w$.])[\w$]*(?:valid|allow|safe|whitelist|permit|trust|check|verify|saniti[sz])[\w$]*(?:\s*\.\s*(?:has|includes|test|some|find))?\s*\(`;
const checkOne = new RegExp(checker, "i");
const checkAll = new RegExp(checker, "gi");
const server = new RegExp(
  [
    String.raw`(?:from\s*|require\s*\(\s*)["'](?:express|koa|fastify|hono|elysia|h3|next\/server|@hapi\/hapi|@nestjs\/common|@koa\/router|koa-router|restify|polka)["'/]`,
    String.raw`(?<![\w$.])Bun\s*\.\s*serve\s*\(`,
    String.raw`(?<![\w$])export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`,
    String.raw`(?<![\w$])createServer\s*\(`,
    String.raw`(?<![\w$.])(?:app|router|server|fastify)\s*\.\s*(?:get|post|put|patch|delete|all|route)\s*\(`,
  ].join("|"),
);
const keys = new Set(["query", "body", "params", "headers", "searchParams", "cookie", "cookies"]);
const cache = new WeakMap<Source, Map<boolean, Taint>>();

export interface Taint {
  dirty: (masked: string) => boolean;
}

function pattern(names: Set<string>) {
  if (!names.size) return null;
  return new RegExp(String.raw`(?<![\w$])(?<!(?<!\.)\.)(?:${[...names].map(esc).join("|")})(?![\w$])`);
}

function seeds(src: Source) {
  const out: string[] = [];
  const m = src.masked;
  for (const x of m.matchAll(/[(,]\s*\{([^{}()]*)\}/g)) {
    let j = (x.index ?? 0) + x[0].length;
    let depth = 0;
    for (; j < m.length; j++) {
      const ch = m[j];
      if (ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ")" || ch === "]" || ch === "}") {
        if (depth === 0) break;
        depth--;
      }
    }
    if (m[j] !== ")" || !/^\s*(?::[^=;{]*)?(?:=>|\{)/.test(m.slice(j + 1, j + 200))) continue;
    for (const part of x[1].split(",")) {
      const p = /^\s*([\w$]+)\s*(?::\s*([\w$]+))?\s*(?:=.*)?$/.exec(part);
      if (p && keys.has(p[1])) out.push(p[2] ?? p[1]);
    }
  }
  return out;
}

function cleaned(src: Source, list: Decl[]) {
  const out = new Set<string>();
  const m = src.masked;
  for (const x of m.matchAll(/(?<![\w$.])([\w$]+)\s*\.\s*(?:hostname|host|origin)(?![\w$])/g)) out.add(x[1]);
  for (const x of m.matchAll(/new\s+URL\s*\(\s*([\w$]+)[^()]*\)\s*\.\s*(?:hostname|host|origin)(?![\w$])/g)) out.add(x[1]);
  for (const call of calls(src, checkAll)) {
    for (const a of call.args) {
      for (const x of a.masked.matchAll(/(?<![\w$.])[\w$]+/g)) out.add(x[0]);
    }
  }
  for (const d of list) {
    const x = /^new\s+URL\s*\(\s*([\w$]+)/.exec(d.value.masked);
    if (x && out.has(d.name)) out.add(x[1]);
  }
  return out;
}

export function taint(src: Source, checks: boolean): Taint {
  const known = cache.get(src)?.get(checks);
  if (known) return known;
  const list = decls(src);
  const isServer = server.test(src.code);
  const clean = checks ? cleaned(src, list) : new Set<string>();
  const names = new Set<string>();
  if (isServer) {
    for (const name of seeds(src)) if (!clean.has(name)) names.add(name);
  }
  let refs = pattern(names);
  const dirty = (masked: string) => {
    if (checks && checkOne.test(masked)) return false;
    return strong.test(masked) || (isServer && weak.test(masked)) || (refs !== null && refs.test(masked));
  };
  let changed = true;
  while (changed) {
    changed = false;
    for (const d of list) {
      if (names.has(d.name) || clean.has(d.name) || !dirty(d.value.masked)) continue;
      names.add(d.name);
      changed = true;
    }
    refs = pattern(names);
  }
  const result = { dirty };
  if (!cache.has(src)) cache.set(src, new Map());
  cache.get(src)?.set(checks, result);
  return result;
}
