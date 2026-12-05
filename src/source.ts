export interface Source {
  path: string;
  file: string;
  text: string;
  code: string;
  masked: string;
  starts: number[];
}

export interface Arg {
  start: number;
  end: number;
  code: string;
  masked: string;
}

export interface Call {
  start: number;
  name: string;
  open: number;
  close: number;
  args: Arg[];
}

export interface Decl {
  name: string;
  value: Arg;
}

export interface Shape {
  map: Map<string, Arg>;
  complete: boolean;
}

const keywords = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"]);
const operators = "(,=:[!&|?{};+-*%~^";
const cache = new WeakMap<Source, Decl[]>();

function isWord(ch: string) {
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36 || c > 127;
}

function isSpace(ch: string | undefined) {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

export function esc(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function lex(text: string) {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const stack: number[] = [];
  let depth = 0;
  let prev = "";
  let i = 0;

  const blank = (list: string[], from: number, to: number) => {
    for (let k = from; k < to && k < n; k++) {
      if (list[k] !== "\n" && list[k] !== "\r") list[k] = " ";
    }
  };

  const template = (from: number) => {
    let j = from;
    while (j < n) {
      const ch = text[j];
      if (ch === "\\") {
        blank(masked, j, j + 2);
        j += 2;
      } else if (ch === "`") {
        prev = "`";
        return j + 1;
      } else if (ch === "$" && text[j + 1] === "{") {
        stack.push(depth);
        prev = "{";
        return j + 2;
      } else {
        blank(masked, j, j + 1);
        j++;
      }
    }
    return n;
  };

  const regex = (from: number) => {
    let inClass = false;
    for (let j = from + 1; j < n && text[j] !== "\n"; j++) {
      const ch = text[j];
      if (ch === "\\") j++;
      else if (ch === "[") inClass = true;
      else if (ch === "]") inClass = false;
      else if (ch === "/" && !inClass) return j;
    }
    return -1;
  };

  if (text.startsWith("#!")) {
    const end = text.indexOf("\n");
    i = end < 0 ? n : end;
    blank(code, 0, i);
    blank(masked, 0, i);
  }

  while (i < n) {
    const ch = text[i];
    const next = text[i + 1];
    if (ch === "/" && next === "/") {
      const end = text.indexOf("\n", i);
      const to = end < 0 ? n : end;
      blank(code, i, to);
      blank(masked, i, to);
      i = to;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = text.indexOf("*/", i + 2);
      const to = end < 0 ? n : end + 2;
      blank(code, i, to);
      blank(masked, i, to);
      i = to;
      continue;
    }
    if (ch === "'" || ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== ch && text[j] !== "\n") j += text[j] === "\\" ? 2 : 1;
      if (j < n && text[j] === ch) {
        blank(masked, i + 1, j);
        prev = ch;
        i = j + 1;
      } else {
        i++;
      }
      continue;
    }
    if (ch === "`") {
      i = template(i + 1);
      continue;
    }
    if (ch === "/" && (operators.includes(prev) || keywords.has(prev) || prev === "=>")) {
      const end = regex(i);
      if (end > 0) {
        blank(masked, i + 1, end);
        i = end + 1;
        while (i < n && isWord(text[i])) i++;
        prev = "/";
        continue;
      }
    }
    if (ch === "=" && next === ">") {
      prev = "=>";
      i += 2;
      continue;
    }
    if (isWord(ch)) {
      let j = i + 1;
      while (j < n && isWord(text[j])) j++;
      prev = text.slice(i, j);
      i = j;
      continue;
    }
    if (ch === "{") depth++;
    if (ch === "}") {
      if (stack.length && stack[stack.length - 1] === depth) {
        stack.pop();
        i = template(i + 1);
        continue;
      }
      depth--;
    }
    if (!isSpace(ch)) prev = ch;
    i++;
  }
  return { code: code.join(""), masked: masked.join("") };
}

export function lineStarts(text: string) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

export function position(starts: number[], index: number) {
  let low = 0;
  let high = starts.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (starts[mid] <= index) low = mid;
    else high = mid - 1;
  }
  return { line: low + 1, column: index - starts[low] + 1 };
}

export function load(path: string, file: string, text: string): Source {
  const { code, masked } = lex(text);
  return { path, file, text, code, masked, starts: lineStarts(text) };
}

export function closing(masked: string, open: number) {
  let depth = 0;
  for (let i = open; i < masked.length; i++) {
    const ch = masked[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return masked.length;
}

export function piece(src: Source, from: number, to: number): Arg {
  while (from < to && isSpace(src.masked[from])) from++;
  while (to > from && isSpace(src.masked[to - 1])) to--;
  return { start: from, end: to, code: src.code.slice(from, to), masked: src.masked.slice(from, to) };
}

export function split(src: Source, from: number, to: number) {
  const parts: Arg[] = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    const ch = src.masked[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") depth--;
    else if (ch === "," && depth === 0) {
      parts.push(piece(src, start, i));
      start = i + 1;
    }
  }
  parts.push(piece(src, start, to));
  return parts.filter((part) => part.end > part.start);
}

export function calls(src: Source, pattern: RegExp): Call[] {
  const list: Call[] = [];
  for (const m of src.masked.matchAll(pattern)) {
    const start = m.index ?? 0;
    const open = start + m[0].length - 1;
    const close = closing(src.masked, open);
    const name = (m.slice(1).find((group) => group !== undefined) ?? m[0].slice(0, -1)).replace(/\s+/g, "");
    list.push({ start, name, open, close, args: split(src, open + 1, close) });
  }
  return list;
}

export function literal(a?: Arg) {
  if (!a || !/^(["'`])\s*\1$/.test(a.masked)) return null;
  return a.code.slice(1, -1);
}

export function head(a: Arg) {
  const quote = a.masked[0];
  if (quote !== '"' && quote !== "'" && quote !== "`") return null;
  let end = a.masked.indexOf(quote, 1);
  if (quote === "`") {
    const expr = a.masked.indexOf("${", 1);
    if (expr >= 0 && (end < 0 || expr < end)) end = expr;
  }
  return a.code.slice(1, end < 0 ? undefined : end);
}

function joined(masked: string, from: number, at: number) {
  let a = at - 1;
  while (a >= from && isSpace(masked[a])) a--;
  if (a < from) return true;
  let b = at + 1;
  while (b < masked.length && isSpace(masked[b])) b++;
  if ("=+-*/%&|^!?:,.<>(".includes(masked[a])) return true;
  return b < masked.length && ".?:+-*/%&|^=".includes(masked[b]);
}

export function stop(masked: string, from: number) {
  let depth = 0;
  for (let i = from; i < masked.length; i++) {
    const ch = masked[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (depth === 0) return i;
      depth--;
    } else if (depth === 0 && (ch === ";" || ch === ",")) return i;
    else if (depth === 0 && ch === "\n" && !joined(masked, from, i)) return i;
  }
  return masked.length;
}

export function props(src: Source, obj: Arg) {
  const map = new Map<string, Arg>();
  const spreads: Arg[] = [];
  for (const part of split(src, obj.start + 1, closing(src.masked, obj.start))) {
    if (part.code.startsWith("...")) {
      spreads.push(piece(src, part.start + 3, part.end));
      continue;
    }
    const m = /^(["'`]?)([\w$-]+)\1\s*:/.exec(part.code);
    if (m) map.set(m[2].toLowerCase(), piece(src, part.start + m[0].length, part.end));
    else if (/^[\w$]+$/.test(part.code)) map.set(part.code.toLowerCase(), part);
  }
  return { map, spreads };
}

export function object(src: Source, a: Arg | undefined, list: Decl[], depth = 0): Shape | null {
  if (!a || depth > 3) return null;
  if (/^[\w$]+$/.test(a.masked)) {
    const decl = list.findLast((d) => d.name === a.masked);
    return decl ? object(src, decl.value, list, depth + 1) : null;
  }
  if (!a.masked.startsWith("{")) return null;
  const { map, spreads } = props(src, a);
  const merged = new Map<string, Arg>();
  let complete = true;
  for (const spread of spreads) {
    const inner = object(src, spread, list, depth + 1);
    if (!inner) {
      complete = false;
      continue;
    }
    for (const [key, value] of inner.map) merged.set(key, value);
    complete &&= inner.complete;
  }
  for (const [key, value] of map) merged.set(key, value);
  return { map: merged, complete };
}

function bound(code: string) {
  const m = /^(?:\.\.\.)?\s*(?:[\w$]+\s*:\s*)?([\w$]+)\s*(?:=[^]*)?$/.exec(code);
  return m ? m[1] : null;
}

export function decls(src: Source): Decl[] {
  const known = cache.get(src);
  if (known) return known;
  const list: Decl[] = [];
  const seen = new Set<string>();
  const m = src.masked;
  const add = (name: string, from: number) => {
    while (from < m.length && isSpace(m[from])) from++;
    const key = `${name}:${from}`;
    if (seen.has(key)) return;
    seen.add(key);
    list.push({ name, value: piece(src, from, stop(m, from)) });
  };
  for (const x of m.matchAll(/(?<![\w$.])(?:const|let|var)\s+([\w$]+)\s*(?::[^=;\n]+?)?=(?![=>])/g)) {
    add(x[1], (x.index ?? 0) + x[0].length);
  }
  for (const x of m.matchAll(/(?<![\w$.])([\w$]+)\s*=(?![=>])/g)) {
    add(x[1], (x.index ?? 0) + x[0].length);
  }
  for (const x of m.matchAll(/(?<![\w$.])(?:const|let|var)\s*([{[])/g)) {
    const open = (x.index ?? 0) + x[0].length - 1;
    const close = closing(m, open);
    const after = /^\s*(?::[^=;\n]+?)?=(?![=>])/.exec(m.slice(close + 1, close + 200));
    if (!after) continue;
    for (const part of split(src, open + 1, close)) {
      const name = bound(part.code);
      if (name) add(name, close + 1 + after[0].length);
    }
  }
  cache.set(src, list);
  return list;
}

export function imported(src: Source, module: string) {
  const names: string[] = [];
  const quoted = `["']${module}["']`;
  const pattern = new RegExp(
    String.raw`import\s+([\w$]+)[^;\n]*?from\s*${quoted}|import\s*\*\s*as\s+([\w$]+)\s+from\s*${quoted}|(?:const|let|var)\s+([\w$]+)\s*=\s*require\s*\(\s*${quoted}\s*\)`,
    "g",
  );
  for (const x of src.code.matchAll(pattern)) {
    const name = x[1] ?? x[2] ?? x[3];
    if (name && name !== "type") names.push(name);
  }
  return names;
}

export function named(src: Source, module: string) {
  const map = new Map<string, string>();
  const quoted = `["']${module}["']`;
  const pattern = new RegExp(
    String.raw`import\s*(?:[\w$]+\s*,\s*)?\{([^}]*)\}\s*from\s*${quoted}|(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*${quoted}\s*\)`,
    "g",
  );
  for (const x of src.code.matchAll(pattern)) {
    for (const part of (x[1] ?? x[2] ?? "").split(",")) {
      const m = /^\s*(?:type\s+)?([\w$]+)(?:\s*(?:as|:)\s*([\w$]+))?\s*$/.exec(part);
      if (m) map.set(m[2] ?? m[1], m[1]);
    }
  }
  return map;
}
