import type { Hit } from "../types";
import { type Arg, type Decl, type Source, calls, closing, decls, esc, imported, literal, named, object, split } from "../source";
import { taint } from "../taint";

const functions = ["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"];
const cp = "(?:node:)?child_process";
const escaped = /^\s*[\w$.]*(?:escape|quote)[\w$]*\s*\(/i;
const shells = /^(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh)$|^(?:cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/i;
const flags = /^(?:-[a-z]*c|\/c|-command)$/i;
const off = /^(?:false|0|null|undefined|""|''|``)$/;

function plus(masked: string) {
  const ops: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < masked.length; i++) {
    const ch = masked[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") depth--;
    else if (ch === "+" && depth === 0 && masked[i + 1] !== "+" && masked[i - 1] !== "+") {
      ops.push(masked.slice(start, i));
      start = i + 1;
    }
  }
  ops.push(masked.slice(start));
  return ops.map((op) => op.trim());
}

function holes(masked: string) {
  const out: string[] = [];
  let i = masked.indexOf("${");
  while (i >= 0) {
    const end = closing(masked, i + 1);
    out.push(masked.slice(i + 2, end));
    i = masked.indexOf("${", end);
  }
  return out;
}

function parts(a: Arg, list: Decl[], depth = 0): string[] | null {
  const ops = plus(a.masked);
  if (ops.length === 1) {
    const only = ops[0];
    if (only.startsWith("`")) {
      const found = holes(only);
      return found.length ? found : null;
    }
    if (/^[\w$]+$/.test(only) && depth < 2) {
      const decl = list.findLast((d) => d.name === only);
      return decl ? parts(decl.value, list, depth + 1) : null;
    }
    return null;
  }
  const out: string[] = [];
  for (const op of ops) {
    if (/^(["'])\s*\1$/.test(op)) continue;
    if (op.startsWith("`")) out.push(...holes(op));
    else out.push(op);
  }
  return out.length ? out : null;
}

function items(src: Source, a: Arg) {
  return split(src, a.start + 1, closing(src.masked, a.start));
}

function fixedArg(a: Arg) {
  return literal(a) !== null || /^-?\d/.test(a.masked);
}

export function shell(src: Source): Hit[] {
  if (!/child_process|Bun\s*\.\s*spawn/.test(src.code)) return [];
  const bound = new Map<string, string>();
  for (const [local, name] of named(src, cp)) if (functions.includes(name)) bound.set(local, name);
  const spaces = imported(src, cp);
  for (const x of src.code.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*(?:[\w$]+\s*\.\s*)?promisify\s*\(\s*([\w$]+)(?:\s*\.\s*([\w$]+))?\s*\)/g)) {
    const name = x[3] ? (spaces.includes(x[2]) ? x[3] : undefined) : bound.get(x[2]);
    if (name && functions.includes(name)) bound.set(x[1], name);
  }
  const alts = [...bound.keys()].map(esc);
  if (spaces.length) alts.push(String.raw`(?:${spaces.map(esc).join("|")})\s*\.\s*(?:${functions.join("|")})`);
  alts.push(String.raw`Bun\s*\.\s*spawn(?:Sync)?`);
  const found = calls(src, new RegExp(String.raw`(?<![\w$.])(${alts.join("|")})\s*\(`, "g"));
  if (!found.length) return [];
  const list = decls(src);
  const t = taint(src, false);
  const hits: Hit[] = [];
  const report = (at: number, dynamic: string[], text: string) => {
    const bad = dynamic.some((part) => t.dirty(part));
    hits.push({ id: "WSC004", severity: bad ? "high" : "medium", at, message: `${text} ${bad ? "request data" : "variables"}` });
  };

  for (const call of found) {
    const label = `${call.name}()`;
    const bun = call.name.startsWith("Bun.");
    const fn = bound.get(call.name) ?? call.name.split(".").pop() ?? "";
    const [first, second] = call.args;
    if (!first) continue;

    if (!bun && (fn === "exec" || fn === "execSync")) {
      const pieces = parts(first, list);
      if (pieces) {
        const open = pieces.filter((part) => !escaped.test(part));
        if (open.length) report(call.start, open, `${label} runs a shell command built from`);
      } else if (t.dirty(first.masked)) {
        report(call.start, [first.masked], `${label} runs a shell command from`);
      }
      continue;
    }

    if (bun) {
      const command = first.masked.startsWith("{") ? object(src, first, list)?.map.get("cmd") : first;
      if (!command?.masked.startsWith("[")) continue;
      const words = items(src, command);
      const shellName = literal(words[0]);
      if (shellName && shells.test(shellName) && words.some((x) => flags.test(literal(x) ?? ""))) {
        const dynamic = words.filter((x) => !fixedArg(x)).map((x) => x.masked);
        if (dynamic.length) report(call.start, dynamic, `${label} passes a script to ${shellName} -c built from`);
      }
      continue;
    }

    const last = call.args[call.args.length - 1];
    const opts = call.args.length > 1 ? object(src, last, list) : null;
    const rest = second && !(opts && second === last) ? (second.masked.startsWith("[") ? items(src, second) : [second]) : [];
    const value = opts?.map.get("shell");
    if (value && !off.test(value.code.trim())) {
      const dynamic = [first, ...rest].filter((x) => !fixedArg(x)).map((x) => x.masked);
      if (dynamic.length) report(call.start, dynamic, `${label} with shell: true runs a command built from`);
      continue;
    }
    const shellName = literal(first);
    if (shellName && shells.test(shellName) && rest.some((x) => flags.test(literal(x) ?? ""))) {
      const dynamic = rest.filter((x) => !fixedArg(x)).map((x) => x.masked);
      if (dynamic.length) report(call.start, dynamic, `${label} passes a script to ${shellName} -c built from`);
    }
  }
  return hits;
}
