import { describe, expect, test } from "bun:test";
import { calls, lex, lineStarts, load, position } from "../src/source";

describe("lex", () => {
  test("blanks comments and keeps offsets and newlines", () => {
    const text = "a(); // exec(x)\n/* fetch(y) */ b();";
    const { code, masked } = lex(text);
    expect(code).toHaveLength(text.length);
    expect(code).not.toContain("exec");
    expect(masked).not.toContain("fetch");
    expect(code.indexOf("\n")).toBe(text.indexOf("\n"));
    expect(code).toContain("b();");
  });

  test("masks string text but keeps it in code", () => {
    const { code, masked } = lex('const s = "exec(x)";');
    expect(code).toContain('"exec(x)"');
    expect(masked).toBe('const s = "       ";');
  });

  test("keeps template holes as code", () => {
    const { masked } = lex("`hello ${name} world`");
    expect(masked).toBe("`      ${name}      `");
  });

  test("masks regex literals and keeps division", () => {
    expect(lex('const r = /"[^"]*/g; fetch(u);').masked).toContain("fetch(u)");
    expect(lex("const n = width / height / 2;").masked).toContain("height");
  });

  test("does not open a string at an apostrophe in JSX text", () => {
    expect(lex("<p>Don't do it</p>; fetch(url);").masked).toContain("fetch(url)");
  });

  test("blanks a shebang line", () => {
    expect(lex("#!/usr/bin/env node\nfetch(a)").code.trimStart()).toBe("fetch(a)");
  });
});

describe("calls", () => {
  test("splits arguments at top-level commas only", () => {
    const src = load("a.ts", "a.ts", 'fetch(a, { b: [1, 2] }, "c,d", f(g, h));');
    const [call] = calls(src, /(?<![\w$.])(fetch)\s*\(/g);
    expect(call.name).toBe("fetch");
    expect(call.args.map((a) => a.code)).toEqual(["a", "{ b: [1, 2] }", '"c,d"', "f(g, h)"]);
  });

  test("ignores calls inside strings and comments", () => {
    const src = load("a.ts", "a.ts", '"fetch(a)"; // fetch(b)\n`fetch(c)`;');
    expect(calls(src, /(?<![\w$.])(fetch)\s*\(/g)).toEqual([]);
  });
});

test("position gives 1-based line and column", () => {
  expect(position(lineStarts("a\nbc\nd"), 3)).toEqual({ line: 2, column: 2 });
  expect(position(lineStarts("a\nbc\nd"), 0)).toEqual({ line: 1, column: 1 });
});
