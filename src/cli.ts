#!/usr/bin/env bun
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import pkg from "../package.json" with { type: "json" };
import { json, text } from "./report";
import { scan } from "./scan";
import { ranks, type Severity } from "./types";

const usage = `Usage: web-sec-check [options] [paths...]

Scan JavaScript and TypeScript files for common web security gaps.
Paths default to the current directory.

Options:
  --json              Print the report as JSON
  --fail-on <level>   Exit with code 1 when a finding is at this level or higher:
                      low, medium or high (default: low)
  --ignore <glob>     Skip files that match the glob (repeatable)
  --no-color          Print the report without colors
  -h, --help          Show this help
  -v, --version       Show the version

Exit codes: 0 = no findings at or above --fail-on, 1 = findings, 2 = usage error
`;

function read(args: string[]) {
  return parseArgs({
    args,
    allowPositionals: true,
    options: {
      json: { type: "boolean" },
      "fail-on": { type: "string", default: "low" },
      ignore: { type: "string", multiple: true },
      "no-color": { type: "boolean" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" },
    },
  });
}

async function main(args: string[]) {
  let parsed: ReturnType<typeof read>;
  try {
    parsed = read(args);
  } catch (error) {
    process.stderr.write(`${(error as Error).message}\n\n${usage}`);
    return 2;
  }
  const { values, positionals } = parsed;
  if (values.help) {
    process.stdout.write(usage);
    return 0;
  }
  if (values.version) {
    process.stdout.write(`${pkg.version}\n`);
    return 0;
  }
  const level = values["fail-on"];
  if (!Object.hasOwn(ranks, level)) {
    process.stderr.write(`Invalid --fail-on value "${level}". Use low, medium or high.\n`);
    return 2;
  }
  const paths = positionals.length ? positionals : ["."];
  const missing = paths.find((path) => !existsSync(resolve(path)));
  if (missing) {
    process.stderr.write(`Path not found: ${missing}\n`);
    return 2;
  }
  const result = await scan(paths, { ignore: values.ignore ?? [] });
  const color = !values.json && !values["no-color"] && !process.env.NO_COLOR && Boolean(process.stdout.isTTY);
  process.stdout.write(values.json ? json(result, pkg.version) : text(result, color));
  return result.findings.some((f) => ranks[f.severity] >= ranks[level as Severity]) ? 1 : 0;
}

process.exitCode = await main(process.argv.slice(2));
