# web-sec-check

A small static scanner for JavaScript and TypeScript web and API projects. It looks for common defensive gaps in server code and prints each finding with the file, line, rule ID, severity and a fix hint. It runs on [Bun](https://bun.sh) and has no runtime dependencies.

## Rules

| ID | Name | Severity | Finds |
| --- | --- | --- | --- |
| WSC001 | `serve-missing-nosniff` | low, medium | File downloads and static folders served without `X-Content-Type-Options: nosniff` |
| WSC002 | `serve-active-content-without-sandbox` | high | User files or request-chosen paths served inline without `Content-Security-Policy: sandbox`, so HTML, SVG and XML files run on your origin |
| WSC003 | `ssrf-user-controlled-url` | high | `fetch`, `axios`, `got`, `undici` and `http(s).request/get` calls with a URL or host from request data |
| WSC004 | `shell-command-injection` | medium, high | `exec`/`execSync` with interpolated or concatenated commands, `spawn` with `shell: true` and dynamic arguments, `sh -c` scripts built from variables |
| WSC005 | `hardcoded-secret` | medium, high | Provider tokens (AWS, GitHub, Slack, Stripe live, Google, OpenAI, Anthropic, npm, SendGrid, Twilio), private key blocks, database URLs with a password, and secret-named values in code |
| WSC006 | `cookie-samesite-none` | low, medium | Cookies set with `SameSite=None` |
| WSC007 | `cookie-missing-httponly` | medium | Session and auth cookies set with `httpOnly: false` or without `HttpOnly` |

Severity goes up when the value comes from request data (`req.query`, `req.body`, `ctx.params`, `c.req.query()`, `searchParams.get()` in a route handler, and similar) or when a static folder holds user content (`uploads`, `media`, `files` and similar names).

### Supported frameworks and APIs

- File serving: Express (`res.sendFile`, `express.static`, `serve-static`), Koa (`koa-static`, `koa-send`), Fastify (`@fastify/static`), Elysia (`@elysiajs/static`), `Bun.file()` responses and `fs.createReadStream()` piped to a response.
- `helmet`, `koa-helmet`, `@fastify/helmet`, `elysia-helmet` and `hono/secure-headers` anywhere in the project count as nosniff for WSC001.
- A `sandbox` CSP, `default-src 'none'`, `res.attachment()` or `Content-Disposition: attachment` in the file counts as a fix for WSC002.
- SSRF: a URL with a fixed origin (`https://api.example.com/items/${id}`), a URL from an environment variable, a relative path, and a value checked through `.hostname`, `.host` or `.origin`, or passed to a function whose name contains `valid`, `allow`, `safe`, `check`, `verify` or `sanitize`, are not flagged. Files with `"use client"` are skipped.
- Cookies: Express `res.cookie`, Hono `setCookie`, the `cookie` package `serialize`, Next.js `cookies().set`, Koa `ctx.cookies.set`, Elysia `cookie.name.set` and raw `Set-Cookie` header strings. CSRF cookies (`XSRF-TOKEN`) are not flagged for WSC007.

## Usage

You need Bun 1.1 or later.

```sh
git clone https://github.com/vietbenduong2-cmd/web-sec-check.git
cd web-sec-check
bun install
bun src/cli.ts /path/to/your/app
```

`bun run scan /path/to/your/app` does the same. With no path, the current directory is scanned.

```
Usage: web-sec-check [options] [paths...]

Options:
  --json              Print the report as JSON
  --fail-on <level>   Exit with code 1 when a finding is at this level or higher:
                      low, medium or high (default: low)
  --ignore <glob>     Skip files that match the glob (repeatable)
  --no-color          Print the report without colors
  -h, --help          Show this help
  -v, --version       Show the version
```

Examples:

```sh
bun src/cli.ts ../my-api
bun src/cli.ts ../my-api --fail-on high
bun src/cli.ts ../my-api --ignore "scripts/**" --ignore "**/*.config.ts"
bun src/cli.ts ../my-api --json > report.json
```

### Example output

```
tests/fixtures/serve/positive/node-stream.js
  7:5     medium  WSC001  fs.createReadStream() serves files without X-Content-Type-Options: nosniff
          fix: Send X-Content-Type-Options: nosniff with every file response, for example with helmet() or a response header.
          > fs.createReadStream(`./files/${name}`).pipe(res);
  7:5     high    WSC002  fs.createReadStream() serves a file path from request data inline; HTML, SVG or XML files run on this origin
          fix: Send Content-Security-Policy: sandbox for HTML, SVG and XML files, or serve them with Content-Disposition: attachment or from a separate origin.
          > fs.createReadStream(`./files/${name}`).pipe(res);

tests/fixtures/shell/positive/esm-import.ts
  7:3     high    WSC004  childProcess.execSync() runs a shell command built from request data
          fix: Use execFile() or spawn() without a shell, pass each value as a separate argument, and check values against an allowlist.
          > childProcess.execSync(`nslookup ${host}`);
  8:3     high    WSC004  sh() runs a shell command built from request data
          fix: Use execFile() or spawn() without a shell, pass each value as a separate argument, and check values against an allowlist.
          > sh("ping -c 1 " + host, () => res.end());

4 findings (3 high, 1 medium, 0 low) in 2 files
```

Secret values are masked in snippets, for example `jwtSecret: "q7Rk****"`.

### JSON output

```json
{
  "tool": "web-sec-check",
  "version": "0.1.0",
  "filesScanned": 1,
  "summary": { "high": 1, "medium": 0, "low": 0, "total": 1 },
  "findings": [
    {
      "ruleId": "WSC003",
      "rule": "ssrf-user-controlled-url",
      "severity": "high",
      "file": "tests/fixtures/ssrf/positive/next-route.ts",
      "line": 6,
      "column": 26,
      "message": "fetch() sends a request to a URL built from request data",
      "fix": "Parse the URL with new URL(), allow only expected schemes and hosts, and block private, loopback and link-local addresses.",
      "snippet": "const upstream = await fetch(target!);"
    }
  ]
}
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No findings at or above `--fail-on` |
| 1 | One or more findings at or above `--fail-on` |
| 2 | Usage error, for example an unknown option or a missing path |

## Use in CI

GitHub Actions example that fails the job on medium and high findings:

```yaml
name: web-sec-check

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: oven-sh/setup-bun@v2
      - run: git clone --depth 1 https://github.com/vietbenduong2-cmd/web-sec-check.git "$RUNNER_TEMP/web-sec-check"
      - run: bun "$RUNNER_TEMP/web-sec-check/src/cli.ts" . --fail-on medium
```

The scanner has no runtime dependencies, so `bun install` is not needed to run it.

## Suppress a finding

Put a `web-sec-check-ignore` comment on the line of the finding or on the line above it. Add rule IDs to mute only those rules.

```ts
// web-sec-check-ignore WSC003
const res = await fetch(req.query.url);

exec(`convert ${file} out.png`); // web-sec-check-ignore WSC004
```

The marker works only inside a comment.

## What is scanned

- Files with the extensions `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts` and `.cts`.
- Skipped folders: `node_modules`, `.git`, `dist`, `build`, `coverage`, `.next`, `.nuxt`, `.output`, `out`, `vendor`, `.turbo`, `.cache`, `.svelte-kit` and `.vercel`.
- Skipped files: `*.min.js`, `*.d.ts`, symbolic links and files larger than 1 MB.
- The check for secret-named values skips test folders and test files (`tests/`, `__tests__/`, `fixtures/`, `*.test.ts`, `*.spec.ts` and similar). Provider tokens and private keys are reported in all files.

## Limits

web-sec-check reads one file at a time with a small lexer and pattern rules. It does not build a full syntax tree and it does not follow data across files or through function calls. It can miss real problems and it can report code that is safe. Use it as a first check, not as a replacement for a code review or a full static analysis tool.

## Development

```sh
bun install
bun test
bun run typecheck
```

Tests use the fixtures in `tests/fixtures`. Each rule has a `positive` folder with code that must be reported and a `negative` folder with code that must not be reported. Tests for provider tokens build the tokens at runtime, so no token is stored in the repository.

## License

[MIT](LICENSE)
