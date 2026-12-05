import type { Hit, Project } from "../types";
import type { Source } from "../source";
import { cookies } from "./cookies";
import { secrets } from "./secrets";
import { serve } from "./serve";
import { shell } from "./shell";
import { ssrf } from "./ssrf";

export const rules: ((src: Source, project: Project) => Hit[])[] = [serve, ssrf, shell, secrets, cookies];

export const info: Record<string, { name: string; fix: string }> = {
  WSC001: {
    name: "serve-missing-nosniff",
    fix: "Send X-Content-Type-Options: nosniff with every file response, for example with helmet() or a response header.",
  },
  WSC002: {
    name: "serve-active-content-without-sandbox",
    fix: "Send Content-Security-Policy: sandbox for HTML, SVG and XML files, or serve them with Content-Disposition: attachment or from a separate origin.",
  },
  WSC003: {
    name: "ssrf-user-controlled-url",
    fix: "Parse the URL with new URL(), allow only expected schemes and hosts, and block private, loopback and link-local addresses.",
  },
  WSC004: {
    name: "shell-command-injection",
    fix: "Use execFile() or spawn() without a shell, pass each value as a separate argument, and check values against an allowlist.",
  },
  WSC005: {
    name: "hardcoded-secret",
    fix: "Load the secret from an environment variable or a secret manager, and rotate the exposed value.",
  },
  WSC006: {
    name: "cookie-samesite-none",
    fix: "Use SameSite=Lax or Strict. If the cookie must go cross-site, keep Secure and add CSRF protection.",
  },
  WSC007: {
    name: "cookie-missing-httponly",
    fix: "Set httpOnly: true on session and auth cookies.",
  },
};
