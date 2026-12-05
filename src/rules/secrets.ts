import type { Hit, Severity } from "../types";
import type { Source } from "../source";

const known: { label: string; pattern: RegExp; severity: Severity; hide: boolean }[] = [
  { label: "AWS access key ID", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, severity: "high", hide: true },
  { label: "GitHub token", pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g, severity: "high", hide: true },
  { label: "Slack token", pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g, severity: "high", hide: true },
  {
    label: "Slack webhook URL",
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]{20,}/g,
    severity: "high",
    hide: true,
  },
  { label: "Stripe live key", pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g, severity: "high", hide: true },
  { label: "Google API key", pattern: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g, severity: "medium", hide: true },
  {
    label: "OpenAI API key",
    pattern: /\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})/g,
    severity: "high",
    hide: true,
  },
  { label: "Anthropic API key", pattern: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}/g, severity: "high", hide: true },
  { label: "private key", pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/g, severity: "high", hide: false },
  { label: "npm token", pattern: /\bnpm_[A-Za-z0-9]{36}\b/g, severity: "high", hide: true },
  { label: "SendGrid API key", pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g, severity: "high", hide: true },
  { label: "Twilio API key", pattern: /\bSK[0-9a-f]{32}\b/g, severity: "high", hide: true },
];
const database = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql):\/\/([^\s:@/"'`]+):([^\s@/"'`]+)@([^\s/:"'`?#]+)/g;
const local = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])$/i;
const fakePassword = /^(?:pass(?:word)?|secret|changeme|example|test|admin|root|x+|\*+)$|[${}<>]/i;
const generic =
  /(?<![\w$.])(["']?)([A-Za-z_$][\w$-]*)\1\s*(?::\s*string\s*)?[:=]\s*(?:process\s*\.\s*env\s*\.\s*[\w$]+\s*(?:\|\||\?\?)\s*)?(["'`])([^"'`\n]{8,})\3/g;
const names = /secret|token|passw(?:or)?d|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|credential|signing[_-]?key|encryption[_-]?key|session[_-]?key|bearer/i;
const tails =
  /(?:name|names|field|label|url|uri|path|header|env|type|id|ids|prefix|suffix|length|len|regex|pattern|placeholder|endpoint|param|query|cookie|route|file|dir|count|expiry|expires|expiresin|ttl|hint|text|message|msg|error|title|description|selector|attr|event|enabled|required|policy|mode|format|version|algorithm|alg|position|index|limit|timeout|location|key[_-]?name|storage[_-]?key)$/i;
const flags = /^(?:is|has|show|use|should|can|enable|disable|min|max|on)[A-Z_]/;
const fakes = /example|placeholder|changeme|change[_-]me|your[_-]|xxxx|\*\*\*\*|dummy|sample|redacted|<[^>]*>|^(?:test|fake|none|null|undefined|default|secret|password|todo)/i;
const tests = /(?:^|\/)(?:tests?|__tests__|__mocks__|specs?|fixtures?|mocks?|examples?|e2e)\/|\.(?:test|spec|stories)\.[cm]?[jt]sx?$/i;

function entropy(value: string) {
  const chars = [...value];
  const counts = new Map<string, number>();
  for (const ch of chars) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let sum = 0;
  for (const count of counts.values()) {
    const p = count / chars.length;
    sum -= p * Math.log2(p);
  }
  return sum;
}

function classes(value: string) {
  return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(value)).length;
}

function plain(value: string) {
  return (
    /\s/.test(value) ||
    value.includes("${") ||
    fakes.test(value) ||
    /^[A-Z][A-Z0-9_]*$/.test(value) ||
    /^[a-z]+(?:[_.:/-][a-z]+)*$/.test(value) ||
    /^[a-z]+(?:[A-Z][a-z]+)+$/.test(value) ||
    /^(?:https?:|\.{0,2}\/)/i.test(value) ||
    entropy(value) < 3 ||
    classes(value) < 2
  );
}

export function secrets(src: Source): Hit[] {
  const hits: Hit[] = [];
  const taken: [number, number][] = [];
  for (const { label, pattern, severity, hide } of known) {
    for (const m of src.text.matchAll(pattern)) {
      if (label === "AWS access key ID" && m[0].includes("EXAMPLE")) continue;
      const at = m.index ?? 0;
      const span: [number, number] = [at, at + m[0].length];
      taken.push(span);
      hits.push({ id: "WSC005", severity, at, message: `Hardcoded ${label}`, mask: hide ? span : undefined });
    }
  }
  for (const m of src.text.matchAll(database)) {
    const [whole, user, password, host] = m;
    if (local.test(host) || fakePassword.test(password) || password === user) continue;
    const at = m.index ?? 0;
    const from = at + whole.indexOf("://") + 3 + user.length + 1;
    const span: [number, number] = [from, from + password.length];
    taken.push([at, at + whole.length]);
    hits.push({ id: "WSC005", severity: "high", at, message: "Hardcoded password in a database URL", mask: span });
  }
  if (tests.test(src.path)) return hits;
  for (const m of src.code.matchAll(generic)) {
    const name = m[2];
    const value = m[4];
    if (!names.test(name) || tails.test(name) || flags.test(name) || plain(value)) continue;
    const from = (m.index ?? 0) + m[0].length - 1 - value.length;
    if (taken.some(([a, b]) => from < b && from + value.length > a)) continue;
    hits.push({ id: "WSC005", severity: "medium", at: m.index ?? 0, message: `Hardcoded secret in "${name}"`, mask: [from, from + value.length] });
  }
  return hits;
}
