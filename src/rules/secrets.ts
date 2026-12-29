import { lineAt, type Finding, type Rule, type SourceFile } from '../types.js';
import { entropy, isCode, isComponent, isConfig, isEnvFile, isEnvTemplate, isPython, isTestPath, parseEnv, PLACEHOLDER, stripComments } from './util.js';

const PROVIDER_KEYS: { name: string; re: RegExp }[] = [
  { name: 'AWS access key id', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'Stripe secret key', re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g },
  { name: 'GitHub token', re: /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b/g },
  { name: 'GitLab token', re: /\bglpat-[A-Za-z0-9_-]{20,}/g },
  { name: 'Slack token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g },
  { name: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{34}\b/g },
  { name: 'webhook signing secret', re: /\bwhsec_[A-Za-z0-9+/]{32,}/g },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'OpenAI/Anthropic API key', re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b/g },
  { name: 'private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g },
  { name: 'Supabase secret key', re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  { name: 'Supabase service_role JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.(?=[A-Za-z0-9_-]*?(?:InNlcnZpY2Vfcm9sZS|J2aWNlX3JvbG|zZXJ2aWNlX3JvbGU))[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
];

const GENERIC = /\b([A-Za-z0-9_]*(?:secret|api_?key|apikey|token|passwd|password|private_?key|client_?secret|service_?role)[A-Za-z0-9_]*)["']?\s*[:=]\s*["'`]([^"'`\s]{16,})["'`]/gi;

const PUBLIC_PREFIX = /\b(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_)([A-Z0-9_]+)/g;
const SENSITIVE_NAME = /SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSWORD|PASSWD|DATABASE_URL|DB_URL|ADMIN_KEY|WEBHOOK_SECRET|JWT_SECRET/;

function scanProviderKeys(file: SourceFile, text: string): Finding[] {
  const out: Finding[] = [];
  for (const { name, re } of PROVIDER_KEYS) {
    // Firebase puts this one in every Android app, so it is no secret there.
    if (name === 'Google API key' && /(^|\/)google-services\.json$/.test(file.path)) continue;
    for (const m of text.matchAll(re)) {
      out.push({
        ruleId: 'secrets/hardcoded-key', severity: 'critical', file: file.path, line: lineAt(text, m.index),
        message: `Hardcoded ${name} in source.`,
        fix: 'Revoke/rotate the key, move it to a server-only env var, and purge it from git history.',
      });
    }
  }
  return out;
}

const hardcodedKey: Rule = {
  id: 'secrets/hardcoded-key',
  severity: 'critical',
  description: 'Provider API keys, private keys, service_role JWTs or high-entropy secrets hardcoded in source files.',
  run(ctx) {
    const out: Finding[] = [];
    for (const file of ctx.files) {
      if (isConfig(file.path)) { out.push(...scanProviderKeys(file, file.content)); continue; }
      if (!isCode(file.path) && !isComponent(file.path) && !isPython(file.path)) continue;
      const text = stripComments(file.content, isPython(file.path) ? 'py' : 'js');
      const provider = scanProviderKeys(file, text);
      out.push(...provider);
      const taken = new Set(provider.map(f => f.line));
      for (const m of text.matchAll(GENERIC)) {
        const value = m[2]!;
        const line = lineAt(text, m.index);
        if (taken.has(line) || PLACEHOLDER.test(value) || /^(https?:|\/|\.\/|process\.env|import\.meta)/.test(value)) continue;
        if (/NEXT_PUBLIC_|ANON|PUBLISHABLE|_URL$|_NAME$|_HEADER$|_PATH$/i.test(m[1]!) || entropy(value) < 3.5) continue;
        out.push({
          ruleId: 'secrets/hardcoded-key', severity: isTestPath(file.path) ? 'medium' : 'high', file: file.path, line,
          message: `High-entropy value assigned to "${m[1]}" looks like a hardcoded secret.`,
          fix: 'Load it from a server-side environment variable instead and rotate the exposed value.',
        });
      }
    }
    return out;
  },
};

const publicEnvSecret: Rule = {
  id: 'secrets/public-env-secret',
  severity: 'critical',
  description: 'Secrets exposed through browser-bundled env prefixes (NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_, REACT_APP_).',
  run(ctx) {
    const out: Finding[] = [];
    const seen = new Set<string>();
    for (const file of ctx.files) {
      if (!isEnvFile(file.path) && !isCode(file.path) && !isComponent(file.path)) continue;
      const text = isEnvFile(file.path) ? file.content.replace(/^\s*#.*$/gm, '') : stripComments(file.content, 'js');
      for (const m of text.matchAll(PUBLIC_PREFIX)) {
        const name = m[1]! + m[2]!;
        if (!SENSITIVE_NAME.test(m[2]!) || /ANON|PUBLISHABLE|PUBLIC_KEY$/.test(m[2]!)) continue;
        const line = lineAt(text, m.index);
        const key = `${file.path}:${line}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({
          ruleId: 'secrets/public-env-secret', severity: 'critical', file: file.path, line,
          message: `${name} is inlined into the client bundle; anyone can read it.`,
          fix: `Rename it without the ${m[1]} prefix and use it only in server code (route handlers, server actions, backend).`,
        });
      }
    }
    return out;
  },
};

const envTracked: Rule = {
  id: 'secrets/env-tracked',
  severity: 'critical',
  description: '.env files committed to git (templates such as .env.example are allowed).',
  run(ctx) {
    const out: Finding[] = [];
    for (const file of ctx.files) {
      if (!isEnvFile(file.path) || isEnvTemplate(file.path)) continue;
      if (ctx.gitTracked?.has(file.path)) {
        out.push({
          ruleId: 'secrets/env-tracked', severity: 'critical', file: file.path, line: 0,
          message: `${file.path} is tracked by git, so every secret in it is in the repo history.`,
          fix: `git rm --cached ${file.path}, add it to .gitignore, rotate every secret it contains, and commit a .env.example instead.`,
        });
      }
    }
    return out;
  },
};

const envExampleSync: Rule = {
  id: 'secrets/env-example-drift',
  severity: 'low',
  description: '.env keys missing from .env.example (and real-looking values inside .env.example).',
  run(ctx) {
    const out: Finding[] = [];
    const byDir = new Map<string, { envs: SourceFile[]; example?: SourceFile }>();
    for (const file of ctx.files) {
      if (!isEnvFile(file.path)) continue;
      const dir = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '';
      const entry = byDir.get(dir) ?? { envs: [] };
      if (isEnvTemplate(file.path)) entry.example = file; else entry.envs.push(file);
      byDir.set(dir, entry);
    }
    for (const { envs, example } of byDir.values()) {
      if (!example) continue;
      const documented = new Set(parseEnv(example).map(e => e.key));
      for (const env of envs) {
        const missing = parseEnv(env).filter(e => !documented.has(e.key)).map(e => e.key);
        if (missing.length) {
          out.push({
            ruleId: 'secrets/env-example-drift', severity: 'low', file: example.path, line: 0,
            message: `Missing keys present in ${env.path}: ${missing.slice(0, 8).join(', ')}${missing.length > 8 ? ', ...' : ''}.`,
            fix: 'Add the keys with placeholder values so deployments do not miss required config.',
          });
        }
      }
      for (const e of parseEnv(example)) {
        if (e.value.length >= 20 && !PLACEHOLDER.test(e.value) && entropy(e.value) > 4 && !/^https?:/.test(e.value)) {
          out.push({
            ruleId: 'secrets/env-example-drift', severity: 'high', file: example.path, line: e.line,
            message: `${e.key} in the committed template holds a real-looking value.`,
            fix: 'Replace it with a placeholder (e.g. your-key-here) and rotate the value if it was real.',
          });
        }
      }
    }
    return out;
  },
};

export const secretRules: Rule[] = [hardcodedKey, publicEnvSecret, envTracked, envExampleSync];
