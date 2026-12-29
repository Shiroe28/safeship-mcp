import type { SourceFile } from '../types.js';

export const isEnvFile = (p: string) => /(^|\/)(\.env(\.[\w.-]+)?|[\w.-]+\.env)$/.test(p);
export const isEnvTemplate = (p: string) => /\.(example|sample|template|dist|defaults)$/.test(p);
export const isCode = (p: string) => /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/.test(p);
/** Components with markup and code in one file. They cannot be parsed as JavaScript. */
export const isComponent = (p: string) => /\.(vue|svelte|astro)$/.test(p);
/** Settings files, which are only searched for keys with a known format. */
export const isConfig = (p: string) => /\.(json|ya?ml)$/.test(p);
export const isPython = (p: string) => p.endsWith('.py');
export const isTestPath = (p: string) => /(^|\/)(tests?|__tests__|__mocks__|fixtures|e2e)\/|\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)test_[\w]+\.py$/.test(p);

/** Parses KEY=VALUE pairs from a dotenv file. */
export function parseEnv(file: SourceFile): { key: string; value: string; line: number }[] {
  const out: { key: string; value: string; line: number }[] = [];
  file.lines.forEach((raw, i) => {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(raw);
    if (m) out.push({ key: m[1]!, value: m[2]!.trim().replace(/^(['"])(.*)\1$/, '$2'), line: i + 1 });
  });
  return out;
}

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

export const PLACEHOLDER = /^(x+|\*+|\.+|<.*>|\$\{.*\}|your[_-]?.*|changeme|change[_-]me|example.*|placeholder.*|todo|test|dummy|fake.*|replace[_-]?me|xxx.*)$/i;

/** Strings come first, so a comment sign inside one (`"src/*.ts"`) starts nothing. */
const JS_TOKENS = /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`|\/\*[\s\S]*?\*\/|(?<![:\\])\/\/[^\n]*/g;
const PY_TOKENS = /("{3}|'{3})[\s\S]*?\1|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#[^\n]*/g;

/** Blanks out comments and leaves offsets intact, so regexes do not match commented-out code. */
export function stripComments(content: string, lang: 'js' | 'py' | 'sql'): string {
  const blank = (s: string) => s.replace(/[^\n]/g, ' ');
  if (lang === 'py') return content.replace(PY_TOKENS, m => (m.startsWith('#') ? blank(m) : m));
  if (lang === 'sql') return content.replace(/--[^\n]*/g, blank).replace(/\/\*[\s\S]*?\*\//g, blank);
  return content.replace(JS_TOKENS, m => (/^\/[/*]/.test(m) ? blank(m) : m));
}

/** Returns the text of a balanced (...) group starting at `open` (index of '('). */
export function balancedParens(text: string, open: number): string {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return text.slice(open, i + 1);
  }
  return text.slice(open);
}
