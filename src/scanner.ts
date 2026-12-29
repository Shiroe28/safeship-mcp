import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { glob } from 'tinyglobby';
import type { ScanContext, SourceFile } from './types.js';

export const DEFAULT_IGNORES = [
  '**/node_modules/**', '**/.next/**', '**/.git/**', '**/dist/**', '**/build/**',
  '**/.venv/**', '**/venv/**', '**/__pycache__/**', '**/.turbo/**', '**/coverage/**', '**/out/**',
  // Long, and written by a tool.
  '**/package-lock.json', '**/pnpm-lock.yaml', '**/.cache/**',
];

const PATTERNS = ['**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs,py,sql,json,yml,yaml,vue,svelte,astro}', '**/.env', '**/.env.*', '**/*.env'];
const MAX_FILE_BYTES = 1_000_000;

export interface IgnoreConfig {
  /** Glob patterns excluded from the scan. */
  paths: string[];
  /** Rule ids disabled project-wide (`rule:<id>` lines). */
  rules: Set<string>;
}

/** Parses `.safeshipignore`: one glob per line, `rule:<id>` disables a rule, `#` starts a comment. */
export function parseIgnoreFile(text: string): IgnoreConfig {
  const cfg: IgnoreConfig = { paths: [], rules: new Set() };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('rule:')) { cfg.rules.add(line.slice(5).trim()); continue; }
    const p = line.replace(/^\.?\//, '');
    cfg.paths.push(p.endsWith('/') ? `${p}**` : p, ...(p.includes('/') || p.includes('**') ? [] : [`**/${p}`]));
  }
  return cfg;
}

function gitTrackedFiles(root: string): Set<string> | null {
  try {
    const out = execFileSync('git', ['ls-files', '-z', '--cached'], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024 });
    return new Set(out.split('\0').filter(Boolean));
  } catch {
    return null;
  }
}

export async function buildContext(rootInput: string): Promise<{ ctx: ScanContext; ignore: IgnoreConfig }> {
  const root = resolve(rootInput);
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new Error(`Not a directory: ${root}`);
  const ignorePath = join(root, '.safeshipignore');
  const ignore = existsSync(ignorePath) ? parseIgnoreFile(readFileSync(ignorePath, 'utf8')) : { paths: [], rules: new Set<string>() };

  const paths = await glob(PATTERNS, { cwd: root, dot: true, ignore: [...DEFAULT_IGNORES, ...ignore.paths], onlyFiles: true });
  const files: SourceFile[] = [];
  const tooLarge: string[] = [];
  const unread: string[] = [];
  for (const rel of paths.sort()) {
    const absPath = join(root, rel);
    try {
      if (statSync(absPath).size > MAX_FILE_BYTES) { tooLarge.push(rel); continue; }
      const content = readFileSync(absPath, 'utf8');
      files.push({ path: rel, absPath, content, lines: content.split(/\r?\n/) });
    } catch {
      unread.push(rel);
    }
  }
  return { ctx: { root, files, gitTracked: gitTrackedFiles(root), tooLarge, unread }, ignore };
}

const INLINE = /safeship-ignore(?!-file)(?:[ \t:]+([\w\-/, \t]+))?/;

function inlineMatches(text: string | undefined, ruleId: string): boolean {
  if (!text) return false;
  const m = INLINE.exec(text);
  if (!m) return false;
  const ids = (m[1] ?? '').split(/[\s,]+/).filter(id => id.includes('/'));
  return ids.length === 0 || ids.includes(ruleId);
}

/**
 * True when a finding is suppressed by `safeship-ignore` on the same line or the line above,
 * or by `safeship-ignore-file` in the first 5 lines. Optional rule ids narrow the suppression:
 * `// safeship-ignore nextjs/dangerous-html`.
 */
export function isSuppressed(file: SourceFile | undefined, line: number, ruleId: string): boolean {
  if (!file) return false;
  if (file.lines.slice(0, 5).some(l => /safeship-ignore-file/.test(l))) {
    const m = /safeship-ignore-file(?:[ \t:]+([\w\-/, \t]+))?/.exec(file.lines.slice(0, 5).join('\n'));
    const ids = (m?.[1] ?? '').split(/[\s,]+/).filter(id => id.includes('/'));
    if (ids.length === 0 || ids.includes(ruleId)) return true;
  }
  if (line < 1) return false;
  return inlineMatches(file.lines[line - 1], ruleId) || inlineMatches(file.lines[line - 2], ruleId);
}
