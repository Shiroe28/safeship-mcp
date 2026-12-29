// Fixture + false-positive tests. Run after `npm run build`: node --test tests/run-tests.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { runAudit } from '../dist/audit.js';
import { formatReport } from '../dist/formatter.js';
import { parseIgnoreFile } from '../dist/scanner.js';
import { stripComments } from '../dist/rules/util.js';

type Finding = { ruleId: string; severity: string; file: string; line: number };

const FIXTURES = join(import.meta.dirname, 'fixtures');
const temps: string[] = [];

/** Copies a fixture into a fresh git repo so git-tracking rules behave like a real project. */
function stage(name: string, gitignore: string | null, extra: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), `safeship-${name}-`));
  temps.push(dir);
  cpSync(join(FIXTURES, name), dir, { recursive: true });
  if (gitignore !== null) writeFileSync(join(dir, '.gitignore'), gitignore);
  for (const [p, c] of Object.entries(extra)) writeFileSync(join(dir, p), c);
  execFileSync('git', ['init', '-q'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['-c', 'core.autocrlf=false', 'add', '-A'], { cwd: dir, stdio: 'ignore' });
  return dir;
}

/** Audits a throwaway project made of these files. */
async function audit(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), 'safeship-inline-'));
  temps.push(dir);
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    writeFileSync(join(dir, p), c);
  }
  return runAudit(dir);
}

/** The lines a rule reported, as `file:line`. */
const found = (r: { findings: Finding[] }, ruleId: string) => r.findings.filter(f => f.ruleId === ruleId).map(f => `${f.file}:${f.line}`);

const has = (fs: Finding[], ruleId: string, file: string) => fs.some(f => f.ruleId === ruleId && f.file === file);

test.after(() => { for (const d of temps) rmSync(d, { recursive: true, force: true }); });

test('vulnerable fixture: every planted issue is reported', async () => {
  const r = await runAudit(stage('vulnerable', null));
  const f = r.findings as Finding[];
  const expect: [string, string][] = [
    ['secrets/env-tracked', '.env'],
    ['secrets/public-env-secret', '.env'],
    ['secrets/env-example-drift', '.env.example'],
    ['secrets/hardcoded-key', 'src/config.ts'],
    ['supabase/rls-missing', 'supabase/migrations/001_init.sql'],
    ['supabase/permissive-policy', 'supabase/migrations/001_init.sql'],
    ['supabase/service-role-client', 'components/AdminPanel.tsx'],
    ['fastapi/cors-wildcard-credentials', 'api/main.py'],
    ['python/shell-injection', 'api/main.py'],
    ['python/eval-exec', 'api/main.py'],
    ['nextjs/client-secret-env', 'app/dashboard/Billing.tsx'],
    ['nextjs/unauthenticated-route', 'app/api/posts/route.ts'],
    ['nextjs/unauthenticated-server-action', 'app/actions.ts'],
    ['nextjs/dangerous-html', 'components/Comment.tsx'],
  ];
  for (const [rule, file] of expect) assert.ok(has(f, rule, file), `expected ${rule} in ${file}\n${formatReport(r, 100)}`);
  const rls = f.filter(x => x.ruleId === 'supabase/rls-missing');
  assert.equal(rls.length, 1, 'only profiles lacks RLS (notes enables it)');
  assert.equal(rls[0]!.line, 1);
});

test('provider key formats are detected (generated at runtime, never committed)', async () => {
  const aws = 'AKIA' + 'Q7ZK3M9X2B4N6P8R';
  const gh = 'ghp' + '_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
  const pem = '-----BEGIN ' + 'PRIVATE KEY-----';
  const dir = stage('clean', '.env\n', { 'keys.ts': `export const a = "${aws}";\nexport const b = "${gh}";\nconst k = \`${pem}\`;\n` });
  const f = (await runAudit(dir)).findings.filter(x => x.file === 'keys.ts');
  assert.deepEqual(f.map(x => x.line).sort(), [1, 2, 3]);
  assert.ok(f.every(x => x.severity === 'critical'));
});

test('clean fixture: zero false positives, inline and .safeshipignore overrides work', async () => {
  const r = await runAudit(stage('clean', '.env\n'));
  assert.equal(r.findings.length, 0, formatReport(r, 100));
  assert.ok(r.suppressed >= 2, `inline ignores should be counted, got ${r.suppressed}`);
  assert.ok(!r.findings.some(x => x.file.startsWith('legacy/')));
});

test('untracked .env is not reported when gitignored', async () => {
  const r = await runAudit(stage('vulnerable', '.env\n'));
  assert.ok(!r.findings.some(x => x.ruleId === 'secrets/env-tracked'));
});

test('.safeshipignore parses globs and rule toggles', () => {
  const cfg = parseIgnoreFile('# c\nlegacy/\nrule:python/eval-exec\n*.gen.ts  # generated\n');
  assert.ok(cfg.rules.has('python/eval-exec'));
  assert.ok(cfg.paths.includes('legacy/**'));
  assert.ok(cfg.paths.includes('**/*.gen.ts'));
});

test('rule:<id> in .safeshipignore disables a rule project-wide', async () => {
  const dir = stage('vulnerable', null, { '.safeshipignore': 'rule:python/eval-exec\n' });
  const r = await runAudit(dir);
  assert.ok(!r.findings.some(x => x.ruleId === 'python/eval-exec'));
});

test('report stays within the ~800 token budget', async () => {
  const r = await runAudit(stage('vulnerable', null));
  const text = formatReport(r);
  assert.ok(text.length <= 3400, `report is ${text.length} chars`);
  assert.match(text, /BLOCK DEPLOY/);
});

test('Next.js AST rules: precise lines, only mutating handlers flagged', async () => {
  const f = (await runAudit(stage('vulnerable', null))).findings as Finding[];
  const routes = f.filter(x => x.ruleId === 'nextjs/unauthenticated-route').map(x => x.line).sort((a, b) => a - b);
  assert.deepEqual(routes, [7, 13], 'POST and DELETE flagged, GET not');
  const env = f.find(x => x.ruleId === 'nextjs/client-secret-env');
  assert.equal(env?.severity, 'critical');
  assert.equal(env?.line, 5);
  assert.ok(!f.some(x => x.ruleId === 'supabase/service-role-client' && x.file === 'app/dashboard/Billing.tsx'), 'no duplicate finding for the same env access');
  assert.equal(f.find(x => x.ruleId === 'nextjs/unauthenticated-server-action')?.severity, 'high');
});

test('Next.js rules tolerate unparseable files', async () => {
  const dir = stage('clean', '.env\n', { 'broken.tsx': '"use client"\nexport default function ( {{{ process.env.SECRET_TOKEN' });
  await assert.doesNotReject(runAudit(dir));
});

test('a permissive write policy is found after a read policy', async () => {
  const r = await audit({ 'a.sql': [
    'create policy mine on notes for select using (auth.uid() = owner);',
    'create policy anyone on notes for insert with check (true);',
    'create policy own on notes for update using (auth.uid() = owner);',
    'create policy readable on notes for select using (true);',
  ].join('\n') });
  assert.deepEqual(found(r, 'supabase/permissive-policy'), ['a.sql:2']);
});

test('RLS on a table in another schema does not count', async () => {
  const r = await audit({ 'a.sql': [
    'create table private.users (id int);',
    'alter table private.users enable row level security;',
    'create table public.users (id int);',
    'create table notes (id int);',
    'alter table public.notes enable row level security;',
  ].join('\n') });
  assert.deepEqual(found(r, 'supabase/rls-missing'), ['a.sql:3']);
});

const SECRET = 'aB3dE5fG7hJ9kL1mN3pQ5rS7';

test('a comment sign inside a JavaScript string hides nothing', async () => {
  const r = await audit({ 'a.ts': `const glob = "src/*.ts";\nconst apiSecret = "${SECRET}";\nconst other = "x*/y";\n` });
  assert.deepEqual(found(r, 'secrets/hardcoded-key'), ['a.ts:2']);
});

test('JavaScript comments are blanked and strings are kept', () => {
  assert.equal(stripComments('a /* b */ c // d', 'js'), 'a' + ' '.repeat(9) + 'c' + ' '.repeat(5));
  assert.equal(stripComments('"// a" + \'/* b */\' + `// c`', 'js'), '"// a" + \'/* b */\' + `// c`');
  assert.equal(stripComments('<a>https://example.com</a>', 'js'), '<a>https://example.com</a>');
  assert.equal(stripComments('/* a\nb */', 'js'), '    \n    ');
});

test('a # inside a Python string hides nothing', async () => {
  const r = await audit({ 'a.py': 'log("task #1"); subprocess.run(cmd, shell=True)\n# subprocess.run(cmd, shell=True)\n' });
  assert.deepEqual(found(r, 'python/shell-injection'), ['a.py:1']);
  assert.equal(stripComments('x = 1# note', 'py'), 'x = 1' + ' '.repeat(6));
});

test('a CORS wildcard is found among other origins', async () => {
  const cors = (origins: string) => `app.add_middleware(CORSMiddleware, allow_origins=${origins}, allow_credentials=True)\n`;
  const r = await audit({ 'a.py': cors('["https://a.com", "*"]') + cors('("*",)') + cors('["https://a.com"]') + cors('["https://*.a.com"]') });
  assert.deepEqual(found(r, 'fastapi/cors-wildcard-credentials'), ['a.py:1', 'a.py:2']);
});

test('asyncio shell commands are found', async () => {
  const r = await audit({ 'a.py': 'await asyncio.create_subprocess_shell(cmd)\nawait asyncio.create_subprocess_exec("ls", path)\n' });
  assert.deepEqual(found(r, 'python/shell-injection'), ['a.py:1']);
});

test('subprocess is recognized under imported names', async () => {
  const bad = (name: string) => `${name}(cmd, shell=True)\n`;
  const r = await audit({
    'a.py': 'from subprocess import run, Popen as P\n' + bad('run') + bad('P') + bad('model.run'),
    'b.py': 'import subprocess as sp\n' + bad('sp.call'),
    'c.py': 'from subprocess import (\n  check_output,\n)\n' + bad('check_output'),
    'd.py': bad('run'),
  });
  assert.deepEqual(found(r, 'python/shell-injection'), ['a.py:2', 'a.py:3', 'b.py:2', 'c.py:4']);
});

test('.mts and .cts files are scanned', async () => {
  const code = `const x = <T,>(v: T) => v;\nexport const apiSecret = "${SECRET}";\n`;
  const r = await audit({ 'a.mts': code, 'b.cts': code });
  assert.equal(r.filesScanned, 2);
  assert.deepEqual(found(r, 'secrets/hardcoded-key'), ['a.mts:2', 'b.cts:2']);
});

test('destructured process.env is found in client components', async () => {
  const read = 'const {\n  STRIPE_SECRET,\n  DATABASE_URL: url,\n  NEXT_PUBLIC_NAME,\n} = process.env;\n';
  const r = await audit({ 'a.tsx': `"use client";\n${read}`, 'b.ts': read });
  assert.deepEqual(found(r, 'nextjs/client-secret-env'), ['a.tsx:3', 'a.tsx:4']);
});

test('server actions exported in a list are checked', async () => {
  const r = await audit({
    'a.ts': '"use server";\nconst save = async () => { await db.insert(x); };\nasync function helper() { await db.insert(x); }\nexport { save as store };\n',
    'b.ts': '"use server";\nasync function save() { await db.insert(x); }\nexport default save;\n',
  });
  assert.deepEqual(found(r, 'nextjs/unauthenticated-server-action'), ['a.ts:2', 'b.ts:2']);
});

test('proxy.ts counts as middleware, but only next to the app folder', async () => {
  const route = { 'src/app/api/x/route.ts': 'export async function POST() { return save(); }\n' };
  const proxy = 'export function proxy(request) { return auth(request); }\n';
  const severity = async (files: Record<string, string>) =>
    (await audit({ ...route, ...files })).findings.find(f => f.ruleId === 'nextjs/unauthenticated-route')?.severity;
  assert.equal(await severity({}), 'high');
  assert.equal(await severity({ 'src/proxy.ts': proxy }), 'medium');
  assert.equal(await severity({ 'src/lib/proxy.ts': proxy }), 'high');
});

test('GitLab tokens are found', async () => {
  const token = 'glpat' + '-' + SECRET.slice(0, 20);
  const r = await audit({ 'a.ts': `const remote = "${token}";\nconst name = "glpat-short";\n` });
  assert.deepEqual(found(r, 'secrets/hardcoded-key'), ['a.ts:1']);
});

test('RLS that is turned on again later is fine', async () => {
  const off = 'alter table t disable row level security;\n';
  const on = 'alter table t enable row level security;\n';
  const rls = async (files: Record<string, string>) => found(await audit(files), 'supabase/rls-missing');
  assert.deepEqual(await rls({ '1.sql': off, '2.sql': on }), []);
  assert.deepEqual(await rls({ 'a.sql': off + on }), []);
  assert.deepEqual(await rls({ '9.sql': off, '10.sql': on }), []);
  assert.deepEqual(await rls({ 'a.sql': on + off }), ['a.sql:2']);
  assert.deepEqual(await rls({ '1.sql': on, '2.sql': off }), ['2.sql:1']);
  assert.deepEqual(await rls({ '1.sql': off, '2.down.sql': on }), ['1.sql:1']);
  assert.deepEqual(await rls({ 'a.sql': off, 'b.sql': on }), ['a.sql:1'], 'the order of these is unknown');
});

test('a table that is dropped later needs no RLS', async () => {
  const make = 'create table t (id int);\n';
  const rls = async (files: Record<string, string>) => found(await audit(files), 'supabase/rls-missing');
  assert.deepEqual(await rls({ '1.sql': make, '2.sql': 'drop table if exists other, public.t cascade;\n' }), []);
  assert.deepEqual(await rls({ 'a.sql': 'drop table if exists t;\n' + make }), ['a.sql:2']);
  assert.deepEqual(await rls({ '1.sql': make, '2.sql': 'drop table t;\n', '3.sql': make }), ['3.sql:1']);
  const on = 'alter table t enable row level security;\n';
  assert.deepEqual(await rls({ '1.sql': make, '2.sql': on, '3.sql': 'drop table t;\n', '4.sql': make }), ['4.sql:1']);
  assert.deepEqual(await rls({ '1.sql': make + on + 'drop table t;\n' + make + on }), []);
  assert.deepEqual(await rls({ '1.sql': make, '2_rollback.sql': 'drop table t;\n' }), ['1.sql:1']);
  assert.deepEqual(await rls({ '1.sql': make, '2.sql': 'drop table private.t;\n' }), ['1.sql:1']);
});

test('the report names files that are too large to scan', async () => {
  const big = '-- ' + 'x'.repeat(1_000_000);
  const r = await audit({ 'a.sql': big, 'b.sql': 'select 1;\n' });
  assert.equal(r.filesScanned, 1);
  assert.match(formatReport(r), /^Not scanned, over 1 MB: a\.sql$/m);
  const many = await audit({ '1.sql': big, '2.sql': big, '3.sql': big, '4.sql': big });
  assert.match(formatReport(many), /1\.sql, 2\.sql, 3\.sql and 1 more$/m);
  assert.doesNotMatch(formatReport(await audit({ 'b.sql': 'select 1;\n' })), /Not scanned/);
});

test('maxFindings lists as many findings as asked for', () => {
  const finding = (i: number) => ({ ruleId: 'x/y', severity: 'high' as const, file: `f${i}.ts`, line: 1, message: 'm'.repeat(120), fix: 'f'.repeat(80) });
  const r = { root: '', filesScanned: 1, findings: Array.from({ length: 100 }, (_, i) => finding(i)), suppressed: 0, tooLarge: [], unread: [], failedRules: [], durationMs: 1 };
  const shown = (max?: number) => formatReport(r, max).match(/^- \[/gm)!.length;
  assert.equal(shown(100), 100);
  assert.equal(shown(5), 5);
  assert.ok(shown() < 25, 'the default stays compact');
});

test('an audit with a crashed rule does not pass', async () => {
  const crash = { id: 'x/crash', severity: 'high' as const, description: '', run() { throw new Error('boom'); } };
  const fine = { ...crash, id: 'x/fine', run: () => [] };
  const dir = stage('clean', '.env\n');
  const text = formatReport(await runAudit(dir, { rules: [crash, fine] }));
  assert.match(text, /^safeship audit: REVIEW$/m);
  assert.match(text, /^Not checked, because the rule crashed: x\/crash$/m);
  assert.match(formatReport(await runAudit(dir, { rules: [fine] })), /^safeship audit: PASS$/m);
});

test('the report names files that could not be parsed', async () => {
  const text = formatReport(await audit({ 'broken.ts': 'export async function POST( { ### broken', 'fine.ts': 'export const a = 1;\n' }));
  assert.match(text, /^safeship audit: REVIEW$/m);
  assert.match(text, /^Not fully checked, could not be read or parsed: broken\.ts$/m);
  assert.match(formatReport(await audit({ 'fine.ts': 'export const a = 1;\n' })), /^safeship audit: PASS$/m);
});

test('the new Supabase secret keys are found, and publishable ones are fine', async () => {
  const key = (kind: string) => 'sb' + `_${kind}_` + SECRET.slice(0, 22) + '_a1B2c3D4';
  const r = await audit({ 'a.ts': `createClient(url, "${key('secret')}");\ncreateClient(url, "${key('publishable')}");\n` });
  assert.deepEqual(found(r, 'secrets/hardcoded-key'), ['a.ts:1']);
});

test('npm, SendGrid, Hugging Face and webhook keys are found', async () => {
  const of = (length: number) => SECRET.repeat(3).slice(0, length);
  const keys = ['npm' + '_' + of(36), 'SG' + '.' + of(22) + '.' + of(43), 'hf' + '_' + of(34), 'whsec' + '_' + of(32)];
  const names = ['npm_config_registry', 'SG.short.name', 'hf_hub_download', 'whsec_test'];
  const lines = (list: string[]) => list.map(x => `use("${x}");\n`).join('');
  const r = await audit({ 'a.ts': lines(keys), 'b.ts': lines(names) });
  assert.deepEqual(found(r, 'secrets/hardcoded-key'), ['a.ts:1', 'a.ts:2', 'a.ts:3', 'a.ts:4']);
});

test('provider keys are found in JSON and YAML', async () => {
  const stripe = 'sk' + '_live_' + SECRET, google = 'AI' + 'za' + SECRET + SECRET.slice(0, 11);
  const r = await audit({
    'config/a.json': `{\n  "key": "${stripe}"\n}\n`,
    'b.yml': `env:\n  KEY: ${stripe}\n`,
    'c.json': `{ "apiToken": "${SECRET}" }\n`,
    'package-lock.json': `{ "key": "${stripe}" }\n`,
    'android/google-services.json': `{ "current_key": "${google}" }\n`,
    'd.json': `{ "current_key": "${google}" }\n`,
  });
  assert.deepEqual(found(r, 'secrets/hardcoded-key').sort(), ['b.yml:2', 'config/a.json:2', 'd.json:1']);
});

test('secrets are found in Vue, Svelte and Astro components', async () => {
  const r = await audit({
    'a.vue': `<template><p>Don't</p></template>\n<script setup>\nconst apiSecret = "${SECRET}";\n</script>\n`,
    'b.svelte': '<script>\n  const key = import.meta.env.VITE_STRIPE_SECRET;\n</script>\n',
    'c.astro': `---\n// const apiSecret = "${SECRET}";\nconst title = "Hello";\n---\n<h1>{title}</h1>\n`,
  });
  assert.deepEqual(r.findings.map(f => `${f.ruleId} ${f.file}:${f.line}`), ['secrets/public-env-secret b.svelte:2', 'secrets/hardcoded-key a.vue:3']);
  assert.deepEqual(r.unread, []);
});

test('os.system is recognized under imported names', async () => {
  const r = await audit({
    'a.py': 'from os import path, system, popen as p\nsystem(cmd)\np(cmd)\nmodel.system(cmd)\n',
    'b.py': 'import os as o\no.system(cmd)\n',
    'c.py': 'def system(cmd):\n    pass\nsystem(cmd)\n',
  });
  assert.deepEqual(found(r, 'python/shell-injection'), ['a.py:2', 'a.py:3', 'b.py:2']);
});

test('unsafe YAML and pickle loading is found', async () => {
  const r = await audit({
    'a.py': 'import yaml\nyaml.load(data)\nyaml.load(data, Loader=yaml.SafeLoader)\nyaml.safe_load(data)\nyaml.load(data, Loader=yaml.Loader)\n',
    'b.py': 'from pickle import loads\nloads(body)\njson.loads(body)\n',
    'c.py': 'json.load(file)\nmodel.load(path)\n',
  });
  assert.deepEqual(found(r, 'python/unsafe-deserialization'), ['a.py:2', 'a.py:5', 'b.py:2']);
  assert.equal(r.findings.find(f => f.file === 'b.py')?.severity, 'medium');
});

test('SQL with pasted values is found, and parameters are fine', async () => {
  const lines = [
    'cur.execute(f"select * from users where id = {uid}")',
    'cur.execute("select * from users where id = %s" % uid)',
    'cur.execute("delete from users where id = " + uid)',
    'await session.execute(text(f"""\n  update users set name = \'{name}\'"""))',
    'cur.execute("select {} from users".format(column))',
  ];
  const fine = [
    'cur.execute("select * from users where id = %s", (uid,))',
    'cur.execute(f"select * from users where id in ({placeholders})", ids)',
    'cur.execute("select 1")',
    'cur.execute(query)',
    'job.execute(f"run {name}")',
  ];
  const r = await audit({ 'a.py': lines.join('\n') + '\n', 'b.py': fine.join('\n') + '\n' });
  assert.deepEqual(found(r, 'python/sql-injection'), ['a.py:1', 'a.py:2', 'a.py:3', 'a.py:4', 'a.py:6']);
});

test('requests without a certificate check are found', async () => {
  const r = await audit({ 'a.py': [
    'requests.get(url, verify=False)',
    'httpx.AsyncClient(timeout=5, verify=False)',
    'session.verify = False',
    'requests.get(url, verify="ca.pem")',
    'def check(token, verify=False): pass',
  ].join('\n') });
  assert.deepEqual(found(r, 'python/tls-verify-off'), ['a.py:1', 'a.py:2', 'a.py:3']);
});

test('eval and new Function are found in JavaScript', async () => {
  const r = await audit({ 'a.ts': [
    'eval(body.code);',
    'new Function("a", source);',
    'eval("1 + 1");',
    'new Function("return this");',
    'model.eval(input);',
  ].join('\n'), 'b.ts': 'function eval2(x) {}\neval2(input);\n' });
  assert.deepEqual(found(r, 'javascript/eval'), ['a.ts:1', 'a.ts:2']);
});

test('shell commands with pasted values are found in JavaScript', async () => {
  const r = await audit({
    'a.ts': 'import { exec, execSync as run, execFile } from "node:child_process";\nexec(`ls ${dir}`);\nrun("ls " + dir);\nrun("ls " + "-l");\nexec("ls");\nexecFile("ls", [`${dir}`]);\n',
    'b.js': 'const cp = require("child_process");\nconst { exec } = require("child_process");\ncp.exec(`ls ${dir}`);\nexec("ls " + dir + " -l");\n',
    'c.ts': 'import { exec } from "child_process";\nimport { promisify } from "util";\nconst run = promisify(exec);\nawait run(`ls ${dir}`);\n',
    'd.ts': 'pattern.exec(`${text}`);\ndb.exec(`select ${x}`);\nexec(`ls ${dir}`);\n',
  });
  assert.deepEqual(found(r, 'javascript/shell-injection'), ['a.ts:2', 'a.ts:3', 'b.js:3', 'b.js:4', 'c.ts:4']);
});

test('innerHTML with changing HTML is found', async () => {
  const r = await audit({ 'a.ts': [
    'const icon = "<svg></svg>";',
    'el.innerHTML = location.hash;',
    'el.innerHTML += `<b>${name}</b>`;',
    'el.insertAdjacentHTML("beforeend", html);',
    'el.innerHTML = "";',
    'el.innerHTML = icon;',
    'el.innerHTML = DOMPurify.sanitize(html);',
    'el.textContent = name;',
    'const old = el.innerHTML;',
  ].join('\n') });
  assert.deepEqual(found(r, 'javascript/inner-html'), ['a.ts:2', 'a.ts:3', 'a.ts:4']);
});

test('pages/api handlers that write without a check are found', async () => {
  const write = 'await prisma.user.delete({ where: { id: req.query.id } });';
  const r = await audit({
    'pages/api/a.ts': `export default async function handler(req, res) {\n  ${write}\n}\n`,
    'src/pages/api/b.js': 'const handler = async (req, res) => { await supabase.from("x").insert(req.body); };\nexport default handler;\n',
    'pages/api/c.ts': `export default async function handler(req, res) {\n  const session = await getServerSession(req, res);\n  ${write}\n}\n`,
    'pages/api/d.ts': 'export default async function handler(req, res) { res.json(await prisma.user.findMany()); }\n',
    'pages/api/e.ts': `export default withAuth(async (req, res) => { ${write} });\n`,
    'pages/api/f.ts': 'export default function handler(req, res) { res.json(createHash("sha1").update(req.body).digest()); }\n',
    'lib/api/g.ts': `export default async function handler(req, res) { ${write} }\n`,
  });
  assert.deepEqual(found(r, 'nextjs/unauthenticated-route'), ['pages/api/a.ts:1', 'src/pages/api/b.js:2']);
});

test('security definer functions need a fixed search_path', async () => {
  const make = (more: string) => `create or replace function f(a int) returns void language sql ${more} as $$ select 1; select 2; $$;\n`;
  const definer = async (files: Record<string, string>) => found(await audit(files), 'supabase/definer-search-path');
  assert.deepEqual(await definer({ 'a.sql': 'select 1;\n' + make('security definer') }), ['a.sql:2']);
  assert.deepEqual(await definer({ 'a.sql': make("security definer set search_path = ''") }), []);
  assert.deepEqual(await definer({ 'a.sql': make('security invoker') }), []);
  assert.deepEqual(await definer({ 'a.sql': 'create function g() returns void language sql as $$ select 1; $$ security definer;\n' }), ['a.sql:1']);
  assert.deepEqual(await definer({ '1.sql': make('security definer'), '2.sql': "alter function public.f(int) set search_path = '';\n" }), []);
  assert.deepEqual(await definer({ '1.sql': make('security definer'), '2.sql': make("security definer set search_path = ''") }), []);
  assert.deepEqual(await definer({ '1.sql': make("security definer set search_path = ''"), '2.sql': make('security definer') }), ['2.sql:1']);
});

test('public views need security_invoker', async () => {
  const views = async (files: Record<string, string>) => found(await audit(files), 'supabase/view-bypasses-rls');
  assert.deepEqual(await views({ 'a.sql': 'create view v as select * from users;\n' }), ['a.sql:1']);
  assert.deepEqual(await views({ 'a.sql': 'create or replace view public.v with (security_invoker = true) as select 1;\n' }), []);
  assert.deepEqual(await views({ 'a.sql': 'create view v with (security_invoker=on, security_barrier) as select 1;\n' }), []);
  assert.deepEqual(await views({ 'a.sql': 'create view v with (security_invoker = false) as select 1;\n' }), ['a.sql:1']);
  assert.deepEqual(await views({ 'a.sql': 'create view private.v as select 1;\ncreate temp view t as select 1;\n' }), []);
  assert.deepEqual(await views({ '1.sql': 'create view v as select 1;\n', '2.sql': 'alter view v set (security_invoker = true);\n' }), []);
  assert.deepEqual(await views({ '1.sql': 'create view v as select 1;\n', '2.sql': 'alter view v set (security_invoker = false);\n' }), ['1.sql:1']);
  assert.deepEqual(await views({ '1.sql': 'create view v as select 1;\n', '2.sql': 'drop view if exists v;\n' }), []);
});

test('the server tells the version of the package', () => {
  const root = join(import.meta.dirname, '..');
  const params = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } };
  const input = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params }) + '\n';
  const out = execFileSync(process.execPath, [join(root, 'dist/index.js')], { input, encoding: 'utf8', timeout: 10_000, stdio: ['pipe', 'pipe', 'ignore'] });
  const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.equal(JSON.parse(out.split('\n')[0]!).result.serverInfo.version, version);
});
