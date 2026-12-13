#!/usr/bin/env node
// @QA-Checker: stdio integrity, build, binary, MCP smoke test, fixture tests. Exit 1 = fail.
import { execSync, spawn } from 'node:child_process';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const failures = [];
const check = (name, ok, detail = '') => {
  console.error(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
  if (!ok) failures.push(name);
};
const walk = d => readdirSync(d).flatMap(f => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : [p]; });

// 1. MCP stdio integrity: stdout is reserved for JSON-RPC.
const offenders = walk('src').filter(f => /\.[cm]?[jt]sx?$/.test(f))
  .flatMap(f => readFileSync(f, 'utf8').split('\n').map((l, i) => [f, i + 1, l]))
  .filter(([, , l]) => /console\.(log|info|debug)\s*\(|process\.stdout\.write/.test(l))
  .map(([f, n]) => `${f}:${n}`);
check('no console.log/info/debug or stdout writes in src/', offenders.length === 0, offenders.join(', '));

// 2. Build.
let built = true;
try { execSync('npm run build', { stdio: ['ignore', 'ignore', 'inherit'] }); } catch { built = false; }
check('npm run build', built);

// 3. Binary.
const bin = 'dist/index.js';
check('dist/index.js has node shebang', existsSync(bin) && readFileSync(bin, 'utf8').startsWith('#!/usr/bin/env node'));

// 4. MCP smoke test over stdio: initialize + tools/list + prompts/list, every stdout line must be JSON.
const smoke = await new Promise(resolve => {
  const child = spawn(process.execPath, [bin], { stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '', err = '';
  const timer = setTimeout(() => { child.kill(); resolve({ out, err, timeout: true }); }, 10000);
  child.stdout.on('data', d => {
    out += d;
    const lines = out.split('\n').filter(Boolean);
    if (lines.length >= 4) { clearTimeout(timer); child.stdin.end(); child.kill(); resolve({ out, err }); }
  });
  child.stderr.on('data', d => { err += d; });
  child.on('exit', () => { clearTimeout(timer); resolve({ out, err }); });
  const send = m => child.stdin.write(JSON.stringify(m) + '\n');
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'qa', version: '0' } } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  send({ jsonrpc: '2.0', id: 3, method: 'prompts/list' });
  send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'audit_project', arguments: { path: join(process.cwd(), 'tests', 'fixtures', 'vulnerable') } } });
});
let msgs = [];
try { msgs = smoke.out.split('\n').filter(Boolean).map(l => JSON.parse(l)); } catch { msgs = null; }
check('stdout is pure JSON-RPC', msgs !== null, smoke.timeout ? 'timeout' : '');
const tools = msgs?.find(m => m.id === 2)?.result?.tools?.map(t => t.name) ?? [];
check('server lists audit_project tool', tools.includes('audit_project'), tools.join(','));
const prompts = msgs?.find(m => m.id === 3)?.result?.prompts?.map(p => p.name) ?? [];
check('server lists prompts', prompts.length > 0, prompts.join(','));
const callText = msgs?.find(m => m.id === 4)?.result?.content?.[0]?.text ?? '';
check('tools/call audit_project returns a BLOCK DEPLOY report on the vulnerable fixture', /BLOCK DEPLOY/.test(callText), callText.split('\n')[1] ?? 'no response');

// 5. Fixture tests.
if (existsSync('tests/run-tests.ts')) {
  let ok = true;
  try { execSync('node --test tests/run-tests.ts', { stdio: ['ignore', 'pipe', 'inherit'] }); } catch (e) { ok = false; console.error(String(e.stdout)); }
  check('fixture + false-positive tests', ok);
} else {
  console.error('SKIP  fixture tests (tests/run-tests.ts not present yet)');
}

if (failures.length) { console.error(`\nQA-CHECKER FAIL: ${failures.length} check(s) failed.`); process.exit(1); }
console.error('\nQA-CHECKER: approved.');
