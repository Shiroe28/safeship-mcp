#!/usr/bin/env node
// @Git-Checker: deterministic branch / remote / co-author gate. Exit 1 = veto.
// Usage: node scripts/git-check.mjs [--pre] [--push <branch>]
import { execFileSync } from 'node:child_process';

const REMOTE = 'https://github.com/Shiroe28/safeship-mcp.git';
const TRAILER = 'Co-authored-by: Sam Richmond Go <148359120+sdca-sam-richmond-go@users.noreply.github.com>';
const ALLOWED_PUSH = new Set(['dev', 'staging']);

const args = process.argv.slice(2);
const pre = args.includes('--pre');
const pushIdx = args.indexOf('--push');
const pushBranch = pushIdx >= 0 ? args[pushIdx + 1] : null;

const git = (...a) => {
  try { return { ok: true, out: execFileSync('git', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim() }; }
  catch (e) { return { ok: false, out: String(e.stderr ?? e.message).trim() }; }
};

const failures = [];
const check = (name, ok, detail = '') => {
  console.error(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
  if (!ok) failures.push(name);
};

const remote = git('remote', 'get-url', 'origin');
check('origin remote', remote.ok && remote.out === REMOTE, remote.out);

const branch = git('branch', '--show-current').out;
check('current branch is not main', branch !== 'main' && branch !== '', branch);

check('local main has zero commits', !git('rev-parse', '--verify', '--quiet', 'refs/heads/main').ok);
const remoteMain = git('ls-remote', '--heads', 'origin', 'main');
check('remote main has zero commits', remoteMain.ok && remoteMain.out === '', remoteMain.ok ? 'empty' : remoteMain.out);

if (!pre) {
  const msg = git('log', '-1', '--pretty=%B');
  check('HEAD commit has co-author trailer', msg.ok && msg.out.includes(TRAILER));
  // Every commit reachable from HEAD must carry the trailer.
  const all = git('log', '--pretty=%H%x00%B%x01');
  const missing = all.ok ? all.out.split('\x01').map(s => s.trim()).filter(Boolean)
    .filter(s => !s.includes(TRAILER)).map(s => s.slice(0, 8)) : ['<git log failed>'];
  check('all commits on branch have trailer', missing.length === 0, missing.join(', '));
  const tracked = git('ls-files').out.split('\n');
  const bad = tracked.filter(f => /^(node_modules|dist|dist-tests)\//.test(f) || /(^|\/)\.env(\..+)?$/.test(f) && !f.startsWith('tests/fixtures/') && !/\.env\.(example|sample|template)$/.test(f) || /\.log$/.test(f));
  check('no forbidden files tracked', bad.length === 0, bad.slice(0, 5).join(', '));
}

if (pushBranch !== null) {
  check(`push target "${pushBranch}" is dev or staging`, ALLOWED_PUSH.has(pushBranch));
  check('push target matches current branch', pushBranch === branch, `${pushBranch} vs ${branch}`);
}

if (failures.length) { console.error(`\nGIT-CHECKER VETO: ${failures.length} check(s) failed.`); process.exit(1); }
console.error('\nGIT-CHECKER: approved.');
