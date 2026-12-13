#!/usr/bin/env node
// @Git-Checker: deterministic branch / remote / co-author gate. Exit 1 = veto.
// Usage: node scripts/git-check.mjs [--pre] [--push <branch>]
// main policy: before tag v1.0.0, exactly one empty-tree commit (keeps main the GitHub default while empty);
// after it, main only advances through PR merge commits. Direct commits/pushes to main are always vetoed.
import { execFileSync } from 'node:child_process';

const REMOTE = 'https://github.com/Shiroe28/safeship-mcp.git';
const TRAILER = 'Co-authored-by: Sam Richmond Go <148359120+sdca-sam-richmond-go@users.noreply.github.com>';
const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
const pushAllowed = b => b === 'dev' || b === 'staging' || /^feat\/[a-z0-9-]+$/.test(b);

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

const remoteMain = git('ls-remote', '--heads', 'origin', 'main');
const remoteMainSha = remoteMain.ok ? remoteMain.out.split(/\s/)[0] : '';
const released = git('ls-remote', '--tags', 'origin', 'refs/tags/v1.0.0').out !== '';
if (!released) {
  // Pre-release: main is exactly one empty-tree commit, locally and on GitHub.
  const mainCount = git('rev-list', '--count', 'refs/heads/main');
  const mainTree = git('rev-parse', 'refs/heads/main^{tree}');
  check('local main is a single empty commit', mainCount.out === '1' && mainTree.out === EMPTY_TREE, `${mainCount.out} commit(s)`);
  check('remote main matches the empty main commit', remoteMainSha !== '' && remoteMainSha === git('rev-parse', 'refs/heads/main').out, remoteMainSha.slice(0, 12));
} else {
  // Post-release: main only advances through PR merge commits that carry the trailer.
  git('fetch', '--quiet', 'origin', 'main');
  const parents = git('rev-list', '--parents', '-n', '1', 'FETCH_HEAD').out.split(' ').length - 1;
  check('origin/main head is a PR merge commit', parents >= 2, `${parents} parent(s)`);
  check('origin/main head has co-author trailer', git('log', '-1', '--pretty=%B', 'FETCH_HEAD').out.includes(TRAILER));
}
const defBranch = git('ls-remote', '--symref', 'origin', 'HEAD');
check('GitHub default branch is main', /ref: refs\/heads\/main\s+HEAD/.test(defBranch.out));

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
  check(`push target "${pushBranch}" is dev, staging or feat/*`, pushAllowed(pushBranch));
  check('push target matches current branch', pushBranch === branch, `${pushBranch} vs ${branch}`);
}

if (failures.length) { console.error(`\nGIT-CHECKER VETO: ${failures.length} check(s) failed.`); process.exit(1); }
console.error('\nGIT-CHECKER: approved.');
