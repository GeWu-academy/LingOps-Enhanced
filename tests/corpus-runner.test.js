'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const REPO = path.resolve(__dirname, '..');
const CORPUS = path.join(REPO, 'tests', 'awdp-corpus', 'corpus');
const ENGINE = path.join(REPO, 'frontend', 'dist', 'assets_v2', 'lp-ext', 'awdpplus.js');
const SUITES = ['vuln', 'safe', 'regress', 'modern', 'adversarial'];

function fixture(t, suites = SUITES) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'awdp-corpus-runner-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'tests', 'awdp-corpus');
  fs.mkdirSync(path.join(dir, 'corpus'), { recursive: true });
  fs.copyFileSync(path.join(REPO, 'tests', 'awdp-corpus', 'run.js'), path.join(dir, 'run.js'));
  fs.copyFileSync(path.join(REPO, 'tests', 'awdp-corpus', 'shim.js'), path.join(dir, 'shim.js'));
  for (const suite of suites) {
    fs.cpSync(path.join(CORPUS, suite), path.join(dir, 'corpus', suite), { recursive: true });
  }
  return dir;
}

function run(dir) {
  return spawnSync(process.execPath, [path.join(dir, 'run.js')], {
    cwd: REPO,
    encoding: 'utf8',
    env: { ...process.env, LP_FILE: ENGINE }
  });
}

test('accepts the complete corpus', t => {
  const result = run(fixture(t));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /全部通过/);
});

test('rejects a missing suite', t => {
  const result = run(fixture(t, ['vuln']));
  assert.equal(result.status, 3, result.stderr);
  assert.match(result.stderr, /缺少语料目录：.*safe/);
});

test('rejects a missing fixture', t => {
  const dir = fixture(t);
  fs.unlinkSync(path.join(dir, 'corpus', 'safe', 'h01_py_param.py'));
  const result = run(dir);
  assert.equal(result.status, 3, result.stderr);
  assert.match(result.stderr, /安全代码语料数量不完整：期望 27，实际 26/);
});

test('rejects an empty suite', t => {
  const dir = fixture(t);
  const safe = path.join(dir, 'corpus', 'safe');
  for (const name of fs.readdirSync(safe)) fs.rmSync(path.join(safe, name), { recursive: true, force: true });
  const result = run(dir);
  assert.equal(result.status, 3, result.stderr);
  assert.match(result.stderr, /安全代码语料数量不完整：期望 27，实际 0/);
});
