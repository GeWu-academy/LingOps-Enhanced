const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const AUDIT = path.resolve(__dirname, 'awdp-corpus/oracle/mask-audit.js');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mask-audit-errors-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function run(target, preload) {
  const args = [];
  if (preload) args.push('--require', preload);
  args.push(AUDIT, target, '--no-compile', '--json');
  return spawnSync(process.execPath, args, { encoding: 'utf8' });
}

test('missing audit targets exit with a usage error', t => {
  const root = fixture(t);
  const result = run(path.join(root, 'missing'));
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /无法读取路径 .*missing/);
  assert.equal(result.stdout, '');
});

test('unreadable nested directories fail the audit', t => {
  const root = fixture(t);
  const target = path.join(root, 'src');
  fs.mkdirSync(path.join(target, 'blocked'), { recursive: true });
  fs.writeFileSync(path.join(target, 'safe.py'), 'print("safe")\n');
  const preload = path.join(root, 'preload.js');
  fs.writeFileSync(preload, `
const fs = require('node:fs');
const path = require('node:path');
const readdirSync = fs.readdirSync;
fs.readdirSync = function (name, ...args) {
  if (path.basename(String(name)) === 'blocked') {
    const error = new Error('fixture traversal failure');
    error.code = 'EACCES';
    throw error;
  }
  return readdirSync.call(this, name, ...args);
};
`);

  const result = run(target, preload);
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /无法读取目录 .*blocked: fixture traversal failure/);
  assert.equal(result.stdout, '');
});
