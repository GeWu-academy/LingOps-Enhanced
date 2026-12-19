const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const CLI = path.resolve(__dirname, '../cli/awdp-audit.js');
const ENGINE = `(function () {
  const VERSION = 'test';
  const LANG_LABEL = { php: 'PHP' };
  const SKIP_EXT = {};
  const SKIP_DIR = /\\/node_modules\\//;
  const SOURCES = { php: [] };
  const SINKS = { php: [] };
  const SANITIZERS = { php: [] };
  const PATTERNS = [];
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
  const SEV_LABEL = { critical: '严重', high: '高危', medium: '中危', low: '低危' };
  const CAT_LABEL = {};
  function analyzeText(name) {
    if (name === 'broken.php') throw new Error('fixture analysis failure');
    return [];
  }
  async function readZip() { return []; }
  function decodeText(bytes) { return Buffer.from(bytes).toString('utf8'); }
  function langOf(name) { return extOf(name) === '.php' ? 'php' : null; }
  function extOf(name) {
    const dot = name.lastIndexOf('.');
    return dot >= 0 ? name.slice(dot) : '';
  }
  /* * 8. 与官方引擎对比 */
})();`;

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'awdp-audit-errors-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const engine = path.join(root, 'engine.js');
  fs.writeFileSync(engine, ENGINE);
  return { root, engine };
}

function run(engine, target, preload) {
  const args = [];
  if (preload) args.push('--require', preload);
  args.push(CLI, '--engine', engine, target, '--format', 'json', '--fail-on', 'none', '--quiet');
  return spawnSync(process.execPath, args, { encoding: 'utf8' });
}

test('unreadable nested directories fail the scan instead of reporting clean', t => {
  const { root, engine } = fixture(t);
  const target = path.join(root, 'src');
  fs.mkdirSync(path.join(target, 'blocked'), { recursive: true });
  fs.writeFileSync(path.join(target, 'safe.php'), '<?php echo "safe";\n');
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

  const result = run(engine, target, preload);
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /无法读取目录 .*blocked: fixture traversal failure/);
  assert.equal(result.stdout, '');
});

test('analyzer failures exit with an error even when finding checks are disabled', t => {
  const { root, engine } = fixture(t);
  const target = path.join(root, 'broken.php');
  fs.writeFileSync(target, '<?php echo "broken";\n');

  const result = run(engine, target);
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /分析失败 broken.php: fixture analysis failure/);
  assert.equal(result.stdout, '');
});
