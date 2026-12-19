'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const REPO = path.resolve(__dirname, '..');
const CLI = path.join(REPO, 'cli', 'awdp-audit.js');
const TARGET = path.join(REPO, 'tests', 'awdp-corpus', 'corpus', 'vuln');

function run(args) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: REPO,
    encoding: 'utf8'
  });
}

const invalidFilters = [
  ['--cat', 'rcee', '--cat 取值无效'],
  ['--cat', 'toString', '--cat 取值无效'],
  ['--cat', '', '--cat 至少需要一个类别'],
  ['--lang', 'pythonx', '--lang 取值无效'],
  ['--lang', 'toString', '--lang 取值无效'],
  ['--lang', '', '--lang 取值无效'],
  ['--min-sev', 'toString', '--min-sev 取值无效'],
  ['--fail-on', 'toString', '--fail-on 取值无效']
];

for (const [flag, value, message] of invalidFilters) {
  test(`rejects invalid ${flag} value ${JSON.stringify(value)}`, () => {
    const result = run([TARGET, flag, value, '-q']);
    assert.equal(result.status, 2, result.stderr);
    assert.ok(result.stderr.includes(message), result.stderr);
  });
}

test('accepts valid category and language filters', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'awdp-audit-cli-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'sample.php');
  fs.writeFileSync(file, "<?php\n$x = $_GET['x'];\nsystem($x);\n");

  const result = run([file, '--cat', 'rce', '--lang', 'php', '--fail-on', 'none', '-f', 'json']);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.ok(report.findings.length > 0);
  assert.ok(report.findings.every(finding => finding.cat === 'rce'));
});
