const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'cli', 'awdp-audit.js');

function runAudit(t, source, args) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'awdp-fail-on-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'sample.php');
  fs.writeFileSync(file, source);
  const result = spawnSync(process.execPath, [CLI, file, '-f', 'json', ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(result.stderr, '');
  return { status: result.status, report: JSON.parse(result.stdout) };
}

test('fail-on evaluates findings hidden by min-sev', t => {
  const { status, report } = runAudit(t, "<?php echo $_GET['x']; ?>", [
    '-s', 'high', '--fail-on', 'medium',
  ]);

  assert.equal(status, 1);
  assert.deepEqual(report.findings, []);
});

test('fail-on evaluates findings hidden by category', t => {
  const { status, report } = runAudit(t, "<?php echo $_GET['x']; system($_GET['c']); ?>", [
    '-c', 'xss', '--fail-on', 'critical',
  ]);

  assert.equal(status, 1);
  assert.ok(report.findings.length > 0);
  assert.ok(report.findings.every(finding => finding.cat === 'xss'));
});

test('fail-on none still disables the gate', t => {
  const { status } = runAudit(t, "<?php system($_GET['c']); ?>", ['--fail-on', 'none']);

  assert.equal(status, 0);
});
