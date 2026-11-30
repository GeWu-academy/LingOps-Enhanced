const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const ENGINE = path.join(ROOT, 'frontend', 'dist', 'assets_v2', 'lp-ext', 'awdpplus.js');
const SHIM = path.join(ROOT, 'tests', 'awdp-corpus', 'shim.js');

function analyze(t, filename, source) {
  const script = `
    const fs = require('node:fs');
    const api = require(${JSON.stringify(SHIM)});
    const findings = api.analyzeFile(process.argv[1], fs.readFileSync(0, 'utf8'), { lowConfidence: true });
    process.stdout.write(JSON.stringify(findings));
  `;
  const result = spawnSync(process.execPath, ['-e', script, filename], {
    cwd: ROOT,
    env: { ...process.env, LP_FILE: ENGINE },
    input: source,
    encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.trim().split('\n').at(-1));
}

test('sanitizer after a sink does not hide its arguments', t => {
  const findings = analyze(t, 'sample.php', "<?php $x=$_GET['x']; system($x); escapeshellarg($x);");
  assert.ok(findings.some(finding => finding.cat === 'rce' && finding.sev === 'critical'));
});

test('sanitizer inside sink arguments is still recognized', t => {
  const findings = analyze(t, 'sample.php', "<?php $x=$_GET['x']; system(escapeshellarg($x));");
  assert.ok(!findings.some(finding => finding.cat === 'rce'));
});

test('multiline sink arguments retain their sanitizer', t => {
  const source = "<?php\n$x=$_GET['x'];\nsystem(\n  escapeshellarg($x)\n);\n";
  const findings = analyze(t, 'sample.php', source);
  assert.ok(!findings.some(finding => finding.cat === 'rce'));
});

test('sanitizer on a later line after a multiline sink is excluded', t => {
  const source = "<?php\n$x=$_GET['x'];\nsystem(\n  $x\n);\nescapeshellarg($x);\n";
  const findings = analyze(t, 'sample.php', source);
  assert.ok(findings.some(finding => finding.cat === 'rce' && finding.sev === 'critical'));
});

test('sanitizer reassignment after a sink is excluded', t => {
  const source = "<?php $x=$_GET['x']; system($x); $x=escapeshellarg($x);";
  const findings = analyze(t, 'sample.php', source);
  assert.ok(findings.some(finding => finding.cat === 'rce' && finding.sev === 'critical'));
});

test('nested receiver calls do not close the sink arguments early', t => {
  const source = 'public class C { void run(String cmd) { Runtime.getRuntime().exec(cmd); } }';
  const findings = analyze(t, 'Sample.java', source);
  assert.ok(findings.some(finding => finding.cat === 'rce'));
});

test('a static prepared statement does not inherit taint from a later execute', t => {
  const source = "<?php\n$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n$stmt->execute([$_GET['id']]);\n";
  const findings = analyze(t, 'sample.php', source);
  assert.ok(!findings.some(finding => finding.cat === 'sqli'));
});
