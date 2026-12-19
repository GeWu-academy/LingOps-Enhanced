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
    const findings = api.analyzeFile(process.argv[1], fs.readFileSync(0, 'utf8'), { lowConfidence: false });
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

function hasCriticalRce(findings) {
  return findings.some(finding => finding.cat === 'rce' && finding.sev === 'critical');
}

test('PHP constant reassignment clears earlier taint', t => {
  const findings = analyze(t, 'sample.php', "<?php\n$cmd=$_GET['c'];\n$cmd='ls';\nsystem($cmd);\n");
  assert.ok(!hasCriticalRce(findings));
});

test('JavaScript constant reassignment clears earlier taint', t => {
  const findings = analyze(t, 'sample.js', "let cmd = req.query.cmd;\ncmd = 'ls';\nexec(cmd);\n");
  assert.ok(!hasCriticalRce(findings));
});

test('tainted right-hand side still propagates', t => {
  const findings = analyze(t, 'sample.php', "<?php\n$cmd=$_GET['c'];\n$other=$cmd;\n$cmd='ls';\nsystem($other);\n");
  assert.ok(hasCriticalRce(findings));
});

test('compound assignment does not clear taint', t => {
  const findings = analyze(t, 'sample.php', "<?php\n$cmd=$_GET['c'];\n$cmd .= ' --all';\nsystem($cmd);\n");
  assert.ok(hasCriticalRce(findings));
});

test('conditional assignment does not clear taint', t => {
  const findings = analyze(t, 'sample.php', "<?php\n$cmd=$_GET['c'];\nif ($cmd = 'ls') { system($cmd); }\n");
  assert.ok(hasCriticalRce(findings));
});

test('a later tainted reassignment restores taint', t => {
  const findings = analyze(t, 'sample.php', "<?php\n$cmd=$_GET['c'];\n$cmd='ls';\n$cmd=$_POST['c'];\nsystem($cmd);\n");
  assert.ok(hasCriticalRce(findings));
});

test('a later constant assignment does not hide an earlier sink', t => {
  const findings = analyze(t, 'sample.php', "<?php\n$cmd=$_GET['c'];\nsystem($cmd);\n$cmd='ls';\n");
  assert.ok(hasCriticalRce(findings));
});
