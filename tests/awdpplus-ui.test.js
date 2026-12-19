const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const ASSET = path.resolve(__dirname, '../frontend/dist/assets_v2/lp-ext/awdpplus.js');

function loadApi() {
  const context = {
    window: {},
    document: { readyState: 'loading', addEventListener() {} },
    console
  };
  vm.runInNewContext(fs.readFileSync(ASSET, 'utf8'), context, { filename: ASSET });
  return context.window.__lpAwdpPlusApi;
}

test('critical findings sort before lower severities and unknown values', () => {
  const { compareFindings } = loadApi();
  const findings = [
    { sev: 'low', file: 'a.php', line: 1 },
    { sev: 'unexpected', file: 'a.php', line: 2 },
    { sev: 'critical', file: 'z.php', line: 3 },
    { sev: 'toString', file: 'a.php', line: 4 },
    { sev: 'high', file: 'b.php', line: 5 },
    { sev: 'medium', file: 'c.php', line: 6 }
  ];

  findings.sort(compareFindings);
  assert.deepEqual(findings.map(f => f.sev),
                   ['critical', 'high', 'medium', 'low', 'unexpected', 'toString']);
});

test('findings with equal severity retain file and line ordering', () => {
  const { compareFindings } = loadApi();
  const findings = [
    { sev: 'critical', file: 'b.php', line: 1 },
    { sev: 'critical', file: 'a.php', line: 9 },
    { sev: 'critical', file: 'a.php', line: 2 }
  ];

  findings.sort(compareFindings);
  assert.deepEqual(findings.map(f => `${f.file}:${f.line}`),
                   ['a.php:2', 'a.php:9', 'b.php:1']);
});
