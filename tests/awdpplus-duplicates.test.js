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

function analyze(api, code) {
  return Array.from(api.analyzeText('sample.php', code, 'php'));
}

test('overlapping static and taint rules produce one finding', () => {
  const api = loadApi();
  const rce = analyze(api, "<?php system($_GET['x']);").filter(f => f.cat === 'rce');
  assert.equal(rce.length, 1);
  assert.equal(rce[0].name, '命令执行函数');
  assert.equal(rce[0].rule, 'awdpplus');
});

test('duplicate suppression preserves sinks on other lines', () => {
  const api = loadApi();
  const rce = analyze(api, "<?php\n$a = $_GET;\nsystem($a);\n$b = $_POST;\nexec($b);")
    .filter(f => f.cat === 'rce');
  assert.equal(rce.length, 2);
  assert.deepEqual(Array.from(rce, f => f.line), [3, 5]);
});

test('non-overlapping static findings remain separate', () => {
  const api = loadApi();
  const findings = analyze(api, "<?php system($_GET['x']); md5($_GET['x']);");
  assert.equal(findings.filter(f => f.cat === 'rce').length, 1);
  assert.equal(findings.filter(f => f.cat === 'crypto').length, 1);
});
