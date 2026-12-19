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

test('distinct sink lines from the same source are all reported', () => {
  const api = loadApi();
  const code = "<?php\n$a = $_GET['x'];\nsystem($a);\nexec($a);\n";
  const findings = api.analyzeText('sample.php', code, 'php')
    .filter(f => f.cat === 'rce' && f.source && f.source.line === 2);

  assert.deepEqual(Array.from(findings, f => f.line), [3, 4]);
  assert.deepEqual(Array.from(findings, f => f.name), ['命令执行函数', '命令执行函数']);
});
