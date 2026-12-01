// preload.js 的 fetch 录制回归：Request / URL 作为第一个参数时，方法、URL、请求体都要记对。
// 纯 vm 沙箱 + 假 rawFetch，不发任何真实请求。
//   node --test tests/test_preload_fetch.js
'use strict';
const fs = require('fs');
const path = require('path');
const test = require('node:test');
const assert = require('node:assert');
const vm = require('vm');

const SRC = fs.readFileSync(
  path.resolve(__dirname, '../artex/skills/api-recon/scripts/preload.js'), 'utf8');

function makeWindow() {
  class XHR {
    open() {}
    send() {}
    setRequestHeader() {}
  }
  const win = {
    Location: class {},
    history: { pushState() {}, replaceState() {} },
    Storage: class {},
    XMLHttpRequest: XHR,
    Response,
    Request,
    URL,
    document: { addEventListener() {}, querySelector() { return null; } },
    addEventListener() {},
    setTimeout: (fn) => fn(),
    fetch: async () => new Response('{"response_code":0}',
      { status: 200, headers: { 'Content-Type': 'application/json' } }),
    close() {},
  };
  win.window = win;
  return win;
}

function load() {
  const win = makeWindow();
  vm.runInContext(SRC, vm.createContext(win), { filename: 'preload.js' });
  return win;
}

test('Request 输入的 method 和 body 被正确录制', async () => {
  const win = load();
  await win.fetch(new Request('https://example.test/api/x', { method: 'POST', body: 'a=1' }));
  const entry = win.__API_RECON_DETAIL__.find((e) => e.url.includes('/api/x'));
  assert.ok(entry, '未录制到请求');
  assert.strictEqual(entry.method, 'POST');
  assert.strictEqual(entry.reqBody, 'a=1');
});

test('URL 输入的地址和方法被正确录制', async () => {
  const win = load();
  await win.fetch(new URL('https://example.test/api/y'), { method: 'PUT' });
  const entry = win.__API_RECON_DETAIL__.find((e) => e.url.includes('/api/y'));
  assert.ok(entry, '未录制到请求');
  assert.strictEqual(entry.url, 'https://example.test/api/y');
  assert.strictEqual(entry.method, 'PUT');
});

test('字符串 + init 的既有行为不变', async () => {
  const win = load();
  await win.fetch('https://example.test/api/z', { method: 'POST', body: 'k=v' });
  const entry = win.__API_RECON_DETAIL__.find((e) => e.url.includes('/api/z'));
  assert.ok(entry, '未录制到请求');
  assert.strictEqual(entry.method, 'POST');
  assert.strictEqual(entry.reqBody, 'k=v');
});

test('无 body 的 GET Request 不会抛异常且 body 为 null', async () => {
  const win = load();
  await win.fetch(new Request('https://example.test/api/get'));
  const entry = win.__API_RECON_DETAIL__.find((e) => e.url.includes('/api/get'));
  assert.ok(entry, '未录制到请求');
  assert.strictEqual(entry.method, 'GET');
  assert.strictEqual(entry.reqBody, null);
});
