const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../frontend/dist/assets_v2/lp-ext/fsfix.js'), 'utf8');

function load(fetchImpl = () => {}) {
  class XMLHttpRequest {
    constructor() { this._responseText = ''; }
    open(method, url) { this.url = url; }
    send() {}
  }
  Object.defineProperty(XMLHttpRequest.prototype, 'responseText', {
    configurable: true,
    get() { return this._responseText; }
  });

  const context = {
    XMLHttpRequest,
    Response,
    document: { addEventListener() {}, body: { appendChild() {} }, head: { appendChild() {} } },
    localStorage: { getItem() { return null; } },
    sessionStorage: { getItem() { return null; }, setItem() {} },
    setTimeout() { return 0; },
    fetch: fetchImpl,
    console
  };
  vm.createContext(context);
  vm.runInContext('window = this', context);
  vm.runInContext(source, context);
  return context;
}

function listing(name) {
  return JSON.stringify({ code: 0, message: 'ok', data: [{ name, path: '/tmp/' + name, isDir: false, size: 1 }] });
}

function respond(xhr, name) {
  xhr._responseText = listing(name);
  return JSON.parse(xhr.responseText);
}

test('out-of-order XHR responses use their own directory', () => {
  const context = load();
  const first = new context.XMLHttpRequest();
  const second = new context.XMLHttpRequest();
  first.open('GET', '/api/v1/shells/1/ws/files?path=%2Ftmp%2Fone');
  first.send();
  second.open('GET', '/api/v1/shells/2/ws/files?path=C%3A%5Cweb');
  second.send();

  assert.equal(respond(second, 'second').data[0].path, 'C:');
  assert.equal(respond(first, 'first').data[0].path, '/tmp');
});

test('XHR response augmentation leaves unrelated JSON and global JSON.parse alone', () => {
  const context = load();
  const originalParse = vm.runInContext('JSON.parse', context);
  const request = new context.XMLHttpRequest();
  request.open('GET', '/api/v1/shells/1/ws/files?path=%2Ftmp%2Fone');
  request.send();
  assert.equal(vm.runInContext('JSON.parse', context), originalParse);

  request._responseText = listing('first');
  const patched = JSON.parse(request.responseText);
  assert.equal(patched.message, 'ok');
  assert.equal(patched.data.length, 2);
  assert.equal(patched.data[0].path, '/tmp');
  assert.equal(patched.data[1].name, 'first');

  request.open('GET', '/api/v1/other');
  request.send();
  request._responseText = listing('other');
  assert.equal(request.responseText, listing('other'));
});

test('virtual roots are rewritten and receive the parent entry', () => {
  const context = load();
  const request = new context.XMLHttpRequest();
  request.open('GET', '/api/v1/shells/1/ws/files?path=%2F');
  request.send();
  assert.equal(request.url, '/api/v1/shells/1/ws/files?path=.');
  assert.equal(respond(request, 'first').data[0].path, '..');
});

test('out-of-order fetch responses use their own directory', async () => {
  const pending = [];
  const context = load(url => new Promise(resolve => pending.push({ url, resolve })));

  const first = context.fetch('/api/v1/shells/1/ws/files?path=%2Ftmp%2Fone');
  const second = context.fetch('/api/v1/shells/2/ws/files?path=C%3A%5Cweb');
  pending[1].resolve(new Response(listing('second'), { status: 200 }));
  pending[0].resolve(new Response(listing('first'), { status: 200 }));

  assert.equal((await (await second).json()).data[0].path, 'C:');
  assert.equal((await (await first).json()).data[0].path, '/tmp');
});
