const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const filename = path.join(__dirname, '../frontend/dist/assets_v2/lp-ext/flaghunt.js');

class Element {
  constructor() {
    this.children = [];
    this.style = {};
    this.textContent = '';
    this.value = '';
    this.checked = false;
  }
  appendChild(child) { this.children.push(child); }
  querySelector() { return new Element(); }
  querySelectorAll() { return []; }
  addEventListener() {}
  remove() {}
}

function load() {
  const requests = [];
  const document = {
    readyState: 'loading',
    addEventListener() {},
    getElementById() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    createElement() { return new Element(); },
    body: new Element(),
    head: new Element()
  };
  const context = {
    document,
    location: { pathname: '/flag' },
    localStorage: { getItem() { return 'token'; } },
    navigator: {},
    confirm() { return true; },
    setTimeout() { return 0; },
    setInterval() { return 0; },
    console,
    fetch(url, options) {
      requests.push({ url, options });
      return Promise.resolve({ json() {
        return Promise.resolve({ code: 0, data: { content: 'flag{test}' } });
      } });
    }
  };
  vm.createContext(context);
  vm.runInContext('window = this', context);
  const source = fs.readFileSync(filename, 'utf8').replace(
    'window.__lpFlagHuntOpen = open;',
    'window.__lpFlagHuntOpen = open; window.__test = { ui: ui, addRow: addRow, createTask: createTask, addAllTasks: addAllTasks, directRead: directRead };'
  );
  vm.runInContext(source, context);
  context.__test.ui.rows = new Element();
  context.__test.ui.onlyHits = { checked: false };
  context.__test.ui.sum = new Element();
  context.__test.ui.preview = { style: {}, querySelector() { return new Element(); } };
  return { context, requests };
}

function row(shellId, flagPath, kind = 'file') {
  return { shellId, path: flagPath, kind, content: '', flags: [] };
}

test('identical paths on different shells remain separate results', () => {
  const { context } = load();
  context.__lpFlagHuntState.shellId = 1;
  context.__test.addRow(row(1, '/flag'));
  context.__lpFlagHuntState.shellId = 2;
  context.__test.addRow(row(2, '/flag'));
  context.__test.addRow(row(2, '/flag'));

  assert.equal(context.__lpFlagHuntState.rows.length, 2);
  assert.deepEqual(Array.from(context.__lpFlagHuntState.rows, r => r.shellId), [1, 2]);
});

test('row monitoring uses its captured shell after the selection changes', async () => {
  const { context, requests } = load();
  context.__lpFlagHuntState.shellId = 1;
  const original = row(1, '/flag');
  context.__test.addRow(original);
  context.__lpFlagHuntState.shellId = 2;

  await context.__test.createTask(original, new Element());

  const task = requests.find(r => r.url === '/api/v1/flag/tasks');
  assert.equal(JSON.parse(task.options.body).shell_id, 1);
  assert.equal(JSON.parse(task.options.body).flag_path, '/flag');
});

test('bulk monitoring keeps each row associated with its shell', async () => {
  const { context, requests } = load();
  context.__test.addRow(row(1, '/flag'));
  context.__test.addRow(row(2, '/flag'));
  context.__test.addRow(row(2, '/tmp', 'dir'));
  context.__lpFlagHuntState.shellId = 99;

  context.__test.addAllTasks();
  await new Promise(resolve => setImmediate(resolve));

  const tasks = requests.filter(r => r.url === '/api/v1/flag/tasks').map(r => JSON.parse(r.options.body));
  assert.deepEqual(tasks.map(t => t.shell_id), [1, 2]);
  assert.deepEqual(tasks.map(t => t.flag_path), ['/flag', '/flag']);
});

test('direct reads bind results to the selected shell', async () => {
  const { context } = load();
  const ui = context.__test.ui;
  ui.shell = { value: '2' };
  ui.readPath = { value: '/flag' };
  ui.readBtn = new Element();
  ui.loose = { checked: false };
  context.__lpFlagHuntState.shellId = 1;

  context.__test.directRead();
  await new Promise(resolve => setImmediate(resolve));

  const result = context.__lpFlagHuntState.rows.find(r => r.path === '/flag');
  assert.equal(result.shellId, 2);
});
