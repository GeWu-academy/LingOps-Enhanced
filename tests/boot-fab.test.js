'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = path.join(__dirname, '..', 'frontend', 'dist', 'assets_v2', 'lp-ext', 'boot.js');
const PANEL = '/assets_v2/lp-ext/panel.html';

function findTag(node, tag) {
  for (const child of node.children || []) {
    if (child.tagName && child.tagName.toLowerCase() === tag) return child;
    const hit = findTag(child, tag);
    if (hit) return hit;
  }
  return null;
}

function findId(node, id) {
  if (node.id === id) return node;
  for (const child of node.children || []) {
    const hit = findId(child, id);
    if (hit) return hit;
  }
  return null;
}

function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(),
    style: {},
    children: [],
    attrs: {},
    textContent: '',
    src: '',
    classList: { remove() {}, add() {}, contains() { return false; } },
    appendChild(child) {
      el.children.push(child);
      child.parentNode = el;
      return child;
    },
    insertBefore(child, ref) {
      const at = ref ? el.children.indexOf(ref) : -1;
      el.children.splice(at < 0 ? el.children.length : at, 0, child);
      child.parentNode = el;
      return child;
    },
    setAttribute(name, value) { el.attrs[name] = String(value); },
    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(el.attrs, name) ? el.attrs[name] : null;
    },
    addEventListener() {},
    querySelector(sel) { return findTag(el, sel.toLowerCase()); },
    querySelectorAll() { return []; },
  };
  return el;
}

function makeDocument() {
  const doc = {
    readyState: 'complete',
    head: makeElement('head'),
    body: makeElement('body'),
    createElement: (tag) => makeElement(tag),
    getElementById: (id) => findId(doc.body, id) || findId(doc.head, id),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
  };
  return doc;
}

function loadBoot() {
  const document = makeDocument();
  const sandbox = {
    document,
    location: { pathname: '/', hash: '', replace() {} },
    MutationObserver: class { observe() {} },
    setInterval: () => 0,
    setTimeout: () => 0,
    clearTimeout: () => {},
    requestAnimationFrame: () => 0,
    console: { warn() {}, log() {} },
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(SRC, 'utf8'), sandbox);
  return sandbox;
}

test('点击悬浮按钮不会把 click 事件拼进 iframe 的 hash', () => {
  const window = loadBoot();
  const fab = window.document.getElementById('lp-ext-fab');
  assert.ok(fab, '悬浮按钮应已注入');

  fab.onclick({ type: 'click', target: fab });

  const overlay = window.document.getElementById('lp-ext-overlay');
  assert.ok(overlay, '面板遮罩应已创建');
  const frame = findTag(overlay, 'iframe');
  assert.equal(frame.src, PANEL);
});

test('重新打开面板不会把已选标签页重置掉', () => {
  const window = loadBoot();
  window.__lpOpenScan('discover');

  const overlay = window.document.getElementById('lp-ext-overlay');
  const frame = findTag(overlay, 'iframe');
  assert.equal(frame.src, PANEL + '#discover');

  overlay.style.display = 'none';
  const fab = window.document.getElementById('lp-ext-fab');
  fab.onclick({ type: 'click', target: fab });

  assert.equal(frame.src, PANEL + '#discover');
});
