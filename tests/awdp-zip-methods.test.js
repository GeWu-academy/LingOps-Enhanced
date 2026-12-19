const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { deflateRawSync } = require('node:zlib');

const CLI = path.resolve(__dirname, '../cli/awdp-audit.js');

function crc32(data) {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;

  for (const entry of entries) {
    const name = Buffer.from(entry.name);
    const data = entry.method === 8 ? deflateRawSync(entry.data) : entry.data;
    const checksum = crc32(entry.data);

    const local = Buffer.alloc(30 + name.length + data.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(entry.method, 8);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    name.copy(local, 30);
    data.copy(local, 30 + name.length);
    locals.push(local);

    const central = Buffer.alloc(46 + name.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(entry.method, 10);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(entry.data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    name.copy(central, 46);
    centrals.push(central);

    offset += local.length;
  }

  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);

  return Buffer.concat([...locals, directory, end]);
}

function runCli(t, entries) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'awdp-zip-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const zip = path.join(dir, 'sample.zip');
  fs.writeFileSync(zip, makeZip(entries));
  return spawnSync(process.execPath, [CLI, zip, '--format', 'json', '--fail-on', 'none', '--no-color'], {
    encoding: 'utf8'
  });
}

for (const method of [0, 8]) {
  test(`reads ZIP method ${method}`, t => {
    const result = runCli(t, [{
      name: 'payload.php',
      method,
      data: Buffer.from('<?php echo "ok"; ?>')
    }]);
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.files, 1);
    assert.equal(report.summary.total, 0);
  });
}

test('rejects unsupported ZIP methods instead of reporting an empty scan', t => {
  const result = runCli(t, [{
    name: 'payload.php',
    method: 12,
    data: Buffer.from('BZh9unsupported')
  }]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /不支持 ZIP method 12：payload\.php/);
  assert.equal(result.stdout, '');
});
