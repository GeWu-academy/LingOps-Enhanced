const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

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
    const checksum = crc32(entry.data);
    const local = Buffer.alloc(30 + name.length + entry.data.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(entry.data.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    name.copy(local, 30);
    entry.data.copy(local, 30 + name.length);
    locals.push(local);

    const central = Buffer.alloc(46 + name.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(entry.data.length, 20);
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

function run(root, target, pattern) {
  const result = spawnSync(process.execPath, [CLI, target, '--exclude', pattern,
    '--format', 'json', '--fail-on', 'none', '--no-color'], { cwd: root, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

test('star glob excludes nested matching files', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'awdp-exclude-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'nested'));
  fs.writeFileSync(path.join(root, 'keep.js'), 'console.log("ok");');
  fs.writeFileSync(path.join(root, 'nested', 'drop.php'), '<?php echo "ok"; ?>');
  const report = run(root, '.', '*.php');
  assert.equal(report.files, 1);
});

test('directory patterns apply consistently to directory ZIP and single-file inputs', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'awdp-exclude-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'generated'));
  fs.writeFileSync(path.join(root, 'generated', 'app.php'), '<?php echo "ok"; ?>');
  fs.writeFileSync(path.join(root, 'keep.php'), '<?php echo "ok"; ?>');
  fs.writeFileSync(path.join(root, 'sample.zip'), makeZip([
    { name: '.\\generated\\app.php', data: Buffer.from('<?php echo "ok"; ?>') },
    { name: 'keep.php', data: Buffer.from('<?php echo "ok"; ?>') }
  ]));

  assert.equal(run(root, '.', 'generated').files, 1);
  assert.equal(run(root, 'sample.zip', 'generated').files, 1);
  assert.equal(run(root, './generated/app.php', 'generated').files, 0);
});
