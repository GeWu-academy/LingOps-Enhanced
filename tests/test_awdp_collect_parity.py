import base64
import importlib.util
import io
from pathlib import Path
import unittest
import zipfile

MODULE = Path(__file__).resolve().parents[1] / 'ext' / 'lp_scan_server.py'
spec = importlib.util.spec_from_file_location('lp_scan_server', MODULE)
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)

SAMPLE = {
    'web/index.php': '<?php echo 1;',
    'web/logo.png': 'not really a png',
    'web/app.js': 'var a = 1',
    'web/note': 'no extension',
    'node_modules/lib/x.js': 'var b = 2',
}


def collect_files(paths):
    files = [{'path': path, 'text': text} for path, text in paths.items()]
    return scan._awdp_collect({'files': files})


def collect_zip(paths):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for path, text in paths.items():
            zf.writestr(path, text)
    payload = base64.b64encode(buf.getvalue()).decode()
    return scan._awdp_collect({'zip': payload})


class CollectParityTests(unittest.TestCase):
    def test_both_channels_scan_the_same_files(self):
        by_files, skipped_files = collect_files(SAMPLE)
        by_zip, skipped_zip = collect_zip(SAMPLE)
        self.assertEqual([rel for rel, _ in by_files], [rel for rel, _ in by_zip])
        self.assertEqual([rel for rel, _ in by_files], ['web/index.php', 'web/app.js'])
        self.assertEqual(skipped_files, skipped_zip)

    def test_non_source_extension_is_skipped(self):
        out, skipped = collect_files({'web/logo.png': 'data', 'web/style.css': 'a{}'})
        self.assertEqual(out, [])
        self.assertEqual(skipped, 2)

    def test_malformed_items_are_counted_as_skipped(self):
        payload = {'files': [None, 'x', {'path': 'a.php'}, {'path': 'a.php', 'text': 1}]}
        out, skipped = scan._awdp_collect(payload)
        self.assertEqual(out, [])
        self.assertEqual(skipped, 4)

    def test_duplicate_paths_are_deduped(self):
        out, skipped = collect_files({'a.php': 'one'})
        self.assertEqual([rel for rel, _ in out], ['a.php'])
        self.assertEqual(skipped, 0)
        again, skipped_again = scan._awdp_collect(
            {'files': [{'path': 'a.php', 'text': 'one'}, {'path': 'a.php', 'text': 'two'}]})
        self.assertEqual([data for _, data in again], [b'one'])
        self.assertEqual(skipped_again, 1)


if __name__ == '__main__':
    unittest.main()
