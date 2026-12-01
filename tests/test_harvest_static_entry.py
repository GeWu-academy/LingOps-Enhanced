import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

MODULE = (Path(__file__).resolve().parents[1] / 'artex' / 'skills' / 'api-recon'
          / 'scripts' / 'harvest_static.py')


def load_module():
    spec = importlib.util.spec_from_file_location('harvest_static', MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _InlinePool:
    """ThreadPoolExecutor 替身：就地执行，避免测试里起线程。"""

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def map(self, fn, items):
        return [fn(x) for x in items]  # noqa: 走一遍 dl() 的边界处理


class HarvestStaticEntryTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(self.tmp, ignore_errors=True))
        self._argv = sys.argv
        self.addCleanup(setattr, sys, 'argv', self._argv)
        sys.argv = ['harvest_static.py', 'https://target.invalid/', self.tmp]

    def test_entry_fetch_failure_exits_nonzero_without_outputs(self):
        self.mod.fetch = lambda *a, **k: ("", 0)
        with self.assertRaises(SystemExit) as ctx:
            self.mod.main()
        self.assertNotEqual(ctx.exception.code, 0)
        self.assertIn('入口页获取失败', str(ctx.exception.code))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'index.html')))
        for name in ('api_static.txt', 'paths_other.txt', 'routes.txt', 'chunkmap.txt'):
            self.assertFalse(os.path.exists(os.path.join(self.tmp, name)), name)

    def test_entry_http_error_status_is_reported(self):
        self.mod.fetch = lambda *a, **k: ("", 502)
        with self.assertRaises(SystemExit) as ctx:
            self.mod.main()
        self.assertIn('502', str(ctx.exception.code))

    def test_successful_entry_still_harvests(self):
        html = ('<html><body><script src="/static/app.js"></script>'
                '<a href="/assets/x.js"></a></body></html>')

        def fake_fetch(url, binary=False):
            if binary:
                return b'fetch("/api/users")', 200
            return (html, 200) if url.rstrip('/') == 'https://target.invalid' else ("", 0)

        self.mod.fetch = fake_fetch
        self.mod.ThreadPoolExecutor = _InlinePool
        self.mod.main()
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, 'index.html')))
        with open(os.path.join(self.tmp, 'api_static.txt'), encoding='utf-8') as f:
            self.assertIn('/api/users', f.read())


if __name__ == '__main__':
    unittest.main()
