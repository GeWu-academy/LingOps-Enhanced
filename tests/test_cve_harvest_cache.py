import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('cve_harvest', TOOLS / 'cve_harvest.py')
cve_harvest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cve_harvest)

PAYLOAD = {'vulnerabilities': [], 'totalResults': 7, 'padded': 'x' * 200}


class _FakeResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode('utf-8')

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class CveCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = self.tmp.name
        self.saved_cache = cve_harvest.CACHE
        cve_harvest.CACHE = self.cache
        self.addCleanup(setattr, cve_harvest, 'CACHE', self.saved_cache)
        self.calls = 0
        saved_open = cve_harvest.urllib.request.urlopen

        def fake_urlopen(req, timeout=0):
            self.calls += 1
            return _FakeResponse(PAYLOAD)

        cve_harvest.urllib.request.urlopen = fake_urlopen
        self.addCleanup(setattr, cve_harvest.urllib.request, 'urlopen', saved_open)

    def cache_path(self, keyword='wordpress'):
        tag = cve_harvest.re.sub(r'[^a-z0-9]+', '-', keyword.lower()).strip('-')
        return os.path.join(self.cache, '%s-0-300.json' % tag)

    def test_corrupt_cache_is_refetched(self):
        path = self.cache_path()
        with open(path, 'w', encoding='utf-8') as f:
            f.write('{"vulnerabilities": [' + ' ' * 200)  # 中断写出的半截 JSON
        data = cve_harvest.fetch('wordpress', 0, 300, retries=1)
        self.assertEqual(data['totalResults'], 7)
        self.assertEqual(self.calls, 1)
        with open(path, encoding='utf-8') as f:
            self.assertEqual(json.load(f)['totalResults'], 7)

    def test_valid_cache_is_reused_without_network(self):
        path = self.cache_path()
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(PAYLOAD, f)
        self.assertEqual(cve_harvest.fetch('wordpress', 0, 300)['totalResults'], 7)
        self.assertEqual(self.calls, 0)

    def test_cache_write_leaves_no_partial_file(self):
        cve_harvest.fetch('wordpress', 0, 300, retries=1)
        leftovers = [n for n in os.listdir(self.cache) if n.endswith('.tmp')]
        self.assertEqual(leftovers, [])


if __name__ == '__main__':
    unittest.main()
