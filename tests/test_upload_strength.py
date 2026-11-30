import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('lp_scan_server', ROOT / 'ext' / 'lp_scan_server.py')
scan_server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan_server)


class UploadStrengthTests(unittest.TestCase):
    def probe_count(self, strength):
        seen = []
        candidates = {'http://example.test' + path for path in scan_server.UPLOAD_PATHS}

        def fake_fetch(url, **kwargs):
            seen.append(url)
            return scan_server.FetchResult(status=404, headers={}, body=b'', url=url, error=None)

        with patch.object(scan_server, 'fetch', side_effect=fake_fetch):
            scan_server.detect_upload(
                'http://example.test',
                {'url': 'http://example.test/', 'text': ''},
                {'strength': strength},
                lambda *args: None,
            )
        return sum(url in candidates for url in seen)

    def test_quick_and_fast_use_the_small_path_set(self):
        quick = self.probe_count('quick')
        fast = self.probe_count('fast')

        self.assertEqual(quick, 12)
        self.assertEqual(fast, quick)

    def test_standard_still_uses_the_full_path_set(self):
        self.assertEqual(self.probe_count('standard'), len(scan_server.UPLOAD_PATHS))


if __name__ == '__main__':
    unittest.main()
