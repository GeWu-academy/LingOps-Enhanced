import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('lp_scan_server', ROOT / 'ext' / 'lp_scan_server.py')
scan_server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan_server)


class UploadResponseTests(unittest.TestCase):
    def verdict(self, status, body):
        return scan_server.analyze_upload_response(
            scan_server.FetchResult(status=status, body=body), 'lp_probe.txt')

    def test_error_responses_are_not_accepted(self):
        cases = (
            (403, b'{"name":"forbidden"}'),
            (500, b'{"code":0,"success":true}'),
            (302, b'{"url":"/lp_probe.txt"}'),
        )
        for status, body in cases:
            with self.subTest(status=status):
                result = self.verdict(status, body)
                self.assertFalse(result['accepted'])
                self.assertEqual(result['url'], '')

    def test_successful_json_response_is_accepted(self):
        result = self.verdict(200, b'{"url":"/uploads/lp_probe.txt"}')

        self.assertTrue(result['accepted'])
        self.assertEqual(result['url'], '/uploads/lp_probe.txt')

    def test_success_status_without_evidence_is_not_accepted(self):
        result = self.verdict(204, b'')

        self.assertFalse(result['accepted'])


if __name__ == '__main__':
    unittest.main()
