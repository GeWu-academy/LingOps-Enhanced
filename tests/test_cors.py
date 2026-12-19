import importlib.util
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[1] / 'ext' / 'lp_scan_server.py'
spec = importlib.util.spec_from_file_location('lp_scan_server', MODULE)
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


class CorsTests(unittest.TestCase):
    def test_allows_exact_localhost_and_loopback_ips(self):
        for origin in [
            'http://localhost:12800',
            'https://localhost',
            'http://127.0.0.1:12801',
            'http://127.0.0.2',
            'https://127.255.255.254',
            'http://[::1]:12801',
        ]:
            with self.subTest(origin=origin):
                headers = scan.cors_headers(origin)
                self.assertEqual(headers.get('Access-Control-Allow-Origin'), origin)

    def test_rejects_lookalike_and_external_hosts(self):
        for origin in [
            'http://127.attacker.example',
            'http://127.example.com',
            'http://localhost.attacker.example',
            'http://127.0.0.1.attacker.example',
            'http://127.0.0.1@attacker.example',
            'http://attacker.example',
            'null',
            'file://localhost/tmp/page.html',
            'file://127.0.0.1/tmp/page.html',
            'ftp://localhost/file.txt',
        ]:
            with self.subTest(origin=origin):
                headers = scan.cors_headers(origin)
                self.assertNotIn('Access-Control-Allow-Origin', headers)

    def test_rejects_malformed_origins_without_raising(self):
        for origin in ['http://[::1', 'http://[not-an-ip]', '://localhost']:
            with self.subTest(origin=origin):
                headers = scan.cors_headers(origin)
                self.assertNotIn('Access-Control-Allow-Origin', headers)

    def test_no_origin_keeps_wildcard_behavior(self):
        self.assertEqual(scan.cors_headers(None).get('Access-Control-Allow-Origin'), '*')


if __name__ == '__main__':
    unittest.main()
