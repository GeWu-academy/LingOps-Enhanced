import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('lp_scan_server', ROOT / 'ext' / 'lp_scan_server.py')
scan_server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan_server)


class ParseTargetsTests(unittest.TestCase):
    def test_invalid_ipv4_ranges_are_ignored(self):
        cases = (
            '10.0.0.256-257',
            '10.0.0.999-2',
            '10.0.0.1-10.0.0.300',
            '10.0.0.1-999.0.0.1',
            '999.0.0.1',
        )
        for value in cases:
            with self.subTest(value=value):
                self.assertEqual(scan_server.parse_targets(value), ([], []))

    def test_short_ipv4_range_preserves_valid_hosts(self):
        targets, ports = scan_server.parse_targets('10.0.0.1-3')

        self.assertEqual(targets, ['10.0.0.1', '10.0.0.2', '10.0.0.3'])
        self.assertEqual(ports, [])

    def test_full_ipv4_range_preserves_reverse_range_behavior(self):
        targets, ports = scan_server.parse_targets('10.0.0.3-10.0.0.1')

        self.assertEqual(targets, ['10.0.0.1', '10.0.0.2', '10.0.0.3'])
        self.assertEqual(ports, [])


if __name__ == '__main__':
    unittest.main()
