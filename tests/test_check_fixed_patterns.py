import importlib.util
from pathlib import Path
import re
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('check_fixed', TOOLS / 'check_fixed.py')
check_fixed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixed)


class CheckFixedPatternTests(unittest.TestCase):
    def matches(self, source):
        return [why for pattern, why in check_fixed.BAD_PATTERNS
                if re.search(pattern, source, re.M)]

    def test_php_superglobals_are_detected(self):
        cases = [
            "<?php const TOKEN = $_ENV['TOKEN'];",
            "<?php extract($_REQUEST);",
            "<?php hash('md5', md5($_COOKIE['token']));",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertTrue(self.matches(source))

    def test_env_calls_and_cors_wildcard_are_still_detected(self):
        for source in ["<?php const TOKEN = getenv('TOKEN');",
                       "<?php const TOKEN = env('TOKEN');",
                       "Access-Control-Allow-Origin: *"]:
            with self.subTest(source=source):
                self.assertTrue(self.matches(source))

    def test_safe_lookalikes_do_not_match(self):
        for source in ["<?php hash('sha256', $_COOKIE['token']);",
                       "Access-Control-Allow-Origin: https://example.test"]:
            with self.subTest(source=source):
                self.assertEqual(self.matches(source), [])


if __name__ == '__main__':
    unittest.main()
