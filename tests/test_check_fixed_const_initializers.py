import importlib.util
from pathlib import Path
import re
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('check_fixed', TOOLS / 'check_fixed.py')
check_fixed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixed)


class PhpConstInitializerTests(unittest.TestCase):
    def matches(self, source):
        return [why for pattern, why in check_fixed.BAD_PATTERNS
                if re.search(pattern, source, re.M)]

    def test_constant_expressions_are_allowed(self):
        sources = [
            '<?php private const ALLOWED = [];',
            "<?php private const MAX = -1;",
            '<?php private const DEFAULTS = array(1, 2);',
            '<?php private const DEFAULTS = Array(1);',
            '<?php private const FALLBACK = self::BASE_DEFAULTS;',
            '<?php private const JOINED = self::A . self::B;',
            '<?php private const ENABLED = true;',
            '<?php private const MISSING = null;',
            '<?php private const VERSION = PHP_VERSION;',
            "<?php private const RATIO = 1.5;",
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertEqual(self.matches(source), [])

    def test_calls_and_variables_are_still_rejected(self):
        sources = [
            "<?php private const TOKEN = getenv('TOKEN');",
            "<?php private const TOKEN = env('TOKEN');",
            "<?php private const TOKEN = \\getenv('TOKEN');",
            "<?php private const NAME = trim(' x ');",
            '<?php private const VALUE = self::build();',
            '<?php private const VALUE = $raw;',
            '<?php private const VALUE = new DateItem();',
        ]
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(self.matches(source))


if __name__ == '__main__':
    unittest.main()
