import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'artex' / 'skills' / 'api-recon' / 'scripts'
spec = importlib.util.spec_from_file_location('build_perm_tree', SCRIPTS / 'build_perm_tree.py')
build_perm_tree = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_perm_tree)

PATTERN = 'userRouteAuth={MONITOR:{url:"dashboard"}}'


class FindAuthFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.big = os.path.join(self.dir, 'a_big.js')
        self.small = os.path.join(self.dir, 'z_small.js')
        with open(self.big, 'w', encoding='utf-8') as fh:
            fh.write('var pad="%s";\n%s\n' % ('x' * 4000, PATTERN))
        with open(self.small, 'w', encoding='utf-8') as fh:
            fh.write(PATTERN + '\n')

    def tearDown(self):
        self.tmp.cleanup()

    def find_with_order(self, paths):
        real_glob = build_perm_tree.glob.glob
        build_perm_tree.glob.glob = lambda _pattern: list(paths)
        try:
            return build_perm_tree.find_auth_file(self.dir)
        finally:
            build_perm_tree.glob.glob = real_glob

    def test_largest_module_wins_regardless_of_glob_order(self):
        for order in ([self.big, self.small], [self.small, self.big]):
            self.assertEqual(self.find_with_order(order), self.big, order)

    def test_module_without_monitor_prefix_is_still_used(self):
        other = os.path.join(self.dir, 'z_small.js')
        with open(other, 'w', encoding='utf-8') as fh:
            fh.write('var userRouteAuth={HOME:{url:"/"}};\n')
        self.assertEqual(self.find_with_order([other, self.big]), self.big)
        self.assertEqual(self.find_with_order([other]), other)


if __name__ == '__main__':
    unittest.main()
