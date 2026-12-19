import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'artex' / 'skills' / 'api-recon' / 'scripts'
spec = importlib.util.spec_from_file_location('build_perm_tree', SCRIPTS / 'build_perm_tree.py')
build_perm_tree = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_perm_tree)


class BuildPermTreeSafetyTests(unittest.TestCase):
    def assert_refused(self, outdir):
        with self.assertRaises(SystemExit) as caught:
            build_perm_tree.safe_outdir(outdir)
        self.assertNotEqual(caught.exception.code, 0)

    def test_rejects_nul_byte(self):
        self.assert_refused('/tmp/lp\x00out')

    def test_rejects_system_dirs(self):
        for outdir in ('/etc/lp-out', '/Library/LaunchDaemons/lp-out',
                       os.path.join(os.path.expanduser('~'), '.ssh', 'lp-out')):
            with self.subTest(outdir=outdir):
                self.assert_refused(outdir)

    def test_accepts_temp_dir_and_normalizes(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(build_perm_tree.safe_outdir(directory), os.path.realpath(directory))

    def test_main_refuses_before_creating_any_directory(self):
        created = []
        saved = build_perm_tree.os.makedirs
        build_perm_tree.os.makedirs = lambda path, **kw: created.append(path)
        self.addCleanup(setattr, build_perm_tree.os, 'makedirs', saved)
        saved_argv = sys.argv
        with tempfile.TemporaryDirectory() as directory:
            sys.argv = ['build_perm_tree.py', directory, '/etc/lp-out']
            try:
                with self.assertRaises(SystemExit):
                    build_perm_tree.main()
            finally:
                sys.argv = saved_argv
        self.assertEqual(created, [])


if __name__ == '__main__':
    unittest.main()
