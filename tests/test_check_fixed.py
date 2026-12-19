import contextlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('check_fixed', TOOLS / 'check_fixed.py')
check_fixed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixed)


class CheckFixedTests(unittest.TestCase):
    def run_check(self, root):
        output = io.StringIO()
        previous = os.getcwd()
        try:
            os.chdir(root)
            with patch.object(sys, 'argv', ['check_fixed.py']), contextlib.redirect_stdout(output):
                code = check_fixed.main()
        finally:
            os.chdir(previous)
        return code, output.getvalue()

    def test_regular_fixed_tree_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'src').mkdir()
            (root / 'fixed').mkdir()
            (root / 'src' / 'value.py').write_text('value = 1\n')
            (root / 'fixed' / 'value.py').write_text('value = 2\n')
            code, output = self.run_check(root)
            self.assertEqual(code, 0, output)

    def test_fixed_file_symlink_is_rejected_without_reading_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'src'
            fixed = root / 'fixed'
            source.mkdir()
            fixed.mkdir()
            (source / 'value.py').write_text('value = 1\n')
            outside = root / 'outside.py'
            outside.write_text('SECRET-EXTERNAL-CONTENT\n')
            try:
                (fixed / 'value.py').symlink_to(outside)
            except OSError as exc:
                self.skipTest(f'cannot create symlink: {exc}')
            code, output = self.run_check(root)
            self.assertEqual(code, 2, output)
            self.assertIn('符号链接', output)
            self.assertNotIn('SECRET-EXTERNAL-CONTENT', output)

    def test_fixed_directory_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'src'
            fixed = root / 'fixed'
            outside = root / 'outside'
            source.mkdir()
            fixed.mkdir()
            outside.mkdir()
            (outside / 'secret.py').write_text('SECRET-EXTERNAL-CONTENT\n')
            try:
                (fixed / 'linked').symlink_to(outside, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f'cannot create symlink: {exc}')
            code, output = self.run_check(root)
            self.assertEqual(code, 2, output)
            self.assertIn('符号链接', output)
            self.assertNotIn('SECRET-EXTERNAL-CONTENT', output)

    def test_source_symlink_cannot_escape_source_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'src'
            fixed = root / 'fixed'
            source.mkdir()
            fixed.mkdir()
            outside = root / 'outside.py'
            outside.write_text('SECRET-EXTERNAL-CONTENT\n')
            (fixed / 'value.py').write_text('value = 2\n')
            try:
                (source / 'value.py').symlink_to(outside)
            except OSError as exc:
                self.skipTest(f'cannot create symlink: {exc}')
            code, output = self.run_check(root)
            self.assertEqual(code, 2, output)
            self.assertIn('src/ 路径越出目录', output)
            self.assertNotIn('SECRET-EXTERNAL-CONTENT', output)


if __name__ == '__main__':
    unittest.main()
