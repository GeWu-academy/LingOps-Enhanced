import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'ext' / 'tools' / 'check_fixed.py'


class CheckFixedCoverageTests(unittest.TestCase):
    def run_check(self, root, source, fixed, severity='critical', extra_args=()):
        (root / 'src').mkdir(exist_ok=True)
        (root / 'fixed').mkdir(exist_ok=True)
        (root / 'src' / 'app.txt').write_text(source, encoding='utf-8')
        (root / 'fixed' / 'app.txt').write_text(fixed, encoding='utf-8')
        (root / 'findings.json').write_text(json.dumps({
            'findings': [{'file': 'app.txt', 'line': 1, 'sev': severity, 'name': 'test finding'}],
        }), encoding='utf-8')
        return subprocess.run(
            [sys.executable, str(SCRIPT), '--fixed', 'fixed', '--src', 'src', *extra_args],
            cwd=root, capture_output=True, text=True, check=False,
        )

    def test_unchanged_file_does_not_cover_critical_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_check(Path(tmp), 'unsafe\n', 'unsafe\n')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('critical 未覆盖 1 条', result.stdout)

    def test_changed_file_covers_critical_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_check(Path(tmp), 'unsafe\n', 'safe\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unchanged_medium_finding_only_fails_in_strict_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            normal = self.run_check(root, 'unsafe\n', 'unsafe\n', severity='medium')
            strict = self.run_check(root, 'unsafe\n', 'unsafe\n', severity='medium',
                                    extra_args=('--strict',))
        self.assertEqual(normal.returncode, 0, normal.stdout + normal.stderr)
        self.assertEqual(strict.returncode, 1, strict.stdout + strict.stderr)

    def test_new_file_counts_as_covered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            (root / 'fixed').mkdir()
            (root / 'fixed' / 'new.txt').write_text('new\n', encoding='utf-8')
            (root / 'findings.json').write_text(json.dumps({
                'findings': [{'file': 'new.txt', 'line': 1, 'sev': 'critical', 'name': 'test'}],
            }), encoding='utf-8')
            result = subprocess.run(
                [sys.executable, str(SCRIPT), '--fixed', 'fixed', '--src', 'src'],
                cwd=root, capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
