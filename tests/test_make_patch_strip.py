import importlib.util
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('make_patch', TOOLS / 'make_patch.py')
make_patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_patch)


class MakePatchStripTests(unittest.TestCase):
    def build_and_check(self, original, updated, strip):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'src'
            fixed = Path(directory) / 'fixed'
            source.mkdir()
            fixed.mkdir()
            for root, files in [(source, original), (fixed, updated)]:
                for name, content in files.items():
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(content)
            patch, changes = make_patch.build_patch(
                str(source), str(fixed), allow_delete=False, strip=strip)
            self.assertTrue(changes)
            checked, message = make_patch.self_check(str(source), patch, strip)
            self.assertTrue(checked, message)
            return patch

    def test_strip_with_extra_root_file(self):
        # 源码根下除了 qzone/ 还有 README.md：旧实现只在「顶层只有一个目录」时压平，
        # 这里会裁不动，导致 self_check 报 "a.php: No such file or directory"。
        patch = self.build_and_check(
            {'qzone/a.php': 'a\n', 'README.md': 'x\n'},
            {'qzone/a.php': 'b\n', 'README.md': 'x\n'},
            strip=1,
        )
        self.assertIn('diff --git a/a.php b/a.php', patch)
        self.assertNotIn('qzone/', patch)

    def test_strip_multiple_levels(self):
        self.build_and_check(
            {'qzone/app/a.php': 'a\n', 'README.md': 'x\n'},
            {'qzone/app/a.php': 'b\n', 'README.md': 'x\n'},
            strip=2,
        )

    def test_strip_keeps_paths_shorter_than_strip(self):
        # strip_rel 对层级不足的路径保持原样，自校验也必须把它放回同样位置。
        patch = self.build_and_check(
            {'qzone/a.php': 'a\n', 'VERSION': '1\n'},
            {'qzone/a.php': 'b\n', 'VERSION': '2\n'},
            strip=1,
        )
        self.assertIn('diff --git a/VERSION b/VERSION', patch)

    def test_strip_zero_still_works(self):
        self.build_and_check(
            {'pkg/a.php': 'a\n'},
            {'pkg/a.php': 'b\n'},
            strip=0,
        )


if __name__ == '__main__':
    unittest.main()
