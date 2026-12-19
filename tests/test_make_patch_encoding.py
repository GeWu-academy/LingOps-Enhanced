import importlib.util
from pathlib import Path
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('make_patch_encoding', TOOLS / 'make_patch.py')
make_patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_patch)


class MakePatchEncodingTests(unittest.TestCase):
    def test_gbk_sources_produce_applicable_patch(self):
        # 中文 CMS 的源码多是 GBK，读入按 surrogateescape 保留原始字节
        original = '<?php\n// 中文注释\necho "你好";\n'.encode('gbk')
        updated = '<?php\n// 中文注释\necho "世界";\n'.encode('gbk')
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'src'
            fixed = Path(directory) / 'fixed'
            source.mkdir()
            fixed.mkdir()
            (source / 'a.php').write_bytes(original)
            (fixed / 'a.php').write_bytes(updated)

            patch, changes = make_patch.build_patch(str(source), str(fixed))
            self.assertEqual(len(changes), 1)

            # self_check / apply_to 内部落盘 patch 也不能因非 UTF-8 内容报错
            checked, message = make_patch.self_check(str(source), patch)
            self.assertTrue(checked, message)

            applied, _strip, message = make_patch.apply_to(str(source), patch)
            self.assertTrue(applied, message)
            self.assertEqual((source / 'a.php').read_bytes(), updated)

    def test_patch_keeps_original_gbk_bytes(self):
        original = 'line 中文\n'.encode('gbk')
        updated = 'line 世界\n'.encode('gbk')
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'src'
            fixed = Path(directory) / 'fixed'
            source.mkdir()
            fixed.mkdir()
            (source / 'a.txt').write_bytes(original)
            (fixed / 'a.txt').write_bytes(updated)
            patch, _ = make_patch.build_patch(str(source), str(fixed))
        encoded = patch.encode('utf-8', 'surrogateescape')
        self.assertIn('-line 中文'.encode('gbk'), encoded)
        self.assertIn('+line 世界'.encode('gbk'), encoded)


if __name__ == '__main__':
    unittest.main()
