#!/usr/bin/env python3
"""patch-artex-admin.py 的 .bak 必须保留首次补丁前的原始二进制。"""
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "patch-artex-admin.py")


def load_patch():
    spec = importlib.util.spec_from_file_location("patch_artex_admin_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_fake_bin(path):
    """稀疏文件冒充 ARTEX 二进制：只需在脚本读取的偏移上放合法内容。"""
    with open(path, "wb") as f:
        f.truncate(11953100)
        f.seek(11953048)
        f.write(b"ARTEX")


def run_patch(mod, *args):
    old = sys.argv
    sys.argv = ["patch-artex-admin.py"] + list(args)
    try:
        with mock.patch.object(sys, "platform", "linux"):
            return mod.main()
    finally:
        sys.argv = old


class BackupKeptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "artex")
        make_fake_bin(self.bin)
        self.mod = load_patch()
        self.mod.BIN = self.bin

    def sub_at(self, path):
        with open(path, "rb") as f:
            f.seek(self.mod.OFF_SUB)
            return f.read(5)

    def test_first_backup_is_not_overwritten_by_later_patches(self):
        self.assertEqual(run_patch(self.mod, "admin"), 0)
        self.assertEqual(self.sub_at(self.bin), b"admin")
        self.assertEqual(self.sub_at(self.bin + ".bak"), b"ARTEX")

        self.assertEqual(run_patch(self.mod, "bobby"), 0)
        self.assertEqual(self.sub_at(self.bin), b"bobby")
        self.assertEqual(self.sub_at(self.bin + ".bak"), b"ARTEX",
                         "第二次补丁把 .bak 覆盖成了已修改的版本，原始备份丢失")

    def test_revert_keeps_original_backup(self):
        self.assertEqual(run_patch(self.mod, "admin"), 0)
        self.assertEqual(run_patch(self.mod, "--revert"), 0)
        self.assertEqual(self.sub_at(self.bin), b"ARTEX")
        self.assertEqual(self.sub_at(self.bin + ".bak"), b"ARTEX")


if __name__ == "__main__":
    unittest.main()
