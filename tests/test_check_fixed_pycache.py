#!/usr/bin/env python3
"""check_fixed.py 的语法检查不能把自己的 __pycache__ 写进 fixed/。"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "ext", "tools", "check_fixed.py")


class CheckFixedPycacheTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(os.path.join(self.tmp, "src"))
        os.makedirs(os.path.join(self.tmp, "fixed"))

    def write(self, rel_dir, name, text):
        p = os.path.join(self.tmp, rel_dir, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)

    def run_check(self):
        return subprocess.run([sys.executable, SCRIPT], cwd=self.tmp,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def test_rerun_succeeds_and_leaves_no_pycache(self):
        self.write("src", "a.py", "x = 1\n")
        self.write("fixed", "a.py", "x = 2\n")
        first = self.run_check()
        self.assertEqual(first.returncode, 0, first.stdout.decode("utf-8", "replace"))
        leftovers = []
        for root, dirs, files in os.walk(os.path.join(self.tmp, "fixed")):
            for name in dirs + files:
                leftovers.append(os.path.relpath(os.path.join(root, name), self.tmp))
        self.assertEqual(leftovers, ["fixed/a.py"], "fixed/ 被污染：%r" % (leftovers,))

        second = self.run_check()
        self.assertEqual(second.returncode, 0,
                         "第二次检查失败：%s" % second.stdout.decode("utf-8", "replace"))

    def test_existing_pycache_is_ignored(self):
        self.write("src", "a.py", "x = 1\n")
        self.write("fixed", "a.py", "x = 2\n")
        os.makedirs(os.path.join(self.tmp, "fixed", "__pycache__"))
        with open(os.path.join(self.tmp, "fixed", "__pycache__", "a.cpython-99.pyc"), "wb") as f:
            f.write(b"\x00binary")
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout.decode("utf-8", "replace"))
        self.assertNotIn(b"a.cpython-99.pyc", proc.stdout)

    def test_python_syntax_error_still_detected(self):
        self.write("src", "b.py", "def f():\n    return 1\n")
        self.write("fixed", "b.py", "def f(:\n    return 1\n")
        proc = self.run_check()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("语法错误", proc.stdout.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
