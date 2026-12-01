#!/usr/bin/env python3
"""mask-audit 编译检查不能把 .pyc 残留在临时目录里。"""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tests", "awdp-corpus", "oracle", "mask-audit.js")


@unittest.skipUnless(shutil.which("node") and shutil.which("python3"), "需要 node 与 python3")
class MaskAuditPycTest(unittest.TestCase):
    def test_no_bytecode_left_in_tmpdir(self):
        tmp = tempfile.mkdtemp()
        src = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.addCleanup(shutil.rmtree, src, True)
        target = os.path.join(src, "a.py")
        with open(target, "w", encoding="utf-8") as f:
            f.write("def f():\n    return 1\n")

        env = dict(os.environ, TMPDIR=tmp)
        proc = subprocess.run(
            ["node", SCRIPT, target],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        leftovers = []
        for root, dirs, files in os.walk(tmp):
            for name in dirs + files:
                leftovers.append(os.path.join(root, name))
        self.assertEqual(leftovers, [], "临时目录残留：%r" % leftovers)


if __name__ == "__main__":
    unittest.main()
