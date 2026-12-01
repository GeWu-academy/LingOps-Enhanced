#!/usr/bin/env python3
"""mask-audit --json 输出在管道下必须完整（不能被 process.exit 截断）。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tests", "awdp-corpus", "oracle", "mask-audit.js")


@unittest.skipUnless(shutil.which("node"), "node 不可用")
class MaskAuditJsonTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_large_json_output_is_not_truncated_on_pipe(self):
        # 300 个文件 → JSON 超过 64KB 管道缓冲，立即 process.exit() 会把尾部的
        # 大括号吃掉，json.loads 直接失败
        for i in range(300):
            body = "<?php\n" + "".join(
                "// comment line %d-%d with some trailing text\n" % (i, j) for j in range(5)
            )
            with open(os.path.join(self.tmp, "f%03d.php" % i), "w", encoding="utf-8") as f:
                f.write(body)

        proc = subprocess.run(
            ["node", SCRIPT, self.tmp, "--no-compile", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        out = proc.stdout
        self.assertGreaterEqual(len(out), 65536, "输出本身不足以触发管道截断，测试失去意义")
        doc = json.loads(out.decode("utf-8"))
        self.assertEqual(doc["checked"], 300)
        masked_rows = [r for r in doc["rows"] if r["kind"] == "fully-masked"]
        self.assertEqual(len(masked_rows), 300)
        # 退出码照旧：结构性检查通过
        self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
