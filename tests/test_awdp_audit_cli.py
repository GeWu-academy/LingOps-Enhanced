import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'cli' / 'awdp-audit.js'
NODE = shutil.which('node')


def vuln_php(lines):
    body = ["<?php"]
    for i in range(lines):
        body.append('$id%d=$_GET["id%d"]; mysql_query("select * from t where id=$id%d");' % (i, i, i))
    return "\n".join(body) + "\n"


@unittest.skipUnless(NODE, '需要 node 运行 awdp-audit')
class AwdpAuditCliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([NODE, str(CLI), *args], capture_output=True, text=True, timeout=120)

    def test_large_json_output_is_not_truncated_on_pipe(self):
        # 回归：process.exit() 会丢掉管道里还没刷出的 stdout，
        # 大报告的 JSON 被截断在 64KB，`-f json | jq` 解析失败。
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'a.php').write_text(vuln_php(700))
            report_path = Path(directory, 'report.json')
            result = self.run_cli(directory, '-f', 'json', '--no-color', '-q', '-o', str(report_path))
            self.assertEqual(result.returncode, 1)
            self.assertGreater(len(report_path.read_text()), 65536, '报告未超过管道缓冲，用例无法覆盖截断路径')
            report = json.loads(result.stdout)
            self.assertTrue(report['findings'])
            self.assertEqual(result.stdout, report_path.read_text())

    def test_exit_codes_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'a.php').write_text(vuln_php(1))
            self.assertEqual(self.run_cli(directory, '-q', '--no-color').returncode, 1)
            clean = Path(directory, 'clean')
            clean.mkdir()
            Path(clean, 'x.php').write_text('<?php echo 1;\n')
            self.assertEqual(self.run_cli(str(clean), '-q', '--no-color').returncode, 0)
            missing = Path(directory, 'nope')
            self.assertEqual(self.run_cli(str(missing), '-q', '--no-color').returncode, 2)


if __name__ == '__main__':
    unittest.main()
