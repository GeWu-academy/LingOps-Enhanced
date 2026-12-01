import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'cli' / 'awdp-audit.js'
NODE = shutil.which('node')

VULN_PHP = '<?php\n$id=$_GET["id"];\nmysql_query("select * from t where id=$id");\n'


@unittest.skipUnless(NODE, '需要 node 运行 awdp-audit')
class AwdpAuditExcludeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name, 'src')
        (self.root / 'tests').mkdir(parents=True)
        (self.root / 'a.php').write_text(VULN_PHP)
        (self.root / 'tests' / 'b.php').write_text(VULN_PHP)

    def tearDown(self):
        self._tmp.cleanup()

    def scanned(self, *patterns):
        args = [NODE, str(CLI), str(self.root), '-f', 'json', '--no-color']
        for p in patterns:
            args += ['--exclude', p]
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        return json.loads(result.stdout)['files']

    def test_question_mark_does_not_cross_directory_separator(self):
        # glob 语义里 ? 只匹配单个路径字符，不能吃掉 '/'
        self.assertEqual(self.scanned('tests?b.php'), 2)
        self.assertEqual(self.scanned('tests/b?php'), 1)

    def test_globstar_slash_matches_zero_or_more_directories(self):
        # **/x 必须同时匹配顶层的 x 和多层目录下的 x
        self.assertEqual(self.scanned('**/tests/b.php'), 1)
        self.assertEqual(self.scanned('**/*.php'), 0)

    def test_plain_star_stays_within_one_segment(self):
        self.assertEqual(self.scanned('*.php'), 1)
        self.assertEqual(self.scanned('tests/*.php'), 1)


if __name__ == '__main__':
    unittest.main()
