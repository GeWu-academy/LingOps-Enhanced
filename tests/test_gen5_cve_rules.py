import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


MODULE = Path(__file__).resolve().parents[1] / "ext" / "tools" / "awdp-lib-gen" / "gen5_cve_rules.py"
spec = importlib.util.spec_from_file_location("gen5_cve_rules", MODULE)
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)


class GoRe2ValidationTests(unittest.TestCase):
    def test_nonzero_go_process_aborts_without_writing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "rules.json"
            failed = subprocess.CompletedProcess(["go", "run"], 1, stdout="", stderr="go exploded")
            with mock.patch.object(rules, "DB", str(Path(tmp) / "missing.db")), \
                    mock.patch.object(rules, "OUT", str(output)), \
                    mock.patch.object(rules, "RULES", [{"rule_id": "x3-test", "pattern": "test"}]), \
                    mock.patch.object(subprocess, "run", return_value=failed), \
                    mock.patch.object(sys, "argv", [str(MODULE)]):
                with self.assertRaisesRegex(RuntimeError, "Go RE2 校验失败：go exploded"):
                    rules.main()
            self.assertFalse(output.exists())

    def test_successful_go_process_still_reports_bad_patterns(self):
        completed = subprocess.CompletedProcess(
            ["go", "run"], 0, stdout="BAD\t(?=x)\tinvalid or unsupported Perl syntax", stderr=""
        )
        with mock.patch.object(subprocess, "run", return_value=completed):
            bad = rules.go_re2_ok(["(?=x)"])
        self.assertEqual(bad, ["BAD\t(?=x)\tinvalid or unsupported Perl syntax"])


if __name__ == "__main__":
    unittest.main()
