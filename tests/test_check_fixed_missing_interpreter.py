import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "ext" / "tools"
spec = importlib.util.spec_from_file_location("check_fixed", TOOLS / "check_fixed.py")
check_fixed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixed)


class MissingInterpreterTests(unittest.TestCase):
    def run_check(self, root):
        fixed, src = root / "fixed", root / "src"
        fixed.mkdir()
        src.mkdir()
        (src / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")
        (fixed / "index.php").write_text("<?php echo 2;\n", encoding="utf-8")
        argv = ["check_fixed.py", "--fixed", str(fixed), "--src", str(src)]
        out = io.StringIO()
        with mock.patch.object(check_fixed.sys, "argv", argv):
            with mock.patch.object(check_fixed.subprocess, "run",
                                   side_effect=FileNotFoundError(2, "no interpreter")):
                with contextlib.redirect_stdout(out):
                    rc = check_fixed.main()
        return rc, out.getvalue()

    def test_missing_php_skips_syntax_check_with_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, out = self.run_check(Path(tmp))
        self.assertEqual(rc, 0, out)
        self.assertIn("无法执行", out)
        self.assertIn("WARN", out)
        self.assertNotIn("语法错误", out)

    def test_real_syntax_error_still_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixed, src = root / "fixed", root / "src"
            fixed.mkdir()
            src.mkdir()
            (src / "bad.py").write_text("value = 1\n", encoding="utf-8")
            (fixed / "bad.py").write_text("value = (\n", encoding="utf-8")
            argv = ["check_fixed.py", "--fixed", str(fixed), "--src", str(src)]
            out = io.StringIO()
            with mock.patch.object(check_fixed.sys, "argv", argv):
                with contextlib.redirect_stdout(out):
                    rc = check_fixed.main()
        self.assertEqual(rc, 1, out.getvalue())
        self.assertIn("语法错误", out.getvalue())


if __name__ == "__main__":
    unittest.main()
