import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "start-ext.sh"

STUBS = {
    "curl": """\
        #!/bin/sh
        if [ "${CURL_FAIL:-0}" = "1" ]; then exit 7; fi
        printf '%s' "${CURL_BODY:-}"
    """,
    "lsof": """\
        #!/bin/sh
        [ "${LSOF_BUSY:-0}" = "1" ] && exit 0
        exit 1
    """,
    "python3": """\
        #!/bin/sh
        echo "STUB-PYTHON $*"
    """,
}


class StartExtHealthTests(unittest.TestCase):
    """端口占用不等于服务在跑：启动脚本必须用 /api/health 确认身份。"""

    def setUp(self):
        self.stubs = tempfile.TemporaryDirectory()
        bindir = Path(self.stubs.name)
        for name, body in STUBS.items():
            p = bindir / name
            p.write_text(textwrap.dedent(body))
            p.chmod(0o755)
        self.bindir = str(bindir)

    def tearDown(self):
        self.stubs.cleanup()

    def run_script(self, **env):
        e = {**os.environ, "PATH": self.bindir + os.pathsep + os.environ["PATH"]}
        e.update(env)
        return subprocess.run(["bash", str(SCRIPT), "12899"],
                              cwd=str(ROOT), env=e, capture_output=True, text=True)

    def test_healthy_extension_is_reported_running(self):
        r = self.run_script(CURL_BODY='{"ok": true, "version": "1.0.0", "jobs": 0}')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("已在 127.0.0.1:12899 运行", r.stdout)
        self.assertNotIn("STUB-PYTHON", r.stdout)

    def test_foreign_listener_is_rejected_instead_of_reported_running(self):
        r = self.run_script(CURL_FAIL="1", LSOF_BUSY="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("已被其他程序占用", r.stdout)
        self.assertNotIn("已在 127.0.0.1:12899 运行", r.stdout)
        self.assertNotIn("STUB-PYTHON", r.stdout)

    def test_health_without_version_marker_is_not_trusted(self):
        r = self.run_script(CURL_BODY='{"ok": true}', LSOF_BUSY="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("已被其他程序占用", r.stdout)
        self.assertNotIn("已在 127.0.0.1:12899 运行", r.stdout)

    def test_free_port_starts_the_service(self):
        r = self.run_script(CURL_FAIL="1", LSOF_BUSY="0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("STUB-PYTHON", r.stdout)


if __name__ == "__main__":
    unittest.main()
