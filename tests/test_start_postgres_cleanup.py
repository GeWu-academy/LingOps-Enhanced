import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]


class StartPostgresCleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lingops-start-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.state = self.root / "state"
        self.pgdata = self.root / "pgdata"
        self.pglog = self.root / "pgctl.log"
        for directory in (self.bin, self.state, self.pgdata, self.root / "configs", self.root / "artex"):
            directory.mkdir()
        (self.root / "configs" / "config.yaml").write_text("port: 12800\n", encoding="utf-8")

        self.write_executable(self.bin / "lsof", """#!/bin/bash
port=""
for arg in "$@"; do
  case "$arg" in
    -iTCP:*) port="${arg#-iTCP:}" ;;
  esac
done
if [ "$port" = "5433" ] && [ -f "$TEST_STATE/pg-running" ]; then
  exit 0
fi
if [ "$port" = "8787" ] && [ "${TEST_ARTEX_BUSY:-1}" = "1" ]; then
  exit 0
fi
exit 1
""")
        self.write_executable(self.bin / "pg_ctl", """#!/bin/bash
printf '%s\\n' "$*" >> "$TEST_PG_LOG"
case " $* " in
  *" start "*) : > "$TEST_STATE/pg-running" ;;
  *" stop "*) rm -f "$TEST_STATE/pg-running" ;;
esac
""")
        self.write_executable(self.bin / "curl", "#!/bin/bash\nexit 0\n")
        self.write_executable(self.bin / "sleep", "#!/bin/bash\nexit 0\n")
        self.write_executable(self.root / "artex" / "artex", "#!/bin/bash\nexit 0\n")
        self.write_executable(self.root / "lingops-server", "#!/bin/bash\nexit 0\n")
        shutil.copy2(REPO / "start.sh", self.root / "start.sh")

    def write_executable(self, path, content):
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def run_start(self, extra_env=None):
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "ARTEX_PGDATA": str(self.pgdata),
            "ARTEX_PGBIN": str(self.bin),
            "TEST_STATE": str(self.state),
            "TEST_PG_LOG": str(self.pglog),
        })
        env.update(extra_env or {})
        return subprocess.run(
            ["bash", "./start.sh", "--no-ext"],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_stops_postgres_started_by_script(self):
        result = self.run_start()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.pglog.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 2, calls)
        self.assertIn(" start", calls[0])
        self.assertIn(" stop", calls[1])
        self.assertFalse((self.state / "pg-running").exists())

    def test_leaves_existing_postgres_running(self):
        (self.state / "pg-running").touch()

        result = self.run_start()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.pglog.exists())
        self.assertTrue((self.state / "pg-running").exists())

    def test_stops_postgres_when_interrupted_during_startup(self):
        self.write_executable(
            self.root / "artex" / "artex",
            '#!/bin/bash\nkill -TERM "$PPID"\nexit 0\n',
        )

        result = self.run_start({"TEST_ARTEX_BUSY": "0"})

        self.assertEqual(result.returncode, 143, result.stdout + result.stderr)
        calls = self.pglog.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 2, calls)
        self.assertIn(" start", calls[0])
        self.assertIn(" stop", calls[1])
        self.assertFalse((self.state / "pg-running").exists())


if __name__ == "__main__":
    unittest.main()
