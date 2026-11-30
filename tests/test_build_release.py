import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile


REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "ext" / "tools" / "build_release.py"


def write_file(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def make_old_zip(path, root, files):
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(root + "/" + name, data)


class BuildReleaseTests(unittest.TestCase):
    def test_configurable_paths_and_temporary_directory_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            base = work / "base"
            install = work / "install"
            win_extra = work / "win-extra"
            temp_root = work / "temp"
            for directory in (base, install, win_extra, temp_root):
                directory.mkdir()

            write_file(install / "keep.txt", b"updated")
            write_file(install / "README.md", b"readme")
            write_file(install / "cli" / "tool.js", b"console.log('ok');")
            write_file(install / "tests" / "test_sample.py", b"pass\n")
            write_file(install / "artex" / "config.json", b"disk-secret")

            make_old_zip(
                base / "LingOps_v0.2_darwin_arm64-enhanced.zip",
                "LingOps_v0.2_darwin_arm64",
                {
                    "keep.txt": b"old",
                    "artex/config.json": b"secret",
                    "stale.db": b"secret",
                },
            )
            make_old_zip(
                base / "LingOps_v0.2_win64_enhanced.zip",
                "LingOps_v0.2_win64_enhanced",
                {
                    "keep.txt": b"old",
                    "lingops-server.exe": b"old-exe",
                    "start.bat": b"old-start",
                },
            )
            write_file(win_extra / "start.bat", b"new-start")
            write_file(win_extra / "portable" / "python.exe", b"portable-python")

            env = os.environ.copy()
            env["TMPDIR"] = str(temp_root)
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--base", str(base),
                    "--install", str(install),
                    "--win-extra", str(win_extra),
                ],
                cwd=REPO,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(list(temp_root.iterdir()), [])

            darwin_zips = list(base.glob("LingOps-AWD-AWDP-Enhanced-*-darwin-arm64.zip"))
            win_zips = list(base.glob("LingOps-AWD-AWDP-Enhanced-*-win64.zip"))
            self.assertEqual(len(darwin_zips), 1, result.stdout + result.stderr + repr(list(base.iterdir())))
            self.assertEqual(len(win_zips), 1, result.stdout + result.stderr + repr(list(base.iterdir())))
            darwin = darwin_zips[0]
            win = win_zips[0]
            with zipfile.ZipFile(darwin) as archive:
                files = {name: archive.read(name) for name in archive.namelist()}
                self.assertTrue(any(name.endswith("/keep.txt") for name in files))
                self.assertTrue(any(name.endswith("/README.md") for name in files))
                self.assertTrue(any(name.endswith("/cli/tool.js") for name in files))
                self.assertTrue(any(name.endswith("/tests/test_sample.py") for name in files))
                self.assertFalse(any(name.endswith("/artex/config.json") for name in files))
                self.assertFalse(any(name.endswith("/stale.db") for name in files))
                self.assertIn(b"updated", files.values())

            with zipfile.ZipFile(win) as archive:
                files = {name: archive.read(name) for name in archive.namelist()}
                self.assertIn(b"old-exe", files.values())
                self.assertIn(b"new-start", files.values())
                self.assertIn(b"portable-python", files.values())
                self.assertIn(b"readme", files.values())


if __name__ == "__main__":
    unittest.main()
