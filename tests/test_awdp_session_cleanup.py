import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock


MODULE = Path(__file__).resolve().parents[1] / "ext" / "lp_scan_server.py"
spec = importlib.util.spec_from_file_location("lp_scan_server_cleanup", MODULE)
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


class AwdpSessionCleanupTests(unittest.TestCase):
    def test_empty_upload_removes_new_session_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(scan, "awdp_root", return_value=tmp), \
                    mock.patch.object(scan, "awdp_new_id", return_value="failed-session"), \
                    mock.patch.object(scan, "_awdp_collect", return_value=([], 0)):
                with self.assertRaisesRegex(ValueError, "没有可用的源码文件"):
                    scan.create_awdp_session({"name": "empty.zip"}, "http://127.0.0.1:12800")
                self.assertEqual(scan.list_awdp_sessions(), [])
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_source_write_failure_removes_partial_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(scan, "awdp_root", return_value=tmp), \
                    mock.patch.object(scan, "awdp_new_id", return_value="failed-session"), \
                    mock.patch.object(scan, "_awdp_collect", return_value=([("app.php", b"<?php")], 0)), \
                    mock.patch("builtins.open", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    scan.create_awdp_session({"name": "broken.zip"}, "http://127.0.0.1:12800")
                self.assertEqual(scan.list_awdp_sessions(), [])
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
