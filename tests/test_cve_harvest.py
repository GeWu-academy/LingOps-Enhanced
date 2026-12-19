import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error


MODULE = Path(__file__).resolve().parents[1] / "ext" / "tools" / "cve_harvest.py"
spec = importlib.util.spec_from_file_location("cve_harvest", MODULE)
harvest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harvest)


class CveHarvestTests(unittest.TestCase):
    def test_network_failure_raises_after_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(harvest, "CACHE", tmp), \
                    mock.patch.object(harvest.time, "sleep") as sleep, \
                    mock.patch.object(harvest.urllib.request, "urlopen",
                                      side_effect=urllib.error.URLError("offline")) as urlopen:
                with self.assertRaisesRegex(RuntimeError, "NVD 抓取失败"):
                    harvest.fetch("php", retries=2)
            self.assertEqual(urlopen.call_count, 2)
            self.assertEqual(sleep.call_count, 1)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_non_retryable_http_error_raises_immediately(self):
        error = urllib.error.HTTPError("https://example.invalid", 404, "Not Found", {}, None)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(harvest, "CACHE", tmp), \
                    mock.patch.object(harvest.time, "sleep") as sleep, \
                    mock.patch.object(harvest.urllib.request, "urlopen", side_effect=error) as urlopen:
                with self.assertRaisesRegex(RuntimeError, "HTTP 404"):
                    harvest.fetch("php", retries=4)
            self.assertEqual(urlopen.call_count, 1)
            sleep.assert_not_called()

    def test_fetch_failure_does_not_overwrite_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "knowledge.json"
            output.write_text(json.dumps({"knowledge": [{"name": "existing"}]}), encoding="utf-8")
            original = output.read_bytes()
            with mock.patch.object(harvest, "CACHE", str(Path(tmp) / "cache")), \
                    mock.patch.object(harvest, "OUT", str(output)), \
                    mock.patch.object(harvest, "KEYWORDS", {"php": ("php", "PHP")}), \
                    mock.patch.object(harvest, "fetch", side_effect=RuntimeError("offline")), \
                    mock.patch.object(sys, "argv", [str(MODULE), "--resume"]):
                with self.assertRaisesRegex(RuntimeError, "offline"):
                    harvest.main()
            self.assertEqual(output.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
