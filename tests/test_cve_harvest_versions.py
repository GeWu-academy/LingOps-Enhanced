import importlib.util
from pathlib import Path
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "ext" / "tools"
spec = importlib.util.spec_from_file_location("cve_harvest", TOOLS / "cve_harvest.py")
cve_harvest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cve_harvest)


def cve_with(*matches):
    return {"configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


class VersionsOfTests(unittest.TestCase):
    def versions(self, *matches):
        return cve_harvest.versions_of(cve_with(*matches))

    def test_inclusive_start_and_inclusive_end(self):
        self.assertEqual(self.versions({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "1.0",
            "versionEndIncluding": "2.0",
        }), [">=1.0, <=2.0"])

    def test_exclusive_start_and_exclusive_end(self):
        self.assertEqual(self.versions({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
            "versionStartExcluding": "1.0",
            "versionEndExcluding": "2.0",
        }), [">1.0, <2.0"])

    def test_exclusive_start_and_inclusive_end(self):
        self.assertEqual(self.versions({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
            "versionStartExcluding": "1.0",
            "versionEndIncluding": "2.0",
        }), [">1.0, <=2.0"])

    def test_inclusive_end_without_start(self):
        self.assertEqual(self.versions({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
            "versionEndIncluding": "2.0",
        }), ["<=2.0"])

    def test_exclusive_start_without_end(self):
        self.assertEqual(self.versions({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
            "versionStartExcluding": "1.0",
        }), [">1.0"])

    def test_exact_version_still_reported(self):
        self.assertEqual(self.versions({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:app:3.2.1:*:*:*:*:*:*:*",
        }), ["3.2.1"])

    def test_non_vulnerable_ranges_are_ignored(self):
        self.assertEqual(self.versions({
            "vulnerable": False,
            "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "1.0",
            "versionEndIncluding": "2.0",
        }), [])


if __name__ == "__main__":
    unittest.main()
