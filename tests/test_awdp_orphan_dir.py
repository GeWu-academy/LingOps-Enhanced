#!/usr/bin/env python3
"""create_awdp_session 失败时不能留下空会话目录。"""
import base64
import importlib.util
import io
import os
import shutil
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "ext", "lp_scan_server.py")


def load_server():
    spec = importlib.util.spec_from_file_location("lp_scan_server_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def zip_b64(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return base64.b64encode(buf.getvalue()).decode("ascii")


class OrphanSessionDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.old = os.environ.get("LP_AWDP_DIR")
        os.environ["LP_AWDP_DIR"] = self.tmp

    def tearDown(self):
        if self.old is None:
            os.environ.pop("LP_AWDP_DIR", None)
        else:
            os.environ["LP_AWDP_DIR"] = self.old

    def test_rejected_upload_leaves_no_session_dir(self):
        srv = load_server()
        payload = {"name": "bundle.zip", "zip": zip_b64({"notes.bin": b"\x00\x01binary"})}
        with self.assertRaises(ValueError):
            srv.create_awdp_session(payload, "http://127.0.0.1:12801")
        leftovers = os.listdir(self.tmp)
        self.assertEqual(leftovers, [], "失败的上传留下了会话目录：%r" % (leftovers,))

    def test_valid_upload_still_creates_session(self):
        srv = load_server()
        payload = {"name": "ok.zip", "zip": zip_b64({"app.php": "<?php echo 1;\n"})}
        meta = srv.create_awdp_session(payload, "http://127.0.0.1:12801")
        self.assertEqual(meta["file_count"], 1)
        self.assertTrue(os.path.isfile(os.path.join(meta["dir"], "bundle.md")))
        self.assertEqual(os.listdir(self.tmp), [meta["id"]])


if __name__ == "__main__":
    unittest.main()
