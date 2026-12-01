#!/usr/bin/env python3
"""awdp_new_id 生成的会话 ID 必须在同一秒内也不重复（否则上传会串目录）。"""
import importlib.util
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "ext", "lp_scan_server.py")


def load_server():
    spec = importlib.util.spec_from_file_location("lp_scan_server_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AwdpNewIdTest(unittest.TestCase):
    def test_same_second_ids_do_not_collide(self):
        srv = load_server()
        ids = [srv.awdp_new_id("upload.zip") for _ in range(50)]
        self.assertEqual(len(ids), len(set(ids)), "同一秒内生成的会话 ID 重复：%r" % (ids,))

    def test_id_accepted_by_session_dir(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        old = os.environ.get("LP_AWDP_DIR")
        os.environ["LP_AWDP_DIR"] = tmp
        try:
            srv = load_server()
            sid = srv.awdp_new_id("修复 包 (v2).zip")
            os.makedirs(os.path.join(tmp, sid))
            self.assertIsNotNone(srv.awdp_session_dir(sid))
        finally:
            if old is None:
                os.environ.pop("LP_AWDP_DIR", None)
            else:
                os.environ["LP_AWDP_DIR"] = old


if __name__ == "__main__":
    unittest.main()
