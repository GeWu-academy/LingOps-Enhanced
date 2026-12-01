#!/usr/bin/env python3
"""fetch() 在请求异常时也必须关闭连接（否则每次失败探测泄一个 socket）。"""
import importlib.util
import os
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "ext", "lp_scan_server.py")


def load_server():
    spec = importlib.util.spec_from_file_location("lp_scan_server_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeConn:
    def __init__(self, *a, **kw):
        self.closed = False
        self.instances.append(self)

    def request(self, *a, **kw):
        raise OSError("boom")

    def close(self):
        self.closed = True


class FetchCloseTest(unittest.TestCase):
    def test_connection_closed_when_request_raises(self):
        srv = load_server()
        FakeConn.instances = []
        with mock.patch.object(srv.http.client, "HTTPConnection", FakeConn):
            res = srv.fetch("http://127.0.0.1:9/", timeout=0.1)
        self.assertTrue(res.get("error"))
        self.assertEqual(len(FakeConn.instances), 1)
        self.assertTrue(FakeConn.instances[0].closed, "请求抛异常后连接没有关闭")

    def test_connection_closed_when_read_raises(self):
        srv = load_server()

        class BadResp:
            status = 200

            def read(self, n):
                raise OSError("reset")

            def getheaders(self):
                return []

        class ReadFails(FakeConn):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)

            def request(self, *a, **kw):
                pass

            def getresponse(self):
                return BadResp()

        ReadFails.instances = []
        with mock.patch.object(srv.http.client, "HTTPConnection", ReadFails):
            res = srv.fetch("http://127.0.0.1:9/", timeout=0.1)
        self.assertTrue(res.get("error"))
        self.assertTrue(ReadFails.instances[0].closed, "读响应体抛异常后连接没有关闭")


if __name__ == "__main__":
    unittest.main()
