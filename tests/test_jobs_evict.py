#!/usr/bin/env python3
"""JOBS 淘汰：超过上限时要扫完所有已结束任务，而不是只看最老的 10 个。"""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "ext", "lp_scan_server.py")


def load_server():
    spec = importlib.util.spec_from_file_location("lp_scan_server_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeJob:
    def __init__(self, jid, created, status):
        self.id = jid
        self.created = created
        self.status = status


class EvictJobsTest(unittest.TestCase):
    def make(self, spec):
        """spec: [(status, count)]，按列表顺序从老到新。"""
        jobs = {}
        t = 0.0
        n = 0
        for status, count in spec:
            for _ in range(count):
                jid = "j%03d" % n
                jobs[jid] = FakeJob(jid, t, status)
                t += 1.0
                n += 1
        return jobs

    def test_finished_job_beyond_oldest_ten_is_evicted(self):
        srv = load_server()
        srv.JOBS.clear()
        # 最老的 10 个都在跑，第 11 个已结束，后面 20 个也在跑 → 31 个
        srv.JOBS.update(self.make([("running", 10), ("completed", 1), ("running", 20)]))
        srv._evict_jobs(30)
        self.assertLessEqual(len(srv.JOBS), 30)
        self.assertNotIn("j010", srv.JOBS, "第 11 老已结束的任务没有被淘汰")
        self.assertIn("j000", srv.JOBS, "在跑的任务不能被淘汰")
        srv.JOBS.clear()

    def test_evicts_oldest_finished_until_under_cap(self):
        srv = load_server()
        srv.JOBS.clear()
        srv.JOBS.update(self.make([("completed", 40)]))
        srv._evict_jobs(30)
        self.assertEqual(len(srv.JOBS), 30)
        self.assertEqual(sorted(srv.JOBS), ["j%03d" % i for i in range(10, 40)])
        srv.JOBS.clear()

    def test_no_eviction_below_cap(self):
        srv = load_server()
        srv.JOBS.clear()
        srv.JOBS.update(self.make([("completed", 5)]))
        srv._evict_jobs(30)
        self.assertEqual(len(srv.JOBS), 5)
        srv.JOBS.clear()


if __name__ == "__main__":
    unittest.main()
