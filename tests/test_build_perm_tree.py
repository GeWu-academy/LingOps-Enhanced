#!/usr/bin/env python3
"""build_perm_tree.py 的 webpack 别名解析：别名定义在 userRouteAuth 之前时也必须解析。"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "artex", "skills", "api-recon", "scripts", "build_perm_tree.py")


def load_module():
    spec = importlib.util.spec_from_file_location("build_perm_tree_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BuildPermTreeAliasTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.jsdir = os.path.join(self.tmp, "js")
        self.outdir = os.path.join(self.tmp, "out")
        os.makedirs(self.jsdir)
        os.makedirs(self.outdir)

    def write_route_map(self):
        routes = {
            "DASHBOARD": {"name": "仪表盘", "link": "/dashboard"},
            "ALERT_LIST": {"name": "告警列表", "link": "/alert/list"},
            "STALE": {"name": "旧值", "link": "/stale"},
        }
        with open(os.path.join(self.outdir, "route_map.json"), "w", encoding="utf-8") as f:
            json.dump(routes, f, ensure_ascii=False)

    def run_tree(self, js_src):
        with open(os.path.join(self.jsdir, "app.js"), "w", encoding="utf-8") as f:
            f.write(js_src)
        mod = load_module()
        old_argv = sys.argv
        sys.argv = ["build_perm_tree.py", self.jsdir, self.outdir]
        try:
            mod.main()
        finally:
            sys.argv = old_argv
        with open(os.path.join(self.outdir, "userRouteAuth.json"), encoding="utf-8") as f:
            return json.load(f)

    def test_aliases_defined_before_user_route_auth_are_resolved(self):
        # 压缩后的 webpack bundle：变量赋值在 userRouteAuth 之前，且同名变量
        # 被重新赋值时以离锚点最近的定义为准
        src = (
            "var o={DASHBOARD:'/dashboard',ALERT_LIST:'/alert/list'};"
            "He=o.STALE;"
            + "var filler='" + "x" * 12000 + "';"
            + "He=o.DASHBOARD,Ke=o.ALERT_LIST;"
            + "t.userRouteAuth={MONITOR:{url:He},ALERT:{url:Ke}},"
        )
        self.write_route_map()
        entries = self.run_tree(src)
        self.assertEqual(entries["MONITOR"]["url"], "/dashboard")
        self.assertEqual(entries["ALERT"]["url"], "/alert/list")

    def test_aliases_defined_after_user_route_auth_still_work(self):
        src = (
            "t.userRouteAuth={MONITOR:{url:He}},"
            "He=o.DASHBOARD;"
        )
        self.write_route_map()
        entries = self.run_tree(src)
        self.assertEqual(entries["MONITOR"]["url"], "/dashboard")


if __name__ == "__main__":
    unittest.main()
