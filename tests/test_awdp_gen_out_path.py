#!/usr/bin/env python3
"""awdp-lib-gen/gen1..gen4 的输出目录必须相对仓库定位，不能写死维护者的本机路径。"""
import ast
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENDIR = os.path.join(ROOT, "ext", "tools", "awdp-lib-gen")
EXPECTED = os.path.join(ROOT, "ext", "tools", "awdp-lib-extra")


def out_value(path):
    """从源码依次求值 HERE/ROOT/OUT 赋值，不执行脚本其余部分（结尾会写文件）。"""
    with open(path, encoding="utf-8") as f:
        source = f.read()
    tree = ast.parse(source, path)
    ns = {"os": os, "__file__": path}
    expr = None
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            continue
        name = node.targets[0].id
        if name not in ("HERE", "ROOT", "OUT"):
            continue
        value = eval(ast.get_source_segment(source, node.value), ns)
        ns[name] = value
        if name == "OUT":
            expr = ast.get_source_segment(source, node.value)
    assert expr is not None, "%s 没有顶层 OUT 赋值" % path
    return expr, ns["OUT"]


class GenOutPathTest(unittest.TestCase):
    def test_out_is_repo_relative(self):
        for n in (1, 2, 3, 4):
            p = os.path.join(GENDIR, "gen%d.py" % n)
            src, value = out_value(p)
            self.assertNotIn("/Users/", src, "gen%d.py 的 OUT 写死了本机绝对路径：%s" % (n, src))
            self.assertEqual(os.path.realpath(value), os.path.realpath(EXPECTED),
                             "gen%d.py 的 OUT 未指向仓库内的 awdp-lib-extra" % n)


if __name__ == "__main__":
    unittest.main()
