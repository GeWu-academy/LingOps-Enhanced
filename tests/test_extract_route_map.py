import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'artex' / 'skills' / 'api-recon' / 'scripts'
spec = importlib.util.spec_from_file_location('extract_route_map', SCRIPTS / 'extract_route_map.py')
extract_route_map = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extract_route_map)


class ExtractRouteMapTests(unittest.TestCase):
    def run_on(self, files):
        with tempfile.TemporaryDirectory() as directory:
            jsdir = Path(directory, 'js')
            outdir = Path(directory, 'out')
            jsdir.mkdir()
            for name, text in files.items():
                Path(jsdir, name).write_text(text)
            old_argv = extract_route_map.sys.argv
            extract_route_map.sys.argv = ['extract_route_map.py', str(jsdir), str(outdir)]
            try:
                extract_route_map.main()
            finally:
                extract_route_map.sys.argv = old_argv
            return json.loads(Path(outdir, 'route_map.json').read_text())

    def test_routes_spread_over_chunks_are_merged(self):
        # 回归：以前只取命中最多单个 chunk，其余 chunk 的路由整段丢失
        routes = self.run_on({
            'a.js': 'routeMap={DASHBOARD:{name:"dashboard",link:"/dashboard"},'
                    'MONITOR:{name:"monitor",link:"/monitor"}};',
            'b.js': 'routeLink={AGENT:{name:"agent",link:"/agent"}};',
        })
        self.assertEqual(sorted(routes), ['AGENT', 'DASHBOARD', 'MONITOR'])
        self.assertEqual(routes['AGENT']['link'], '/agent')

    def test_duplicate_key_keeps_first_definition(self):
        routes = self.run_on({
            'a.js': 'routeMap={MONITOR:{name:"monitor",link:"/monitor"}};',
            'b.js': 'routeLink={MONITOR:{name:"old-monitor",link:"/old-monitor"}};',
        })
        self.assertEqual(routes['MONITOR']['link'], '/monitor')

    def test_no_match_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            jsdir = Path(directory, 'js')
            outdir = Path(directory, 'out')
            jsdir.mkdir()
            Path(jsdir, 'a.js').write_text('var x = 1;')
            old_argv = extract_route_map.sys.argv
            extract_route_map.sys.argv = ['extract_route_map.py', str(jsdir), str(outdir)]
            try:
                with self.assertRaises(SystemExit):
                    extract_route_map.main()
            finally:
                extract_route_map.sys.argv = old_argv


if __name__ == '__main__':
    unittest.main()
