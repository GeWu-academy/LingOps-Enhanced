import csv
import importlib.util
import io
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[1] / 'ext' / 'lp_scan_server.py'
spec = importlib.util.spec_from_file_location('lp_scan_server_csv', MODULE)
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


class FakeJob:
    params = {}

    def __init__(self, hosts):
        self._hosts = hosts

    def snapshot(self):
        return {'hosts': self._hosts}


def host(ip='10.0.0.5', title='', server='', service='http', status=200,
         items=None):
    return {
        'ip': ip,
        'ports': [{'port': 80, 'service': service}],
        'web': [{'port': 80, 'status': status, 'title': title, 'server': server}],
        'upload': [{
            'port': 80,
            'score': 'high',
            'items': items or [],
        }],
    }


def rows(hosts):
    return list(csv.reader(io.StringIO(scan.export_csv(FakeJob(hosts)))))


class ExportCsvFormulaTests(unittest.TestCase):
    def test_formula_title_is_neutralized(self):
        out = rows([host(title='=HYPERLINK("http://evil/x","click")')])
        self.assertEqual(out[1][4], '\'=HYPERLINK("http://evil/x","click")')

    def test_plus_and_at_server_are_neutralized(self):
        out = rows([host(server='+cmd|/c calc')])
        self.assertEqual(out[1][5], "'+cmd|/c calc")
        out = rows([host(server='@SUM(1+1)')])
        self.assertEqual(out[1][5], "'@SUM(1+1)")

    def test_leading_tab_and_cr_are_neutralized(self):
        for raw in ('\t=1+1', '\r=1+1'):
            out = rows([host(title=raw)])
            self.assertEqual(out[1][4], "'" + raw)

    def test_minus_leading_cell_is_neutralized_but_numbers_intact(self):
        out = rows([host(service='-2+3')])
        self.assertEqual(out[1][2], "'-2+3")
        self.assertEqual(out[1][1], '80')
        self.assertEqual(out[1][6], '0')

    def test_detail_cell_is_neutralized_when_type_starts_risky(self):
        items = [{'type': '=cmd', 'risk': 'high', 'url': 'http://h/u'}]
        out = rows([host(items=items)])
        self.assertTrue(out[1][8].startswith("'="))

    def test_plain_values_are_untouched(self):
        out = rows([host(title='Login', server='nginx', ip='10.0.0.5')])
        self.assertEqual(out[1][0], '10.0.0.5')
        self.assertEqual(out[1][2], 'http')
        self.assertEqual(out[1][4], 'Login')
        self.assertEqual(out[1][5], 'nginx')


if __name__ == '__main__':
    unittest.main()
