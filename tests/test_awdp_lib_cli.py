import importlib.util
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('awdp_lib', TOOLS / 'awdp_lib.py')
awdp_lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(awdp_lib)


class AwdpLibCliTests(unittest.TestCase):
    def run_main(self, argv):
        saved = sys.argv
        sys.argv = ['awdp_lib.py'] + argv
        try:
            awdp_lib.main()
        finally:
            sys.argv = saved

    def test_missing_db_is_rejected_without_creating_file(self):
        with tempfile.TemporaryDirectory() as directory:
            db = os.path.join(directory, 'typo.db')
            with self.assertRaises(SystemExit) as caught:
                self.run_main(['stats', '--db', db])
            self.assertNotEqual(caught.exception.code, 0)
            self.assertFalse(os.path.exists(db))

    def test_stats_reports_tables_instead_of_sqlite_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            db = os.path.join(directory, 'empty.db')
            sqlite3.connect(db).close()
            con = awdp_lib.connect(db)
            try:
                with self.assertRaises(LookupError) as caught:
                    awdp_lib.stats(con)
            finally:
                con.close()
            self.assertIn('break_payloads', str(caught.exception))

    def test_stats_counts_initialized_tables(self):
        with tempfile.TemporaryDirectory() as directory:
            db = os.path.join(directory, 'ok.db')
            con = sqlite3.connect(db)
            try:
                for table in awdp_lib.TABLES:
                    con.execute('create table %s (id integer)' % table)
                con.commit()
                self.assertEqual(set(awdp_lib.stats(con)), set(awdp_lib.TABLES))
                self.assertTrue(all(v == 0 for v in awdp_lib.stats(con).values()))
            finally:
                con.close()


if __name__ == '__main__':
    unittest.main()
