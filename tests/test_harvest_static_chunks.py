import importlib.util
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'artex' / 'skills' / 'api-recon' / 'scripts'
spec = importlib.util.spec_from_file_location('harvest_static', SCRIPTS / 'harvest_static.py')
harvest_static = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harvest_static)

BASE = 'https://app.test/'
TWO_CHUNKS_HTML = ('<html><script src="https://cdn1.test/static/js/app.js"></script>'
                   '<script src="https://cdn2.test/static/js/app.js"></script></html>')
TWO_CHUNKS = {
    'https://cdn1.test/static/js/app.js': "fetch('/api/from-cdn1/x')",
    'https://cdn2.test/static/js/app.js': "fetch('/api/from-cdn2/y')",
}


class ChunkFilenameTests(unittest.TestCase):
    def harvest(self, html, chunks):
        calls = []

        def fake_fetch(url, binary=False):
            calls.append(url)
            if url.rstrip('/') == 'https://app.test':
                return (html.encode('utf-8'), 200) if binary else (html, 200)
            if binary and url in chunks:
                return chunks[url].encode('utf-8'), 200
            return (b'', 404) if binary else ('', 404)

        outdir = tempfile.mkdtemp()
        old_fetch, old_argv = harvest_static.fetch, sys.argv
        harvest_static.fetch = fake_fetch
        sys.argv = ['harvest_static.py', BASE, outdir]
        try:
            with redirect_stdout(io.StringIO()):
                harvest_static.main()
        finally:
            harvest_static.fetch = old_fetch
            sys.argv = old_argv
        with open(os.path.join(outdir, 'api_static.txt'), encoding='utf-8') as fh:
            api = [line for line in fh.read().split('\n') if line]
        return api, os.listdir(os.path.join(outdir, 'js')), calls

    def test_same_basename_chunks_from_different_hosts_are_all_scanned(self):
        api, files, _ = self.harvest(TWO_CHUNKS_HTML, TWO_CHUNKS)
        self.assertIn('/api/from-cdn1/x', api)
        self.assertIn('/api/from-cdn2/y', api)
        self.assertEqual(len(files), 2, files)

    def test_duplicate_script_url_is_downloaded_once(self):
        html = '<html><script src="https://cdn1.test/static/js/app.js"></script>' * 2 + '</html>'
        api, files, calls = self.harvest(
            html, {'https://cdn1.test/static/js/app.js': "fetch('/api/only/z')"})
        self.assertEqual(api, ['/api/only/z'])
        self.assertEqual(files, ['app.js'])
        self.assertEqual(calls.count('https://cdn1.test/static/js/app.js'), 1)


if __name__ == '__main__':
    unittest.main()
