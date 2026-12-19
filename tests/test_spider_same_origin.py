import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'artex' / 'skills' / 'api-recon' / 'scripts'
spec = importlib.util.spec_from_file_location('spider_mpa', SCRIPTS / 'spider_mpa.py')
spider = importlib.util.module_from_spec(spec)
spec.loader.exec_module(spider)


class SpiderSameOriginTests(unittest.TestCase):
    def run_crawl(self, base, html):
        fetched = []

        def fake_fetch(url, cookie):
            fetched.append((url, cookie))
            return html, 'text/html'

        old_fetch, old_argv = spider.fetch, sys.argv
        spider.fetch = fake_fetch
        sys.argv = ['spider_mpa.py', base, tempfile.mkdtemp(),
                    '--max', '20', '--depth', '2', '--delay', '0', '--cookie', 'sid=SECRET']
        try:
            with redirect_stdout(io.StringIO()):
                spider.main()
        finally:
            spider.fetch = old_fetch
            sys.argv = old_argv
        return [url for url, _ in fetched], fetched

    def test_lookalike_host_is_not_crawled(self):
        urls, fetched = self.run_crawl(
            'https://target.test',
            '<a href="https://target.test.evil.example/x">e</a>'
            '<a href="https://target.test/ok">o</a>')
        self.assertIn('https://target.test/ok', urls)
        self.assertNotIn('https://target.test.evil.example/x', urls)
        self.assertEqual(len(fetched), 2)
        for url, cookie in fetched:
            self.assertTrue(url.startswith('https://target.test'), url)
            self.assertEqual(cookie, 'sid=SECRET')

    def test_explicit_default_port_still_matches(self):
        urls, _ = self.run_crawl('https://target.test:443',
                                 '<a href="https://target.test/ok">o</a>')
        self.assertIn('https://target.test/ok', urls)

    def test_unparsable_port_link_is_skipped(self):
        urls, _ = self.run_crawl('https://target.test',
                                 '<a href="https://target.test:bad/x">b</a>')
        self.assertEqual(urls, ['https://target.test'])


if __name__ == '__main__':
    unittest.main()
