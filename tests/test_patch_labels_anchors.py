import importlib.util
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('patch_labels', TOOLS / 'patch_labels.py')
patch_labels = importlib.util.module_from_spec(spec)
spec.loader.exec_module(patch_labels)

CURRENT_BUNDLE = ''.join([patch_labels.UT_OLD, patch_labels.KT_OLD, patch_labels.ET_OLD,
                          patch_labels.GH_OLD, patch_labels.SRC_OLD,
                          patch_labels.KB_PAGE_OLD, patch_labels.RULE_PAGE_OLD])
DRAFT_BUNDLE = ''.join([patch_labels.UT_OLD, patch_labels.KT_OLD, patch_labels.ET_OLD,
                        patch_labels.GH_DRAFT, patch_labels.SRC_OLD,
                        patch_labels.KB_PAGE_OLD, patch_labels.RULE_PAGE_OLD])


class PatchAnchorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'index-test.js')
        self.old_glob = patch_labels.BUNDLE_GLOB
        patch_labels.BUNDLE_GLOB = os.path.join(self.tmp.name, 'index-*.js')

    def tearDown(self):
        patch_labels.BUNDLE_GLOB = self.old_glob
        self.tmp.cleanup()

    def run_patch(self, source=None, check=False):
        if source is not None:
            with open(self.path, 'w', encoding='utf-8') as fh:
                fh.write(source)
        old_argv = sys.argv
        sys.argv = ['patch_labels.py'] + (['--check'] if check else [])
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                rc = patch_labels.main()
        finally:
            sys.argv = old_argv
        with open(self.path, encoding='utf-8') as fh:
            return rc, out.getvalue(), fh.read()

    def test_current_bundle_with_old_anchor_patches_cleanly(self):
        rc, out, text = self.run_patch(CURRENT_BUNDLE)
        self.assertEqual(rc, 0, out)
        self.assertNotIn('!!', out)
        self.assertIn(patch_labels.GH_NEW, text)
        self.assertNotIn(patch_labels.GH_OLD, text)

    def test_draft_anchor_is_patched_cleanly(self):
        rc, out, text = self.run_patch(DRAFT_BUNDLE)
        self.assertEqual(rc, 0, out)
        self.assertIn(patch_labels.GH_NEW, text)
        self.assertNotIn(patch_labels.GH_DRAFT, text)

    def test_second_run_is_a_noop(self):
        self.run_patch(CURRENT_BUNDLE)
        rc, out, _ = self.run_patch()
        self.assertEqual(rc, 0, out)
        self.assertIn('已是最新', out)

    def test_genuinely_missing_anchor_still_fails(self):
        source = ''.join([patch_labels.KT_OLD, patch_labels.ET_OLD, patch_labels.GH_OLD,
                          patch_labels.SRC_OLD, patch_labels.KB_PAGE_OLD, patch_labels.RULE_PAGE_OLD])
        rc, out, _ = self.run_patch(source)
        self.assertEqual(rc, 1)
        self.assertIn('语言筛选', out)

    def test_check_mode_reports_pending_without_writing(self):
        rc, out, text = self.run_patch(CURRENT_BUNDLE, check=True)
        self.assertEqual(rc, 1)
        self.assertIn('待补标签', out)
        self.assertEqual(text, CURRENT_BUNDLE)


if __name__ == '__main__':
    unittest.main()
