import importlib.util
from pathlib import Path
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'ext' / 'tools'
spec = importlib.util.spec_from_file_location('make_patch', TOOLS / 'make_patch.py')
make_patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_patch)


class MakePatchTests(unittest.TestCase):
    def apply_patch(self, original, updated, allow_delete=False):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'src'
            fixed = Path(directory) / 'fixed'
            source.mkdir()
            fixed.mkdir()
            for root, files in [(source, original), (fixed, updated)]:
                for name, content in files.items():
                    payload = content.encode('utf-8') if isinstance(content, str) else content
                    (root / name).write_bytes(payload)
            patch, changes = make_patch.build_patch(str(source), str(fixed), allow_delete)
            self.assertTrue(changes)
            checked, message = make_patch.self_check(str(source), patch)
            self.assertTrue(checked, message)
            applied, strip, message = make_patch.apply_to(str(source), patch)
            self.assertTrue(applied, message)
            self.assertEqual(strip, 1)
            expected = {
                name: content.encode('utf-8') if isinstance(content, str) else content
                for name, content in updated.items()
            }
            self.assertEqual({f.name: f.read_bytes() for f in source.iterdir()}, expected)

    def test_add_empty_file_is_valid_and_creates_file(self):
        self.apply_patch({'keep.txt': 'keep\n'}, {'keep.txt': 'keep\n', 'empty.txt': ''})

    def test_delete_empty_file_is_valid_and_removes_file(self):
        self.apply_patch({'empty.txt': '', 'keep.txt': 'keep\n'}, {'keep.txt': 'keep\n'}, True)

    def test_truncate_existing_file_is_not_a_deletion(self):
        self.apply_patch({'empty.txt': 'old\n'}, {'empty.txt': ''})

    def test_nonempty_new_file_without_final_newline(self):
        self.apply_patch({}, {'value.txt': 'value'})

    def test_control_like_content_keeps_crlf(self):
        self.apply_patch({'value.txt': b'-- old\r\nkeep\r\n'},
                         {'value.txt': b'++ new\r\nkeep\r\n'})

    def test_control_like_content_without_final_newline(self):
        self.apply_patch({'value.txt': b'-- old'}, {'value.txt': b'++ new'})

    def test_new_control_like_file_without_final_newline(self):
        self.apply_patch({}, {'value.txt': b'+++ payload'})

    def test_deleted_control_like_file_without_final_newline(self):
        self.apply_patch({'value.txt': b'--- payload'}, {}, allow_delete=True)


if __name__ == '__main__':
    unittest.main()
