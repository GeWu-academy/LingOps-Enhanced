import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / 'patch-artex-admin.py'
spec = importlib.util.spec_from_file_location('patch_artex_admin', SCRIPT)
patch_artex_admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(patch_artex_admin)


class PatchArtexRollbackTests(unittest.TestCase):
    def make_binary(self, path):
        data = bytearray(patch_artex_admin.OFF_SUB + 5)
        login = b'api.login("ARTEX", $p); '
        data[100:100 + len(login)] = login
        data[patch_artex_admin.OFF_SUB:patch_artex_admin.OFF_SUB + 5] = b'ARTEX'
        for off, word in zip(patch_artex_admin.OFF_CMP,
                             patch_artex_admin.encode_imm(b'ARTEX')):
            data[off:off + 4] = struct.pack('<I', word)
        path.write_bytes(data)
        return bytes(data)

    def test_codesign_failure_restores_original_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'artex'
            original = self.make_binary(binary)
            failed = subprocess.CompletedProcess(['codesign'], 1, '', 'signing failed')
            with mock.patch.object(patch_artex_admin, 'BIN', str(binary)), \
                    mock.patch.object(patch_artex_admin.sys, 'platform', 'darwin'), \
                    mock.patch.object(patch_artex_admin.sys, 'argv', [str(SCRIPT)]), \
                    mock.patch.object(patch_artex_admin.subprocess, 'run', return_value=failed):
                result = patch_artex_admin.main()
            self.assertEqual(result, 1)
            self.assertEqual(binary.read_bytes(), original)

    def test_successful_codesign_keeps_patched_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'artex'
            self.make_binary(binary)
            signed = subprocess.CompletedProcess(['codesign'], 0, '', '')
            with mock.patch.object(patch_artex_admin, 'BIN', str(binary)), \
                    mock.patch.object(patch_artex_admin.sys, 'platform', 'darwin'), \
                    mock.patch.object(patch_artex_admin.sys, 'argv', [str(SCRIPT)]), \
                    mock.patch.object(patch_artex_admin.subprocess, 'run', return_value=signed):
                result = patch_artex_admin.main()
            self.assertEqual(result, 0)
            self.assertEqual(binary.read_bytes()[patch_artex_admin.OFF_SUB:
                                                patch_artex_admin.OFF_SUB + 5], b'admin')


if __name__ == '__main__':
    unittest.main()
