import hashlib
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import cryptocontainer_files as c


@unittest.skipUnless(os.environ.get('CRYPTO_LARGE_TESTS') == '1', 'Set CRYPTO_LARGE_TESTS=1')
class LargeFileTests(unittest.TestCase):
    def test_large_roundtrip_all_formats(self):
        size_mib = int(os.environ.get('CRYPTO_LARGE_SIZE_MIB', '128'))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'large.bin'
            hasher = hashlib.sha256()
            # Repeated high-entropy blocks keep the test reproducible and exercise compression.
            block = hashlib.shake_256(b'cryptocontainer-load-test').digest(1024 * 1024)
            with source.open('wb') as file:
                for _ in range(size_mib):
                    file.write(block)
                    hasher.update(block)
            expected_hash = hasher.digest()
            for fmt in c.FORMATS:
                with self.subTest(format=fmt):
                    start = time.perf_counter()
                    archive = c.pack_files([source], fmt)
                    pack_seconds = time.perf_counter() - start
                    entries = c.list_files(archive, fmt)
                    self.assertEqual(len(entries), 1)
                    self.assertEqual(entries[0]['size'], size_mib * 1024 * 1024)
                    output = root / ('restore-' + fmt)
                    start = time.perf_counter()
                    c.restore_files(archive, fmt, output)
                    restore_seconds = time.perf_counter() - start
                    actual = hashlib.sha256()
                    with (output / source.name).open('rb') as file:
                        while chunk := file.read(1024 * 1024):
                            actual.update(chunk)
                    self.assertEqual(actual.digest(), expected_hash)
                    print(f'{fmt}: size={size_mib} MiB archive={len(archive)} bytes '
                          f'pack={pack_seconds:.2f}s restore={restore_seconds:.2f}s', flush=True)
                    del archive

    def test_reject_file_one_byte_above_limit(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'oversized'
            path.touch()
            if os.name == 'nt':
                # Windows может выделить весь гигабайт при обычном truncate.
                subprocess.run(
                    ['fsutil', 'sparse', 'setflag', str(path)],
                    check=False, capture_output=True,
                )
            with path.open('r+b') as file:
                file.seek(c.MAX_TOTAL_SIZE)
                file.write(b'0')
            self.assertEqual(path.stat().st_size, c.MAX_TOTAL_SIZE + 1)
            for fmt in c.FORMATS:
                with self.subTest(format=fmt):
                    with self.assertRaises(c.ContainerError):
                        c.pack_files([path], fmt)


if __name__ == '__main__':
    unittest.main()
