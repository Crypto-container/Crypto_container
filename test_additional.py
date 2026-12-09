import io
import json
import struct
import tempfile
import threading
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest.mock import patch

import cryptocontainer_files as c


class AdditionalTests(unittest.TestCase):
    def test_reserved_index_name_at_root(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / c.INDEX
            path.write_bytes(b'file')
            with self.assertRaises(c.ContainerError):
                c.pack_files([path])

    def test_exact_file_size_limit_is_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'data'
            path.write_bytes(b'1234')
            with patch.object(c, 'MAX_TOTAL_SIZE', 4):
                for fmt in c.FORMATS:
                    with self.subTest(fmt=fmt):
                        archive = c.pack_files([path], fmt)
                        self.assertEqual(c.list_files(archive, fmt)[0]['size'], 4)

    def test_corrupted_deflate_stream(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr('file', b'hello' * 100)
            z.writestr(
                c.INDEX,
                json.dumps(
                    {
                        'version': 1,
                        'files': [
                            {'id': str(uuid.uuid4()), 'path': 'file', 'size': 500}
                        ],
                    }
                ),
            )
        damaged = bytearray(out.getvalue())
        # Change the first deflate block to the reserved block type.
        filename_length, extra_length = struct.unpack_from('<HH', damaged, 26)
        offset = 30 + filename_length + extra_length
        damaged[offset] = (damaged[offset] & 0xF9) | 0x06
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / 'dest'
            with self.assertRaises(c.ContainerError):
                c.restore_files(bytes(damaged), 'zip', dest)
            self.assertFalse(dest.exists())

    def test_version_boolean_rejected(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr(c.INDEX, json.dumps({'version': True, 'files': []}))
        with self.assertRaises(c.ContainerError):
            c.list_files(out.getvalue(), 'zip')

    def test_publish_race_preserves_competing_file(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'container'

            def verify(data):
                target.write_bytes(b'other writer')
                return True

            with self.assertRaises(FileExistsError):
                c.write_verified_container(target, b'new container', verify)
            self.assertEqual(target.read_bytes(), b'other writer')
            self.assertEqual(list(Path(td).iterdir()), [target])

    def test_concurrent_container_creation_has_one_winner(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'container'
            barrier = threading.Barrier(2)
            results = []

            def verify(data):
                barrier.wait(timeout=10)
                return True

            def create(data):
                try:
                    c.write_verified_container(target, data, verify)
                    results.append('success')
                except FileExistsError:
                    results.append('exists')

            threads = [
                threading.Thread(target=create, args=(data,))
                for data in (b'first', b'second')
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=15)
            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertCountEqual(results, ['success', 'exists'])
            self.assertIn(target.read_bytes(), (b'first', b'second'))
            self.assertEqual(list(Path(td).iterdir()), [target])

    def test_empty_selection_restores_no_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'source'
            source.write_bytes(b'abc')
            archive = c.pack_files([source])
            dest = root / 'dest'
            self.assertEqual(c.restore_files(archive, 'zip', dest, []), [])
            self.assertEqual(list(dest.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
