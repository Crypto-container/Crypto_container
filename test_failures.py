import io
import json
import random
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest import mock

import cryptocontainer_files as c


class FailureTests(unittest.TestCase):
    def test_bad_zip_crc_does_not_restore_data(self):
        ident = str(uuid.uuid4())
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('file', b'UNIQUE_CONTENT')
            archive.writestr(
                c.INDEX,
                json.dumps(
                    {'version': 1, 'files': [{'id': ident, 'path': 'file', 'size': 14}]}
                ),
            )
        corrupted = stream.getvalue().replace(b'UNIQUE_CONTENT', b'CORRUPTCONTENT', 1)
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / 'restore'
            with self.assertRaises(c.ContainerError):
                c.restore_files(corrupted, 'zip', dest)
            self.assertFalse(dest.exists())

    def test_container_limits_and_verification(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            file = root / 'container'
            file.write_bytes(b'')
            with self.assertRaises(c.ContainerError):
                c.read_container(file)
            file.write_bytes(b'12345')
            with mock.patch.object(c, 'MAX_CONTAINER_SIZE', 4):
                with self.assertRaises(c.ContainerError):
                    c.read_container(file)
                with self.assertRaises(c.ContainerError):
                    c.write_verified_container(root / 'out', b'12345', lambda _: True)
            calls = []
            c.write_verified_container(
                root / 'ok', b'abc', lambda data: calls.append(data) or True
            )
            self.assertEqual(calls, [b'abc'])
            self.assertEqual(c.read_container(root / 'ok'), b'abc')

    def test_publish_failure_removes_temp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with mock.patch.object(c.os, 'link', side_effect=OSError('link failed')):
                with self.assertRaises(OSError):
                    c.write_verified_container(root / 'out', b'abc', lambda _: True)
            self.assertEqual(list(root.iterdir()), [])

    def test_random_invalid_archives_are_rejected(self):
        rng = random.Random(2026)
        for fmt in c.FORMATS:
            for n in range(25):
                with self.subTest(format=fmt, n=n):
                    with self.assertRaises(c.ContainerError):
                        c.list_files(rng.randbytes(n * 7), fmt)

    def test_index_file_is_never_restored(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'file'
            source.write_bytes(b'abc')
            for fmt in c.FORMATS:
                archive = c.pack_files([source], fmt)
                target = root / fmt
                restored = c.restore_files(archive, fmt, target)
                self.assertEqual(len(restored), 1)
                self.assertFalse((target / c.INDEX).exists())

    def test_search_is_case_insensitive_and_does_not_mutate(self):
        entries = [
            {'id': '1', 'path': 'Фото/Отпуск.JPG', 'size': 4},
            {'id': '2', 'path': 'docs/other.txt', 'size': 3},
        ]
        before = [dict(entry) for entry in entries]
        self.assertEqual(c.search_files(entries, 'ОТПУСК'), [entries[0]])
        self.assertEqual(c.search_files(entries, 'missing'), [])
        self.assertEqual(c.search_files(entries, ''), entries)
        self.assertEqual(entries, before)


if __name__ == '__main__':
    unittest.main()
