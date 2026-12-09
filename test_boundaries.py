import io
import json
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest.mock import patch

import cryptocontainer_files as c


def archive_with(files, index):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as archive:
        for name, data in files:
            archive.writestr(name, data)
        if index is not None:
            archive.writestr(c.INDEX, json.dumps(index))
    return output.getvalue()


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.entry = {'id': str(uuid.uuid4()), 'path': 'a', 'size': 1}

    def test_bad_indexes_are_rejected(self):
        variants = [
            None, {}, {'version': 2, 'files': []},
            {'version': 1, 'files': []},
            {'version': 1, 'files': [{**self.entry, 'size': 2}]},
            {'version': 1, 'files': [{**self.entry, 'id': 'bad'}]},
            {'version': 1, 'files': [self.entry, self.entry]},
            {'version': 1, 'files': [{**self.entry, 'path': '../a'}]},
        ]
        for index in variants:
            with self.subTest(index=index):
                with self.assertRaises(c.ContainerError):
                    c.list_files(archive_with([('a', b'x')], index), 'zip')

    def test_reject_duplicate_paths_and_windows_names(self):
        for name in ('CON.txt', 'x/../../a', 'C:/x', 'a.', 'a ', 'x//y'):
            with self.subTest(name=name):
                data = archive_with([(name, b'x')], {'version': 1, 'files': []})
                with self.assertRaises(c.ContainerError):
                    c.list_files(data, 'zip')
        data = archive_with([('A', b'x'), ('a', b'x')], {'version': 1, 'files': []})
        with self.assertRaises(c.ContainerError):
            c.list_files(data, 'zip')

    def test_size_limit_in_archive_excludes_index(self):
        data = archive_with([('a', b'12345')], {'version': 1, 'files': [{**self.entry, 'size': 5}]})
        with patch.object(c, 'MAX_TOTAL_SIZE', 4):
            with self.assertRaises(c.ContainerError):
                c.list_files(data, 'zip')

    def test_too_many_directories_rejected_when_packing(self):
        with tempfile.TemporaryDirectory() as td, patch.object(c, 'MAX_FILES', 1):
            root = Path(td) / 'root'
            (root / 'one').mkdir(parents=True)
            (root / 'two').mkdir()
            (root / 'three').mkdir()
            with self.assertRaises(c.ContainerError):
                c.pack_files([root])

    def test_selection_validation_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'source'
            source.mkdir()
            (source / 'a').write_bytes(b'a')
            (source / 'b').write_bytes(b'b')
            for fmt in c.FORMATS:
                archive = c.pack_files([source], fmt)
                files = c.list_files(archive, fmt)
                destination = root / fmt
                with self.assertRaises(c.ContainerError):
                    c.restore_files(archive, fmt, destination, [str(uuid.uuid4())])
                self.assertFalse(destination.exists())
                c.restore_files(archive, fmt, destination, [files[0]['id']])
                self.assertEqual(len(list(destination.rglob('a'))), 1)
                self.assertFalse(list(destination.rglob('b')))
                with self.assertRaises(c.ContainerError):
                    c.restore_files(archive, fmt, destination)

    def test_failed_verification_cleans_temporary_file(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / 'test.enc'
            def fail(data):
                raise RuntimeError('failed')
            with self.assertRaises(RuntimeError):
                c.write_verified_container(dest, b'ciphertext', fail)
            self.assertEqual(list(Path(td).iterdir()), [])

    def test_logs_do_not_contain_paths_or_secrets(self):
        with self.assertLogs(c.logger, level='INFO') as captured:
            with self.assertRaises(FileNotFoundError):
                c.read_keyfile('secret-path-for-test')
        self.assertNotIn('secret-path-for-test', '\n'.join(captured.output))

    def test_reject_broken_archives(self):
        for fmt in c.FORMATS:
            with self.subTest(fmt=fmt):
                with self.assertRaises(c.ContainerError):
                    c.list_files(b'not an archive', fmt)


if __name__ == '__main__':
    unittest.main()
