import io
import json
import os
import random
import stat
import tarfile
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest import mock

import cryptocontainer_files as c


def make_archive(fmt, records, index):
    output = io.BytesIO()
    all_records = list(records)
    if index is not None:
        all_records.append((c.INDEX, json.dumps(index).encode()))
    if fmt == 'zip':
        with zipfile.ZipFile(output, 'w') as archive:
            for name, data in all_records:
                archive.writestr(name, data)
    else:
        with tarfile.open(
            fileobj=output, mode='w:gz' if fmt == 'tar.gz' else 'w:'
        ) as archive:
            for name, data in all_records:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


class ArchiveMatrixTests(unittest.TestCase):
    def setUp(self):
        self.id = str(uuid.uuid4())
        self.entry = {'id': self.id, 'path': 'a.txt', 'size': 1}

    def test_index_validation_matrix(self):
        valid = self.entry
        variants = [
            None,
            {},
            [],
            {'version': 0, 'files': []},
            {'version': 1, 'files': {}},
            {'version': 1, 'files': [None]},
            {'version': 1, 'files': [{**valid, 'id': None}]},
            {'version': 1, 'files': [{**valid, 'id': 'bad'}]},
            {'version': 1, 'files': [{**valid, 'id': self.id.upper()}]},
            {'version': 1, 'files': [{**valid, 'size': True}]},
            {'version': 1, 'files': [{**valid, 'size': -1}]},
            {'version': 1, 'files': [{**valid, 'size': 2}]},
            {'version': 1, 'files': [{**valid, 'path': 'absent'}]},
            {'version': 1, 'files': [valid, valid]},
            {'version': 1, 'files': []},
        ]
        for fmt in c.FORMATS:
            for index in variants:
                with self.subTest(format=fmt, index=index):
                    data = make_archive(fmt, [('a.txt', b'x')], index)
                    with self.assertRaises(c.ContainerError):
                        c.list_files(data, fmt)

    def test_unsafe_path_matrix(self):
        paths = [
            '/absolute',
            '../escape',
            'a/../b',
            'a//b',
            './a',
            'C:/x',
            'a\\b',
            'CON',
            'aux.txt',
            'dir/LPT1.txt',
            'trailing.',
            'trailing ',
        ]
        for fmt in c.FORMATS:
            for path in paths:
                with self.subTest(format=fmt, path=path):
                    archive = make_archive(
                        fmt, [(path, b'x')], {'version': 1, 'files': []}
                    )
                    with self.assertRaises(c.ContainerError):
                        c.list_files(archive, fmt)

    def test_archive_file_count_and_size_limits(self):
        for fmt in c.FORMATS:
            data = make_archive(
                fmt, [('a.txt', b'x')], {'version': 1, 'files': [self.entry]}
            )
            with self.subTest(format=fmt), mock.patch.object(c, 'MAX_TOTAL_SIZE', 0):
                with self.assertRaises(c.ContainerError):
                    c.list_files(data, fmt)
            with self.subTest(format=fmt), mock.patch.object(c, 'MAX_INDEX_SIZE', 2):
                with self.assertRaises(c.ContainerError):
                    c.list_files(data, fmt)
            with (
                self.subTest(format=fmt),
                mock.patch.object(c, 'MAX_CONTAINER_SIZE', 2),
            ):
                with self.assertRaises(c.ContainerError):
                    c.list_files(data, fmt)

    def test_tar_links_and_special_files(self):
        for fmt in ('tar', 'tar.gz'):
            for kind in (
                tarfile.SYMTYPE,
                tarfile.LNKTYPE,
                tarfile.FIFOTYPE,
                tarfile.CHRTYPE,
            ):
                with self.subTest(format=fmt, kind=kind):
                    out = io.BytesIO()
                    with tarfile.open(
                        fileobj=out, mode='w:gz' if fmt == 'tar.gz' else 'w:'
                    ) as archive:
                        info = tarfile.TarInfo('bad')
                        info.type = kind
                        info.linkname = '../outside'
                        archive.addfile(info)
                    with self.assertRaises(c.ContainerError):
                        c.list_files(out.getvalue(), fmt)

    def test_zip_symlink(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            info = zipfile.ZipInfo('link')
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, '../outside')
        with self.assertRaises(c.ContainerError):
            c.list_files(out.getvalue(), 'zip')

    def test_truncated_archives(self):
        for fmt in c.FORMATS:
            data = make_archive(
                fmt, [('a.txt', b'x')], {'version': 1, 'files': [self.entry]}
            )
            with self.subTest(fmt=fmt), self.assertRaises(c.ContainerError):
                c.list_files(data[:30], fmt)

    def test_randomized_roundtrip_and_selection(self):
        rng = random.Random(9384)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'проект'
            source.mkdir()
            expected = {}
            for n in range(35):
                name = f'папка{n % 5}/файл{n}.bin'
                data = rng.randbytes(n * 7)
                file = source / name
                file.parent.mkdir(exist_ok=True)
                file.write_bytes(data)
                expected[f'проект/{name}'] = data
            for fmt in c.FORMATS:
                with self.subTest(format=fmt):
                    archive = c.pack_files([source], fmt)
                    entries = c.list_files(archive, fmt)
                    self.assertEqual({e['path'] for e in entries}, set(expected))
                    self.assertEqual(len({e['id'] for e in entries}), len(expected))
                    selected = entries[::3]
                    target = root / ('output-' + fmt)
                    c.restore_files(archive, fmt, target, [e['id'] for e in selected])
                    self.assertEqual(
                        {
                            str(p.relative_to(target)).replace(os.sep, '/')
                            for p in target.rglob('*')
                            if p.is_file()
                        },
                        {e['path'] for e in selected},
                    )
                    for entry in selected:
                        self.assertEqual(
                            (target / entry['path']).read_bytes(),
                            expected[entry['path']],
                        )


class FileOperationTests(unittest.TestCase):
    def test_pack_input_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            file = root / 'a'
            file.write_bytes(b'123')
            for paths in ([], [root / 'missing'], [file, file]):
                with (
                    self.subTest(paths=paths),
                    self.assertRaises((c.ContainerError, OSError)),
                ):
                    c.pack_files(paths)
            with self.assertRaises(c.ContainerError):
                c.pack_files([file], 'rar')
            with mock.patch.object(c, 'MAX_TOTAL_SIZE', 2):
                with self.assertRaises(c.ContainerError):
                    c.pack_files([file])
            with mock.patch.object(c, 'MAX_INDEX_SIZE', 1):
                with self.assertRaises(c.ContainerError):
                    c.pack_files([file])

    def test_keyfile_limits(self):
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / 'key'
            with mock.patch.object(c, 'MAX_KEYFILE_SIZE', 4):
                for data in (b'', b'12345'):
                    key.write_bytes(data)
                    with self.assertRaises(c.ContainerError):
                        c.read_keyfile(key)
                key.write_bytes(b'1234')
                self.assertEqual(c.read_keyfile(key), bytearray(b'1234'))

    def test_empty_directory_and_empty_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'source'
            (source / 'emptydir').mkdir(parents=True)
            (source / 'emptyfile').touch()
            for fmt in c.FORMATS:
                archive = c.pack_files([source], fmt)
                entries = c.list_files(archive, fmt)
                self.assertEqual(entries[0]['size'], 0)
                c.restore_files(archive, fmt, root / fmt)
                self.assertTrue((root / fmt / 'source' / 'emptydir').is_dir())
                self.assertEqual(
                    (root / fmt / 'source' / 'emptyfile').read_bytes(), b''
                )

    def test_verify_requires_true_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as td:
            for value in (False, None, 1, 'yes'):
                with self.subTest(value=value):
                    dest = Path(td) / 'output'
                    with self.assertRaises(c.ContainerError):
                        c.write_verified_container(
                            dest, b'data', lambda _, result=value: result
                        )
                    self.assertEqual(list(Path(td).iterdir()), [])

    def test_restore_failure_rolls_back_created_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'source'
            source.mkdir()
            (source / 'a').write_bytes(b'a')
            (source / 'b').write_bytes(b'b')
            archive = c.pack_files([source])
            original_open = Path.open

            def failing_open(path, mode='r', *args, **kwargs):
                if path.name == 'b' and mode == 'xb':
                    raise OSError('simulated failure')
                return original_open(path, mode, *args, **kwargs)

            with mock.patch.object(Path, 'open', failing_open):
                with self.assertRaises(OSError):
                    c.restore_files(archive, 'zip', root / 'output')
            self.assertFalse((root / 'output' / 'source' / 'a').exists())

    def test_symlinks_rejected_when_supported(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'real'
            source.write_bytes(b'data')
            link = root / 'link'
            try:
                link.symlink_to(source)
            except OSError:
                self.skipTest('Creating symbolic links is unavailable')
            with self.assertRaises(c.ContainerError):
                c.pack_files([link])
            with self.assertRaises(c.ContainerError):
                c.read_keyfile(link)


if __name__ == '__main__':
    unittest.main()
