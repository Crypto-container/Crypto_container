import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

import cryptocontainer_files as c


class FileModuleTests(unittest.TestCase):
    def test_file_cannot_be_a_parent_even_with_different_case(self):
        stream = io.BytesIO()
        names = ('Project', 'project/nested/data.txt')
        entries = [
            {'id': f'00000000-0000-0000-0000-{i:012d}', 'path': name, 'size': 1}
            for i, name in enumerate(names)
        ]
        with zipfile.ZipFile(stream, 'w') as archive:
            for name in names:
                archive.writestr(name, b'x')
            archive.writestr(c.INDEX, json.dumps({'version': 1, 'files': entries}))
        with self.assertRaisesRegex(c.ContainerError, 'Файл используется как папка'):
            c.list_files(stream.getvalue(), 'zip')

    def test_roundtrip_all_formats_and_selection(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            source = base / 'project'
            source.mkdir()
            (source / 'one.txt').write_text('hello', encoding='utf8')
            (source / 'empty').mkdir()
            for fmt in c.FORMATS:
                archive = c.pack_files([source], fmt)
                entries = c.list_files(archive, fmt)
                self.assertEqual(entries[0]['path'], 'project/one.txt')
                self.assertEqual(
                    c.search_files(entries, 'ONE')[0]['id'], entries[0]['id']
                )
                dest = base / ('out-' + fmt)
                c.restore_files(archive, fmt, dest, [entries[0]['id']])
                self.assertEqual((dest / 'project' / 'one.txt').read_text(), 'hello')
                with self.assertRaises(c.ContainerError):
                    c.restore_files(archive, fmt, dest)
                dest2 = base / ('all-' + fmt)
                c.restore_files(archive, fmt, dest2)
                self.assertTrue((dest2 / 'project' / 'empty').is_dir())

    def test_reject_unsafe_and_unindexed(self):
        for name in ('../escape', '/absolute', 'C:/evil', 'a\\evil'):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as z:
                z.writestr(name, b'x')
                z.writestr(c.INDEX, json.dumps({'version': 1, 'files': []}))
            with self.assertRaises(c.ContainerError):
                c.list_files(stream.getvalue(), 'zip')
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w') as t:
            info = tarfile.TarInfo('link')
            info.type = tarfile.SYMTYPE
            info.linkname = '../x'
            t.addfile(info)
        with self.assertRaises(c.ContainerError):
            c.list_files(stream.getvalue(), 'tar')

    def test_conflict_and_keyfile(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'a').mkdir()
            (root / 'b').mkdir()
            for d in ('a', 'b'):
                (root / d / 'same').write_text('x')
            with self.assertRaises(c.ContainerError):
                c.pack_files([root / 'a' / 'same', root / 'b' / 'same'])
            key = root / 'key'
            key.write_bytes(bytes(range(100)))
            self.assertEqual(c.read_keyfile(key), bytearray(range(100)))
            key.write_bytes(b'')
            with self.assertRaises(c.ContainerError):
                c.read_keyfile(key)

    def test_verified_write(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'test.enc'
            with self.assertRaises(c.ContainerError):
                c.write_verified_container(path, b'bad', lambda b: False)
            self.assertFalse(path.exists())
            c.write_verified_container(path, b'good', lambda b: b == b'good')
            self.assertEqual(c.read_container(path), b'good')
            with self.assertRaises(c.ContainerError):
                c.write_verified_container(path, b'next', lambda b: True)


if __name__ == '__main__':
    unittest.main()
