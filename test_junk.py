import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptocontainer_files import (
    FORMATS, MAX_TOTAL_SIZE, ContainerError, OpenArchive, add_junk, create_junk, remove_junk,
)


class JunkTests(unittest.TestCase):
    def test_round_trip(self):
        from cryptocontainer_files import pack_files

        with TemporaryDirectory() as folder:
            source = Path(folder) / 'Junk'
            source.write_bytes(b'user data')
            for fmt in FORMATS:
                archive = pack_files([source], fmt)
                for size in (0, 1, 4096):
                    with self.subTest(fmt=fmt, size=size):
                        data = add_junk(archive, size)
                        self.assertEqual(len(data), len(archive) + size + 12)
                        self.assertEqual(remove_junk(data), archive)
                        buffer = bytearray(data)
                        self.assertIs(remove_junk(buffer), buffer)
                        self.assertEqual(buffer, archive)
                        entries = OpenArchive(buffer, fmt).list_files()
                        self.assertEqual([e['path'] for e in entries], ['Junk'])
            self.assertEqual(source.read_bytes(), b'user data')

    def test_block(self):
        block = create_junk(123)
        self.assertEqual(block['id'], 'Junk')
        self.assertEqual(len(block['data']), 123)
        self.assertNotIn('path', block)

    def test_invalid_sizes_and_trailer(self):
        for size in (-1, MAX_TOTAL_SIZE):
            with self.assertRaises(ContainerError):
                add_junk(b'archive', size)
        for data in (b'', b'a' + bytes(12), b'aJunk' + (1).to_bytes(8, 'big')):
            with self.assertRaises(ContainerError):
                remove_junk(data)
