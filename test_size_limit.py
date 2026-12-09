import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cryptocontainer_files as c


class TotalSizeLimitTests(unittest.TestCase):
    def test_limit_is_one_gibibyte(self):
        self.assertEqual(c.MAX_TOTAL_SIZE, 1024 ** 3)
        self.assertGreater(c.MAX_CONTAINER_SIZE, c.MAX_TOTAL_SIZE)

    def test_reports_entire_excess_before_opening_any_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            folder = root / 'folder'
            folder.mkdir()
            (folder / 'a').write_bytes(b'12345')
            (folder / 'b').write_bytes(b'67890')
            other = root / 'other'
            other.write_bytes(b'abc')
            with (
                patch.object(c, 'MAX_TOTAL_SIZE', 6),
                patch.object(Path, 'open', side_effect=AssertionError('premature read')),
                self.assertRaisesRegex(c.ContainerError, r'13 байт.*7 байт'),
            ):
                c.pack_files([folder, other])

    def test_growth_after_preflight_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'data'
            source.write_bytes(b'123')
            original_open = Path.open

            def grow_then_open(path, mode):
                with original_open(path, 'ab') as writer:
                    writer.write(b'4')
                return original_open(path, mode)

            with (
                patch.object(c, 'MAX_TOTAL_SIZE', 3),
                patch.object(Path, 'open', grow_then_open),
                self.assertRaises(c.ContainerError),
            ):
                c.pack_files([source])

    def test_combined_size_boundary_for_all_formats(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            first, second = root / 'first', root / 'second'
            first.write_bytes(b'123')
            second.write_bytes(b'4567')
            with patch.object(c, 'MAX_TOTAL_SIZE', 7):
                for fmt in c.FORMATS:
                    with self.subTest(format=fmt):
                        archive = c.pack_files([first, second], fmt)
                        entries = c.list_files(archive, fmt)
                        self.assertEqual(sum(e['size'] for e in entries), 7)
                        dest = root / ('restored-' + fmt)
                        c.restore_files(archive, fmt, dest)
                        self.assertEqual((dest / 'first').read_bytes(), b'123')
                        self.assertEqual((dest / 'second').read_bytes(), b'4567')
                        second.write_bytes(b'45678')
                        with self.assertRaises(c.ContainerError):
                            c.pack_files([first, second], fmt)
                        second.write_bytes(b'4567')


if __name__ == '__main__':
    unittest.main()
