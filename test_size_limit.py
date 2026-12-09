import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cryptocontainer_files as c


class TotalSizeLimitTests(unittest.TestCase):
    def test_limit_is_one_gibibyte(self):
        self.assertEqual(c.MAX_TOTAL_SIZE, 1024 ** 3)
        self.assertGreater(c.MAX_CONTAINER_SIZE, c.MAX_TOTAL_SIZE)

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
