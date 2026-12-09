import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cryptocontainer_files as c


class OpenArchiveTests(unittest.TestCase):
    def test_selection_reuses_validated_data_and_keeps_paths_private(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            first, second = root / 'one', root / 'two'
            first.write_bytes(b'1')
            second.write_bytes(b'2')
            for fmt in c.FORMATS:
                archive = c.pack_files([first, second], fmt)
                with self.subTest(fmt=fmt), patch.object(c, '_read_archive', wraps=c._read_archive) as read:
                    opened = c.OpenArchive(archive, fmt)
                    entry = opened.list_files()[0]
                    entry['path'] = 'edited'
                    selected = root / fmt
                    opened.restore_files(selected, [entry['id']])
                    self.assertEqual(list(selected.iterdir()), [selected / 'one'])
                    self.assertEqual((selected / 'one').read_bytes(), b'1')
                    with self.assertRaises(c.ContainerError):
                        opened.restore_files(selected)
                    read.assert_called_once()

    def test_invalid_archive_cannot_be_opened(self):
        with self.assertRaises(c.ContainerError):
            c.OpenArchive(b'invalid', 'zip')
