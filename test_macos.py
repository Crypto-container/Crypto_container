import sys
import tempfile
import unittest
from pathlib import Path

import cryptocontainer_files as c


@unittest.skipUnless(sys.platform == 'darwin', 'macOS system aliases')
class MacPathTests(unittest.TestCase):
    def test_roundtrip_under_tmp_and_rejection_of_user_directory_link(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as td:
            root = Path(td)
            original = root / 'source'
            original.mkdir()
            (original / 'data').write_bytes(b'macOS')
            archive = c.pack_files([original])
            c.restore_files(archive, 'zip', root / 'out')
            self.assertEqual((root / 'out' / 'source' / 'data').read_bytes(), b'macOS')
            alias = root / 'user-link'
            alias.symlink_to(original, target_is_directory=True)
            with self.assertRaises(c.ContainerError):
                c.pack_files([alias / 'data'])
