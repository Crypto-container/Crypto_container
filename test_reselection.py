import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import cryptocontainer_files as c


class ReselectionTests(unittest.TestCase):
    def test_edit_twice_then_pack_exact_limit(self):
        with tempfile.TemporaryDirectory() as td, patch.object(c, 'MAX_TOTAL_SIZE', 3):
            a, b = Path(td) / 'a', Path(td) / 'b'
            a.write_bytes(b'123')
            b.write_bytes(b'4567')
            for fmt in c.FORMATS:
                with self.subTest(format=fmt):
                    edit = Mock(side_effect=[[b], [a]])
                    archive = c.pack_with_reselection([a, b], edit, fmt)
                    self.assertEqual([call.args[0] for call in edit.call_args_list], [(a, b), (b,)])
                    self.assertIn('4 байт', edit.call_args_list[0].args[1])
                    self.assertEqual([e['path'] for e in c.list_files(archive, fmt)], ['a'])

    def test_cancel_after_limit_or_pack_without_prompt(self):
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / 'a'
            a.write_bytes(b'123')
            edit = Mock()
            self.assertIsInstance(c.pack_with_reselection([a], edit), bytes)
            edit.assert_not_called()
            with patch.object(c, 'MAX_TOTAL_SIZE', 2):
                for answer in (None, []):
                    self.assertIsNone(c.pack_with_reselection([a], lambda *_, result=answer: result))
            self.assertEqual(a.read_bytes(), b'123')

    def test_unrelated_error_is_propagated(self):
        edit = Mock()
        with self.assertRaises(c.ContainerError):
            c.pack_with_reselection([], edit, 'unsupported')
        edit.assert_not_called()
