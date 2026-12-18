import tempfile
import unittest
from pathlib import Path

import cryptocontainer_files as c


def paths(query, *names):
    entries = [{'path': name} for name in names]
    return [entry['path'] for entry in c.search_files(entries, query)]


class SearchTests(unittest.TestCase):
    def test_normalization_and_typos(self):
        report = 'Документы/Отчёт за декабрь.pdf'
        for query in ('ОТЧЕТ', 'отче\u0308т', 'отчт', 'отччет', 'атчет', 'отчте',
                      'декабрь отчет', 'декабрь отчт', 'Документы\\'):
            with self.subTest(query=query):
                self.assertEqual(paths(query, report, 'data.bin'), [report])

    def test_masks(self):
        names = ('docs/Отчёт.PDF', 'docs/фото1.jpg', 'фото12.jpg', 'a.tar.gz', 'old.pdf/z')
        for query, expected in [('*.pdf', names[:1]), ('отч*.pdf', names[:1]),
                                ('DOCS\\*.PDF', names[:1]), ('фото?.jpg', names[1:2]),
                                ('*.tar.gz', names[3:4]), ('*.zip', ()), ('*', names)]:
            with self.subTest(query=query):
                self.assertEqual(paths(query, *names), list(expected))

    def test_error_limits(self):
        for size, limit in [(3, 0), (4, 1), (6, 1), (7, 2), (10, 2), (11, 3)]:
            query = 'a' * size
            good = 'b' * limit + query[limit:]
            bad = 'b' * (limit + 1) + query[limit + 1:]
            with self.subTest(size=size):
                self.assertEqual(paths(query, bad, good), [good])

    def test_literal_filters(self):
        for query in ('2025', 'file.txz', 'docs/', 'дата текст'):
            with self.subTest(query=query):
                self.assertEqual(paths(query, '2026/file.txt', 'дата.pdf'), [])

    def test_ranking_and_stable_order(self):
        names = ['отчт.pdf', 'мой отчет.pdf', 'отчет май.txt', 'отчёт.pdf',
                 'отчет', 'отчет.doc']
        self.assertEqual(paths('отчет', *names), [names[i] for i in (4, 3, 5, 2, 1, 0)])
        self.assertEqual(paths('  ', *names), names)
        self.assertEqual(paths('диплмо', 'Диплом.docx'), ['Диплом.docx'])
        self.assertEqual(paths('курсавая', 'Курсовая работа.docx'), ['Курсовая работа.docx'])

    def test_restore_top_match_by_original_id(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            files = [root / 'мой отчет.txt', root / 'Отчёт.txt']
            for i, file in enumerate(files):
                file.write_bytes(bytes([i]))
            for fmt in c.FORMATS:
                with self.subTest(fmt=fmt):
                    opened = c.OpenArchive(c.pack_files(files, fmt), fmt)
                    entries = opened.list_files()
                    before = [dict(e) for e in entries]
                    first = c.search_files(entries, 'отчет')[0]
                    self.assertEqual(entries, before)
                    dest = root / fmt
                    opened.restore_files(dest, [first['id']])
                    self.assertEqual(list(dest.iterdir()), [dest / files[1].name])
                    self.assertEqual((dest / files[1].name).read_bytes(), b'\x01')
