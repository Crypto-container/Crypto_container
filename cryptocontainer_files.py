"""Упаковывает файлы, проверяет индекс и восстанавливает данные контейнера.

Модуль работает с архивами в памяти. Шифрование и проверку подлинности
выполняет вызывающий код. Перед открытием архива из контейнера проверьте
подлинность данных, расшифруйте их и для режима paranoid удалите заполнение.

"""

from __future__ import annotations

import fnmatch
import functools
import io
import json
import logging
import os
import re
import stat
import struct
import sys
import tarfile
import tempfile
import unicodedata
import uuid
import zipfile
import zlib
from pathlib import Path

INDEX = '.cryptocontainer-index.json'
MAX_TOTAL_SIZE = 1024 * 1024 * 1024
MAX_FILES = 10000
MAX_KEYFILE_SIZE = 16 * 1024 * 1024
# Запас для индекса, заголовков архивов и метаданных криптомодуля.
MAX_CONTAINER_SIZE = MAX_TOTAL_SIZE + 256 * 1024 * 1024
MAX_INDEX_SIZE = 4 * 1024 * 1024
FORMATS = ('zip', 'tar', 'tar.gz')
JUNK_ID = 'Junk'
_JUNK_TRAILER = struct.Struct('>4sQ')

RESERVED_NAMES = frozenset(
    {
        'CON',
        'PRN',
        'AUX',
        'NUL',
        *(f'COM{i}' for i in range(1, 10)),
        *(f'LPT{i}' for i in range(1, 10)),
    }
)

# Настройкой обработчиков и уровней занимается приложение, подключающее модуль.
logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())


def _log_operation(name):
    """Записывает результат операции без аргументов и текста исключений."""

    def decorate(func):
        @functools.wraps(func)
        def wrapped(*args, **kwargs):
            logger.info('%s: начало', name)
            try:
                result = func(*args, **kwargs)
            except SelectionTooLarge:
                logger.info('%s: требуется изменить выбор файлов', name)
                raise
            except Exception:
                # Исключение может содержать имя или путь файла: в журнал его не пишем.
                logger.warning('%s: ошибка', name)
                raise
            logger.info('%s: успешно', name)
            return result

        return wrapped

    return decorate


class ContainerError(ValueError):
    """Некорректные данные или небезопасная операция."""


class SelectionTooLarge(ContainerError):
    """Суммарный размер выбранных файлов превысил лимит.

    Attributes:
        excess_bytes: Превышение в байтах. При чтении это нижняя граница,
            поскольку обработка прерывается до чтения остальных файлов.
    """

    def __init__(self, observed_bytes, *, during_read=False):
        """Формирует сообщение для повторного выбора файлов.

        Args:
            observed_bytes: Суммарный размер, известный на момент проверки.
            during_read: Если True, в сообщении указывается минимальный размер.
        """
        self.excess_bytes = observed_bytes - MAX_TOTAL_SIZE
        amount = 'не менее ' if during_read else ''
        super().__init__(
            f'Общий размер выбранных файлов: {amount}{observed_bytes} байт. '
            f'Превышение лимита: {amount}{self.excess_bytes} байт.'
        )


def _safe_name(name):
    """Проверяет относительный путь внутри архива.

    Args:
        name: Путь с разделителем «/».

    Returns:
        Исходное имя без преобразований.

    Raises:
        ContainerError: Путь содержит недопустимый компонент или символ.
    """
    if not isinstance(name, str) or not name or '\\' in name or '\x00' in name:
        raise ContainerError('Некорректный путь в архиве')
    # Синтаксис относительных путей проверяем одинаково на Unix и Windows.
    for part in name.split('/'):
        if part in ('', '.', '..'):
            raise ContainerError('Небезопасный путь в архиве')
        if (
            ':' in part
            or part.endswith((' ', '.'))
            or part.partition('.')[0].upper() in RESERVED_NAMES
        ):
            raise ContainerError('Недопустимое имя файла')
    return name


def _check_no_link(path):
    """Проверяет путь и его существующие родительские каталоги.

    Args:
        path: Путь в файловой системе, в том числе к будущему файлу.

    Raises:
        ContainerError: Обнаружена запрещённая ссылка или точка перенаправления.
        OSError: Не удалось проверить атрибуты пути.
    """
    path = Path(os.path.abspath(path))
    # macOS размещает временные файлы под системными ссылками /var и /tmp.
    # Подставляем только известную цель, затем проверяем и её, и все вложенные пути.
    if sys.platform == 'darwin' and len(path.parts) > 2 and path.parts[1] in ('var', 'tmp'):
        alias = Path('/') / path.parts[1]
        target = Path('/private') / alias.name
        if alias.is_symlink() and alias.parent / alias.readlink() == target:
            path = target.joinpath(*path.parts[2:])
    # Ссылка в любом родительском каталоге может изменить назначение пути.
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ContainerError(f'Ссылки и точки перенаправления запрещены: {item}')


@_log_operation('Чтение keyfile')
def read_keyfile(path):
    """Читает ключевой файл целиком.

    Args:
        path: Путь к ключевому файлу.

    Returns:
        Изменяемый буфер bytearray с содержимым файла.

    Raises:
        ContainerError: Путь небезопасен, файл пуст или превышает 16 МиБ.
        OSError: Не удалось открыть или прочитать файл.
    """
    path = Path(path)
    _check_no_link(path)
    with path.open('rb') as f:
        data = bytearray(f.read(MAX_KEYFILE_SIZE + 1))
    if not data or len(data) > MAX_KEYFILE_SIZE:
        raise ContainerError('Keyfile пуст или превышает 16 МиБ')
    return data


def create_junk(size: int) -> dict:
    """Создаёт случайное заполнение в памяти без записи в индекс архива.

    Args:
        size: Число случайных байтов от 0 до 1 ГиБ включительно.

    Returns:
        Словарь с идентификатором id ('Junk'), размером size и байтами data.

    Raises:
        TypeError: Размер задан не целым числом типа int.
        ContainerError: Размер выходит за допустимые пределы.
    """
    if type(size) is not int:
        raise TypeError('Размер junk должен быть целым числом')
    if not 0 <= size <= MAX_TOTAL_SIZE:
        raise ContainerError('Размер junk должен быть от 0 до 1 ГиБ')
    return {'id': JUNK_ID, 'size': size, 'data': os.urandom(size)}


def add_junk(archive: bytes, junk_size: int) -> bytes:
    """Добавляет заполнение перед шифрованием в режиме paranoid.

    Args:
        archive: Непустой архив типа bytes.
        junk_size: Число случайных байтов без учёта служебной записи.

    Returns:
        Байты архива, за которыми следуют заполнение, метка b'Junk' и длина
        заполнения в виде восьмибайтового числа со старшим байтом первым.

    Raises:
        TypeError: Размер заполнения имеет тип, отличный от int.
        ContainerError: Архив пуст или имеет неверный тип, размер заполнения
            отрицателен либо итоговый блок превышает 1 ГиБ.
    """
    if not isinstance(archive, bytes) or not archive:
        raise ContainerError('Ожидается непустой архив в bytes')
    if type(junk_size) is not int:
        raise TypeError('Размер junk должен быть целым числом')
    if len(archive) + junk_size + _JUNK_TRAILER.size > MAX_TOTAL_SIZE:
        raise ContainerError('Архив с заполнением превышает лимит paranoid в 1 ГиБ')
    block = create_junk(junk_size)
    trailer = _JUNK_TRAILER.pack(block['id'].encode('ascii'), block['size'])
    return b''.join((archive, block['data'], trailer))


def remove_junk(payload: bytes | bytearray) -> bytes | bytearray:
    """Удаляет заполнение после проверки подлинности и расшифрования.

    Args:
        payload: Результат расшифрования в режиме paranoid (bytes или bytearray).

    Returns:
        Архив без заполнения и служебной записи. Для bytearray функция
        обрезает исходный буфер на месте и возвращает тот же объект.

    Raises:
        TypeError: Передан объект другого типа.
        ContainerError: Неверны размер блока, метка или длина заполнения.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError('Ожидаются расшифрованные байты')
    if not _JUNK_TRAILER.size < len(payload) <= MAX_TOTAL_SIZE:
        raise ContainerError('Неверный размер блока paranoid')
    ident, size = _JUNK_TRAILER.unpack_from(payload, len(payload) - _JUNK_TRAILER.size)
    end = len(payload) - _JUNK_TRAILER.size - size
    if ident != JUNK_ID.encode('ascii') or end <= 0:
        raise ContainerError('Повреждён служебный блок Junk')
    if isinstance(payload, bytearray):
        del payload[end:]
        return payload
    return payload[:end]


def _collect(paths):
    """Обходит выбранные каталоги и проверяет ограничения до чтения файлов.

    Args:
        paths: Пути к файлам и каталогам для упаковки.

    Returns:
        Пара из списка пар (путь на диске, имя в архиве) и множества имён
        каталогов в архиве.

    Raises:
        SelectionTooLarge: Общий размер файлов превышает 1 ГиБ.
        ContainerError: Выбор пуст, пути недопустимы или превышен лимит записей.
        OSError: Не удалось прочитать каталог или атрибуты файла.
    """
    files, dirs, names, seen_roots = [], set(), set(), set()

    total_size = 0

    def visit(path, name):
        nonlocal total_size
        _check_no_link(path)
        name = _safe_name(name)
        key = name.casefold()
        if key in names or key == INDEX.casefold():
            raise ContainerError(f'Конфликт имён: {name}')
        names.add(key)
        if len(names) > MAX_FILES * 2:
            raise ContainerError('Слишком много записей архива')
        info = path.stat(follow_symlinks=False)
        mode = info.st_mode
        if stat.S_ISDIR(mode):
            dirs.add(name)
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                visit(child, name + '/' + child.name)
        elif stat.S_ISREG(mode):
            total_size += info.st_size
            files.append((path, name))
        else:
            raise ContainerError(f'Неподдерживаемый тип файла: {path}')

    if not paths:
        raise ContainerError('Не выбраны файлы или папки')
    for raw in paths:
        path = Path(os.path.abspath(raw))
        if not path.name:
            raise ContainerError('Корень диска нельзя упаковать')
        root = str(path).casefold()
        if root in seen_roots:
            raise ContainerError('Путь выбран повторно')
        seen_roots.add(root)
        visit(path, path.name)
    if len(files) > MAX_FILES:
        raise ContainerError('Слишком много файлов')
    if total_size > MAX_TOTAL_SIZE:
        raise SelectionTooLarge(total_size)
    return files, dirs


def _file_records(files):
    """Читает файлы по одному и формирует индекс версии 1.

    Args:
        files: Пары из пути на диске и имени в архиве.

    Yields:
        Пары из имени записи и её содержимого в байтах. Последняя запись
        содержит JSON-индекс в кодировке UTF-8.

    Raises:
        SelectionTooLarge: При чтении превышен общий лимит размера.
        ContainerError: Путь небезопасен, размер файла изменился во время
            чтения или индекс превышает 4 МиБ.
        OSError: Не удалось прочитать файл.
    """
    entries = []
    total = 0
    for path, name in files:
        _check_no_link(path)
        with path.open('rb') as source:
            size = os.fstat(source.fileno()).st_size
            if size > MAX_TOTAL_SIZE - total:
                raise SelectionTooLarge(total + size, during_read=True)
            data = source.read(size + 1)
        if total + len(data) > MAX_TOTAL_SIZE:
            raise SelectionTooLarge(total + len(data), during_read=True)
        if len(data) != size:
            raise ContainerError('Размер файла изменился во время упаковки')
        total += size
        entries.append({'id': str(uuid.uuid4()), 'path': name, 'size': size})
        yield name, data
    index = json.dumps({'version': 1, 'files': entries}, ensure_ascii=False).encode(
        'utf-8'
    )
    if len(index) > MAX_INDEX_SIZE:
        raise ContainerError('Индекс слишком велик')
    yield INDEX, index


@_log_operation('Упаковка')
def pack_files(paths, archive_format='zip'):
    """Упаковывает файлы и каталоги вместе с индексом в памяти.

    Args:
        paths: Непустая последовательность путей к файлам и каталогам.
            Каталоги включаются со всем содержимым, в том числе пустыми папками.
        archive_format: Формат архива ('zip', 'tar' или 'tar.gz').

    Returns:
        Байты незашифрованного архива с индексом.

    Raises:
        SelectionTooLarge: Суммарный размер файлов превышает 1 ГиБ.
        ContainerError: Формат или выбор недопустим, превышен лимит записей
            или индекса либо размер файла изменился во время чтения.
        OSError: Не удалось получить доступ к исходным данным.
    """
    if archive_format not in FORMATS:
        raise ContainerError('Неизвестный формат архива')
    files, dirs = _collect(paths)
    out = io.BytesIO()
    if archive_format == 'zip':
        with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            for name in sorted(dirs):
                z.writestr(name + '/', b'')
            for name, data in _file_records(files):
                z.writestr(name, data)
    else:
        with tarfile.open(
            fileobj=out, mode='w:gz' if archive_format == 'tar.gz' else 'w:'
        ) as t:
            for name in sorted(dirs):
                info = tarfile.TarInfo(name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o700
                t.addfile(info)
            for name, data in _file_records(files):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def pack_with_reselection(paths, choose_again, archive_format='zip') -> bytes | None:
    """Повторяет упаковку при превышении суммарного размера файлов.

    Args:
        paths: Исходный набор путей к файлам и каталогам.
        choose_again: Функция, принимающая кортеж предыдущих путей и текст
            ошибки. Возвращает новые пути, None или пустой набор для отмены.
        archive_format: Формат архива ('zip', 'tar' или 'tar.gz').

    Returns:
        Байты архива или None при отмене повторного выбора.

    Raises:
        ContainerError: Упаковка отклонена по иной причине, например из-за
            конфликта имён.
        OSError: Не удалось прочитать исходные данные.
    """
    selection = tuple(paths)
    while True:
        try:
            return pack_files(selection, archive_format)
        except SelectionTooLarge as problem:
            # Передаём интерфейсу сообщение без ссылки на буферы прерванной упаковки.
            message = str(problem)
        revised = choose_again(selection, message)
        if revised is None:
            return None
        selection = tuple(revised)
        if not selection:
            return None


def _validated_index(members):
    # Индекс должен описывать каждый файл ровно один раз и совпадать с архивом.
    """Сверяет записи индекса с распакованными файлами.

    Args:
        members: Словарь содержимого файлов по имени. Функция извлекает
            и удаляет из словаря служебную запись индекса.

    Returns:
        Список проверенных записей в порядке индекса.

    Raises:
        KeyError: Индекс отсутствует.
        ContainerError: Структура индекса или сведения о файлах неверны.
        ValueError: Не удалось декодировать индекс или разобрать UUID.
    """
    index_data = members.pop(INDEX)
    index = json.loads(index_data.decode('utf-8'))
    if (
        not isinstance(index, dict)
        or type(index.get('version')) is not int
        or index['version'] != 1
        or not isinstance(index.get('files'), list)
    ):
        raise ContainerError('Неверный индекс')
    ids, indexed = set(), set()
    for entry in index['files']:
        if not isinstance(entry, dict):
            raise ContainerError('Неверная запись индекса')
        ident, name, size = (
            entry.get('id'),
            _safe_name(entry.get('path')),
            entry.get('size'),
        )
        if (
            not isinstance(ident, str)
            or str(uuid.UUID(ident)) != ident
            or ident in ids
            or name in indexed
            or type(size) is not int
            or name not in members
            or len(members[name]) != size
        ):
            raise ContainerError('Индекс не соответствует архиву')
        ids.add(ident)
        indexed.add(name)
    if indexed != set(members):
        raise ContainerError('В архиве есть неиндексированные файлы')
    return index['files']


def _read_archive(data, fmt):
    """Распаковывает архив в память и проверяет пути, размеры и индекс.

    Args:
        data: Байты архива без шифрования и заполнения.
        fmt: Формат архива ('zip', 'tar' или 'tar.gz').

    Returns:
        Кортеж из списка записей индекса, словаря содержимого файлов по имени
        и множества путей каталогов.

    Raises:
        ContainerError: Формат неизвестен, архив повреждён, содержит опасные
            пути, превышает лимиты или не соответствует индексу.
    """
    if fmt not in FORMATS:
        raise ContainerError('Неизвестный формат архива')
    if len(data) > MAX_CONTAINER_SIZE:
        raise ContainerError('Архив слишком велик')
    members, dirs, seen, total = {}, set(), set(), 0

    def add(name, size, is_dir, read):
        nonlocal total
        name = _safe_name(name)
        key = name.casefold()
        if key in seen:
            raise ContainerError('Повторяющийся путь в архиве')
        seen.add(key)
        if len(seen) > MAX_FILES * 2 + 1:
            raise ContainerError('Слишком много записей архива')
        if is_dir:
            dirs.add(name)
            return
        if size < 0:
            raise ContainerError('Некорректный размер')
        if name != INDEX:
            total += size
        if total > MAX_TOTAL_SIZE or len(members) >= MAX_FILES + 1:
            raise ContainerError('Превышены ограничения архива')
        if name == INDEX and size > MAX_INDEX_SIZE:
            raise ContainerError('Индекс слишком велик')
        payload = read(size + 1)
        if len(payload) != size:
            raise ContainerError('Размер записи не совпадает')
        members[name] = payload

    try:
        if fmt == 'zip':
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i in z.infolist():
                    mode = i.external_attr >> 16
                    kind = stat.S_IFMT(mode)
                    if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                        raise ContainerError('Ссылки и специальные файлы запрещены')
                    if bool(kind == stat.S_IFDIR) and not i.is_dir():
                        raise ContainerError('Некорректный тип записи')
                    name = i.filename[:-1] if i.is_dir() else i.filename
                    with z.open(i) as f:
                        add(name, i.file_size, i.is_dir(), f.read)
        else:
            with tarfile.open(
                fileobj=io.BytesIO(data), mode='r:gz' if fmt == 'tar.gz' else 'r:'
            ) as t:
                for i in t:
                    if not (i.isfile() or i.isdir()):
                        raise ContainerError('Ссылки и специальные файлы запрещены')
                    f = t.extractfile(i) if i.isfile() else None
                    add(
                        i.name.rstrip('/') if i.isdir() else i.name,
                        i.size,
                        i.isdir(),
                        f.read if f else lambda n: b'',
                    )
        file_names = {name.casefold() for name in members}
        for name in seen:
            parts = name.split('/')
            for depth in range(1, len(parts)):
                if '/'.join(parts[:depth]) in file_names:
                    raise ContainerError('Файл используется как папка')
        entries = _validated_index(members)
        return entries, members, dirs
    except (
        KeyError,
        ValueError,
        UnicodeError,
        OSError,
        EOFError,
        tarfile.TarError,
        zipfile.BadZipFile,
        zlib.error,
    ) as e:
        if isinstance(e, ContainerError):
            raise
        raise ContainerError('Некорректный или повреждённый архив') from e


class OpenArchive:
    """Хранит проверенный индекс и распакованные файлы в памяти.

    Используйте один экземпляр для повторного просмотра и восстановления
    без повторной распаковки архива.
    """

    @_log_operation('Открытие архива')
    def __init__(self, archive_bytes, archive_format):
        """Распаковывает архив и сверяет его содержимое с индексом.

        Args:
            archive_bytes: Байты архива без шифрования и заполнения.
            archive_format: Формат архива ('zip', 'tar' или 'tar.gz').

        Raises:
            ContainerError: Формат, структура архива или индекс не прошли проверку.
        """
        self._entries, self._members, self._dirs = _read_archive(archive_bytes, archive_format)

    @_log_operation('Чтение индекса')
    def list_files(self):
        """Возвращает копии записей индекса в исходном порядке.

        Returns:
            Список словарей с полями id (строка UUID), path (относительный
            путь) и size (размер в байтах). Каталоги в список не входят.
        """
        return [entry.copy() for entry in self._entries]

    @_log_operation('Восстановление')
    def restore_files(self, destination, selected_ids=None):
        """Восстанавливает файлы без перезаписи существующих файлов.

        Args:
            destination: Каталог назначения. На время восстановления исключите
                изменение этого каталога и его родителей другими процессами.
            selected_ids: Набор строк UUID. При None восстанавливается весь архив,
                включая пустые каталоги. Пустой набор не выбирает ни одного файла.

        Returns:
            Список абсолютных путей к созданным файлам в порядке индекса.
            Каждый путь представлен строкой.

        Raises:
            ContainerError: Неизвестный UUID, небезопасный путь
                или конфликт с существующим файлом или каталогом.
            OSError: Не удалось создать каталог или записать файл.
        """
        return _restore(self._entries, self._members, self._dirs, destination, selected_ids)


@_log_operation('Чтение индекса')
def list_files(archive_bytes, archive_format):
    """Распаковывает архив и возвращает проверенный индекс.

    Args:
        archive_bytes: Байты архива без шифрования и заполнения.
        archive_format: Формат архива ('zip', 'tar' или 'tar.gz').

    Returns:
        Список словарей с полями id (строка UUID), path (относительный
        путь) и size (размер в байтах) для каждого файла.

    Raises:
        ContainerError: Формат, структура архива или индекс не прошли проверку.
    """
    return _read_archive(archive_bytes, archive_format)[0]


def _normalize_search(text):
    return unicodedata.normalize('NFC', text).casefold().replace('ё', 'е').replace('\\', '/')


def _word_distance(term, word, limit):
    """Расстояние OSA с перестановкой соседних букв, до limit ошибок."""
    if term == word:
        return 0
    if not limit or abs(len(term) - len(word)) > limit:
        return limit + 1

    # За пределами полосы шириной ±limit совпадение уже невозможно.
    missed = limit + 1
    previous = {j: j for j in range(min(len(word), limit) + 1)}
    older = {}
    for i, char in enumerate(term, 1):
        row = {0: i}
        for j in range(max(1, i - limit), min(len(word), i + limit) + 1):
            cost = min(
                previous.get(j, missed) + 1,
                row.get(j - 1, missed) + 1,
                previous.get(j - 1, missed) + (char != word[j - 1]),
            )
            if i > 1 and j > 1 and char == word[j - 2] and term[i - 2] == word[j - 1]:
                cost = min(cost, older.get(j - 2, missed) + 1)
            row[j] = cost
        if min(row.values()) > limit:
            return missed
        older, previous = previous, row
    return min(previous[len(word)], missed)


def _search_rank(path, needle, terms):
    """Меньший ранг означает более точное совпадение."""
    name = path.rsplit('/', 1)[-1]
    stem = os.path.splitext(name)[0]
    if needle in (name, path):
        return (0, 0)
    if needle == stem:
        return (1, 0)
    if name.startswith(needle):
        return (2, 0)
    if needle in path:
        return (3, 0)
    if not terms:
        return None

    words = re.findall(r'[^\W_]+', stem)
    errors = 0
    for term in terms:
        if term in stem:
            continue
        limit = (len(term) >= 4) + (len(term) >= 7) + (len(term) >= 11)
        best = min((_word_distance(term, word, limit) for word in words), default=limit + 1)
        if best > limit:
            return None
        errors += best
    return (5, errors) if errors else (4, 0)


@_log_operation('Поиск')
def search_files(entries, query):
    """Ищет по пути, маске или словам имени с учётом опечаток.

    Args:
        entries: Записи индекса с полем path.
        query: Регистр и различие е/ё игнорируются. Пустой запрос вернёт всё.
            Маски с * и ? применяются к имени или к пути при наличии /.

    Returns:
        Исходные записи по точности совпадения. При равной точности
        сохраняется порядок индекса.
    """
    needle = _normalize_search(query).strip()
    if not needle:
        return list(entries)
    if '*' in needle or '?' in needle:
        matches = []
        for entry in entries:
            path = _normalize_search(entry['path'])
            target = path if '/' in needle else path.rsplit('/', 1)[-1]
            if fnmatch.fnmatchcase(target, needle):
                matches.append(entry)
        return matches

    # Пути, явные расширения и числа ищем буквально, чтобы не выбрать
    # похожую версию файла при выборочной распаковке.
    terms = needle.split()
    if not all(term.isalpha() for term in terms):
        terms = []
    ranked = []
    for entry in entries:
        rank = _search_rank(_normalize_search(entry['path']), needle, terms)
        if rank is not None:
            ranked.append((rank, entry))
    ranked.sort(key=lambda pair: pair[0])
    return [entry for _, entry in ranked]


@_log_operation('Восстановление')
def restore_files(archive_bytes, archive_format, destination, selected_ids=None):
    """Восстанавливает файлы без перезаписи существующих файлов.

    Args:
        archive_bytes: Байты архива без шифрования и заполнения.
        archive_format: Формат архива ('zip', 'tar' или 'tar.gz').
        destination: Каталог назначения. На время восстановления исключите
            изменение этого каталога и его родителей другими процессами.
        selected_ids: Набор строк UUID. При None восстанавливается весь архив,
            включая пустые каталоги. Пустой набор не выбирает ни одного файла.

    Returns:
        Список абсолютных путей к созданным файлам в порядке индекса.
        Каждый путь представлен строкой.

    Raises:
        ContainerError: Архив не прошёл проверку, неизвестный UUID, небезопасный путь
            или конфликт с существующим файлом или каталогом.
        OSError: Не удалось создать каталог или записать файл.
    """
    return _restore(*_read_archive(archive_bytes, archive_format), destination, selected_ids)


def _restore(entries, members, dirs, destination, selected_ids):
    """Восстанавливает файлы без перезаписи существующих файлов.

    Args:
        entries: Проверенные записи индекса.
        members: Словарь содержимого файлов по имени в архиве.
        dirs: Пути каталогов в архиве.
        destination: Каталог назначения. На время восстановления исключите
            изменение этого каталога и его родителей другими процессами.
        selected_ids: Набор строк UUID. При None восстанавливается весь архив,
            включая пустые каталоги. Пустой набор не выбирает ни одного файла.

    Returns:
        Список абсолютных путей к созданным файлам в порядке индекса.
        Каждый путь представлен строкой.

    Raises:
        ContainerError: Неизвестный UUID, небезопасный путь
            или конфликт с существующим файлом или каталогом.
        OSError: Не удалось создать каталог или записать файл.
    """
    chosen = (
        set(selected_ids) if selected_ids is not None else {e['id'] for e in entries}
    )
    if not chosen <= {e['id'] for e in entries}:
        raise ContainerError('Неизвестный ID файла')
    dest = Path(os.path.abspath(destination))
    _check_no_link(dest)
    if dest.exists() and not dest.is_dir():
        raise ContainerError('Путь назначения не является папкой')
    targets = [
        (dest.joinpath(*e['path'].split('/')), members[e['path']])
        for e in entries
        if e['id'] in chosen
    ]
    desired_dirs = (
        {dest.joinpath(*d.split('/')) for d in dirs} if selected_ids is None else set()
    )
    for target, _ in targets:
        _check_no_link(target)
        if target.exists():
            raise ContainerError(f'Файл уже существует: {target}')
        desired_dirs.add(target.parent)
    for directory in desired_dirs:
        _check_no_link(directory)
        if directory.exists() and not directory.is_dir():
            raise ContainerError(f'Не папка: {directory}')
    dest.mkdir(parents=True, exist_ok=True)
    for directory in sorted(desired_dirs, key=lambda p: len(p.parts)):
        directory.mkdir(parents=True, exist_ok=True)
    written = []
    try:
        for target, content in targets:
            _check_no_link(target)
            # Эксклюзивное создание не позволяет перезаписать существующий файл.
            with target.open('xb') as f:
                written.append(target)
                f.write(content)
    except Exception:
        for target in written:
            try:
                target.unlink()
            except OSError:
                pass
        raise
    return [str(p) for p in written]


@_log_operation('Чтение контейнера')
def read_container(path):
    """Читает контейнер без расшифрования и проверки подлинности.

    Args:
        path: Путь к файлу контейнера.

    Returns:
        Полное содержимое контейнера в виде bytes.

    Raises:
        ContainerError: Путь небезопасен, файл пуст или превышает 1,25 ГиБ.
        OSError: Не удалось открыть или прочитать файл.
    """
    path = Path(path)
    _check_no_link(path)
    with path.open('rb') as f:
        data = f.read(MAX_CONTAINER_SIZE + 1)
    if not data or len(data) > MAX_CONTAINER_SIZE:
        raise ContainerError('Контейнер пуст или слишком велик')
    return data


@_log_operation('Запись и проверка контейнера')
def write_verified_container(path, container_bytes, verify):
    """Создаёт файл контейнера после повторного чтения и проверки данных.

    Функция записывает данные во временный файл в каталоге назначения,
    сравнивает прочитанные байты с исходными и вызывает verify. После
    успешной проверки создаёт жёсткую ссылку с итоговым именем.

    Args:
        path: Свободное имя файла в существующем каталоге.
        container_bytes: Готовый непустой контейнер размером до 1,25 ГиБ.
        verify: Функция проверки подлинности. Получает прочитанные байты
            и должна вернуть именно True. Исключения передаются вызывающему коду.

    Raises:
        ContainerError: Путь небезопасен или занят, размер недопустим,
            прочитанные данные отличаются от исходных или проверка не пройдена.
        OSError: Ошибка файловой системы, включая отсутствие поддержки
            жёстких ссылок или сбой удаления временного файла.
    """
    path = Path(os.path.abspath(path))
    _check_no_link(path)
    if path.exists():
        raise ContainerError('Контейнер уже существует')
    if not container_bytes or len(container_bytes) > MAX_CONTAINER_SIZE:
        raise ContainerError('Недопустимый размер контейнера')
    fd, temp = tempfile.mkstemp(
        prefix='.cryptocontainer-', suffix='.tmp', dir=path.parent
    )
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(container_bytes)
            f.flush()
            os.fsync(f.fileno())
        actual = read_container(temp)
        if actual != container_bytes:
            raise ContainerError('Ошибка проверки записанных данных')
        if verify(actual) is not True:
            raise ContainerError('Проверка контейнера не пройдена')
        # Создание ссылки не заменяет файл, появившийся под этим именем.
        os.link(temp, path)
    finally:
        os.unlink(temp)
