"""Упаковка и восстановление данных криптоконтейнера (без криптографии)."""

from __future__ import annotations

import functools
import io
import json
import logging
import os
import stat
import struct
import sys
import tarfile
import tempfile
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
    """Размер, известный на момент проверки, и минимальное превышение в байтах."""

    def __init__(self, observed_bytes, *, during_read=False):
        self.excess_bytes = observed_bytes - MAX_TOTAL_SIZE
        amount = 'не менее ' if during_read else ''
        super().__init__(
            f'Общий размер выбранных файлов: {amount}{observed_bytes} байт. '
            f'Превышение лимита: {amount}{self.excess_bytes} байт.'
        )


def _safe_name(name):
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
    path = Path(path)
    _check_no_link(path)
    with path.open('rb') as f:
        data = bytearray(f.read(MAX_KEYFILE_SIZE + 1))
    if not data or len(data) > MAX_KEYFILE_SIZE:
        raise ContainerError('Keyfile пуст или превышает 16 МиБ')
    return data


def create_junk(size: int) -> dict:
    """Создаёт безымянный блок заполнения в памяти. Размер задаётся в байтах.

    Вызывающий код добавляет data после архива перед шифрованием.
    Блок не является файлом архива и не включается в индекс.
    """
    if type(size) is not int:
        raise TypeError('Размер junk должен быть целым числом')
    if not 0 <= size <= MAX_TOTAL_SIZE:
        raise ContainerError('Размер junk должен быть от 0 до 1 ГиБ')
    return {'id': JUNK_ID, 'size': size, 'data': os.urandom(size)}


def add_junk(archive: bytes, junk_size: int) -> bytes:
    """До шифрования paranoid: архив | случайные байты | Junk | длина заполнения."""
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
    """После проверки тега paranoid вернуть архив. Изменяемый буфер обрезается на месте."""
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
    """Выдаёт содержимое по одному файлу, затем служебный индекс."""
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
    """Упаковывает выбранные пути вместе с индексом и возвращает байты архива."""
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
    """При превышении лимита запрашивает новый выбор у интерфейса. None — отмена."""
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
    """Проверенный архив для просмотра и восстановления в рамках одного открытия."""

    @_log_operation('Открытие архива')
    def __init__(self, archive_bytes, archive_format):
        self._entries, self._members, self._dirs = _read_archive(archive_bytes, archive_format)

    @_log_operation('Чтение индекса')
    def list_files(self):
        return [entry.copy() for entry in self._entries]

    @_log_operation('Восстановление')
    def restore_files(self, destination, selected_ids=None):
        return _restore(self._entries, self._members, self._dirs, destination, selected_ids)


@_log_operation('Чтение индекса')
def list_files(archive_bytes, archive_format):
    return _read_archive(archive_bytes, archive_format)[0]


@_log_operation('Поиск')
def search_files(entries, query):
    needle = query.casefold()
    return [entry for entry in entries if needle in entry['path'].casefold()]


@_log_operation('Восстановление')
def restore_files(archive_bytes, archive_format, destination, selected_ids=None):
    return _restore(*_read_archive(archive_bytes, archive_format), destination, selected_ids)


def _restore(entries, members, dirs, destination, selected_ids):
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
    path = Path(path)
    _check_no_link(path)
    with path.open('rb') as f:
        data = f.read(MAX_CONTAINER_SIZE + 1)
    if not data or len(data) > MAX_CONTAINER_SIZE:
        raise ContainerError('Контейнер пуст или слишком велик')
    return data


@_log_operation('Запись и проверка контейнера')
def write_verified_container(path, container_bytes, verify):
    """verify(bytes) должен проверить аутентичность и вернуть именно True."""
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
