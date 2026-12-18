#!/usr/bin/env python3
"""CLI проекта Crypto_container: упаковка, шифрование и восстановление файлов.

CLI вызывает два реальных модуля напрямую и не содержит собственной
криптографии или логики архивов:

* ``cryptocontainer_files`` (Кирилл) - архивы, индекс, чтение/запись контейнера,
  junk-заполнение;
* ``container.crypto`` (Дима) - шифрование, AAD, вывод ключей, расчёт паддинга.

Формат контейнера (версия 2)::

    [4 байта big-endian: длина заголовка][JSON-заголовок UTF-8][сырой шифротекст]

Заголовок содержит только метаданные (формат архива, имя контейнера и полный AAD
в hex). Шифротекст хранится «как есть», без hex/base64.

ИЗВЕСТНОЕ ОГРАНИЧЕНИЕ (осознанное): для уровней 1 и 2 внешние поля заголовка
(archive_format, container_name, data_name) НЕ аутентифицированы - их можно
подменить. Подмена приводит лишь к чистому отказу при распаковке (DoS), но не
к подделке содержимого: шифротекст и AAD защищены AEAD. Уровень 3 дополнительно
привязывает data_name к AAD и сверяет его с реальным именем файла контейнера.
"""

import argparse
import getpass
import json
import logging
import os
import secrets
import shlex
import string
import sys
import unicodedata

from cryptocontainer_files import (
    FORMATS,
    MAX_CONTAINER_SIZE,
    ContainerError,
    OpenArchive,
    SelectionTooLarge,
    add_junk,
    pack_with_reselection,
    read_container,
    read_keyfile,
    remove_junk,
    search_files,
    write_verified_container,
)
from container.crypto import (
    AES_NI_is_enabled,
    decrypt,
    encrypt,
    hide_len_size,
    paranoid_crypt_data,
    paranoid_decrypt_data,
    wipe,
)

LEVEL_NAMES = {
    1: "fast (уровень 1)",
    2: "normal (уровень 2)",
    3: "paranoid (уровень 3)",
}

CONTAINER_HEADER_VERSION = 2
CRYPTO_META_VERSION = 2
CONTAINER_EXTENSIONS = (".cnt", ".bin", ".enc", ".vault", ".pkg")
PARANOID_ROUND_NUM = 1
MAX_PASSWORD_ATTEMPTS = 3
MAX_HEADER_SIZE = 64 * 1024
MAX_AAD_SIZE = 4096
AEAD_TAG_SIZE = 16
# Запас под 4 байта длины и JSON-заголовок при предварительной оценке размера.
HEADER_RESERVE = 8 * 1024

YES_ANSWERS = ("y", "yes", "д", "да")
NO_ANSWERS = ("n", "no", "н", "нет")


# --------------------------------------------------------------------------
# Общие помощники
# --------------------------------------------------------------------------

def normalize_unicode(text: str) -> str:
    """Приводит строки (например, 'й' и 'и + ˘') к единой форме NFC."""
    return unicodedata.normalize("NFC", text)


def setup_logging(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("crypto_container_cli")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        logger.addHandler(handler)
    return logger


def resolve_container_output_path(output: str | None, container_name: str | None) -> str:
    """Формирует итоговый путь контейнера с учётом --name и -o/--output."""
    clean_name = (
        normalize_unicode(container_name.strip())
        if container_name and container_name.strip()
        else None
    )
    clean_output = (
        normalize_unicode(output.strip()) if output and output.strip() else None
    )

    if clean_name:
        if os.path.basename(clean_name) != clean_name or "/" in clean_name or "\\" in clean_name:
            raise ContainerError("Имя контейнера не должно содержать разделители пути.")
        if clean_name in (".", ".."):
            raise ContainerError("Недопустимое имя контейнера.")
        if clean_output:
            if os.path.isdir(clean_output) or clean_output.endswith(("/", "\\")):
                path = os.path.join(clean_output, clean_name)
            else:
                parent_dir = os.path.dirname(clean_output)
                path = os.path.join(parent_dir, clean_name) if parent_dir else clean_name
        else:
            path = clean_name
    elif clean_output:
        if os.path.isdir(clean_output) or clean_output.endswith(("/", "\\")):
            raise ContainerError(
                "-o указывает на папку: добавьте --name или укажите полный путь к файлу контейнера."
            )
        path = clean_output
    else:
        raise ContainerError(
            "Необходимо указать имя контейнера (--name) или путь вывода (-o/--output)."
        )

    if not os.path.basename(path) or os.path.basename(path) in (".", ".."):
        raise ContainerError("Не удалось определить имя файла контейнера.")
    return path


def _require_paranoid_support() -> None:
    """Быстрая проверка до долгой работы: уровень 3 требует аппаратный AES (AES-NI)."""
    if not AES_NI_is_enabled():
        raise ContainerError(
            "Уровень 3 (paranoid) недоступен: процессор без аппаратного AES (AES-NI). "
            "Используйте уровень 1 или 2."
        )


def _load_keyfile(path: str) -> bytearray:
    """Читает keyfile ОДИН раз за операцию; вызывающий обязан затереть буфер."""
    return read_keyfile(normalize_unicode(path))


# --------------------------------------------------------------------------
# Пароли
# --------------------------------------------------------------------------

def validate_password_for_level(password: str, level: int) -> tuple[bool, list[str]]:
    """
    Уровень 1 (fast): >= 8 символов, >= 3 цифр, >= 1 заглавная, >= 1 спецсимвол.
    Уровень 2 (normal): >= 12 символов, >= 3 цифр, >= 1 заглавная, >= 1 спецсимвол.
    Уровень 3 (paranoid): >= 16 символов, >= 6 цифр, >= 2 заглавные, >= 2 разных спецсимвола.
    """
    password = normalize_unicode(password)
    if level not in (1, 2, 3):
        return False, [f"неизвестный уровень шифрования: {level}"]

    if level == 1:
        min_len, min_digits, min_upper, min_special, min_unique_specials = 8, 3, 1, 1, 1
    elif level == 2:
        min_len, min_digits, min_upper, min_special, min_unique_specials = 12, 3, 1, 1, 1
    else:
        min_len, min_digits, min_upper, min_special, min_unique_specials = 16, 6, 2, 2, 2

    digits_count = sum(ch.isdigit() for ch in password)
    upper_count = sum(ch.isupper() for ch in password)
    special_chars = [ch for ch in password if not ch.isalnum()]
    special_count = len(special_chars)
    unique_special_count = len(set(special_chars))

    errors: list[str] = []
    if len(password) < min_len:
        errors.append(f"минимум {min_len} символов")
    if digits_count < min_digits:
        errors.append(f"минимум {min_digits} цифр")
    if upper_count < min_upper:
        errors.append(f"минимум {min_upper} заглавных букв")
    if special_count < min_special:
        errors.append(f"минимум {min_special} спецсимволов")
    if unique_special_count < min_unique_specials:
        errors.append(f"минимум {min_unique_specials} разных спецсимвола")

    return len(errors) == 0, errors


def generate_password_for_level(level: int) -> str:
    """Генерирует пароль, гарантированно удовлетворяющий требованиям выбранного уровня."""
    rng = secrets.SystemRandom()

    if level == 1:
        length, min_digits, min_upper, min_special = 12, 3, 1, 1
        special_pool = ["!", "@", "#"]
    elif level == 2:
        length, min_digits, min_upper, min_special = 16, 4, 2, 2
        special_pool = ["!", "@", "#", "$"]
    else:
        length, min_digits, min_upper, min_special = 24, 6, 3, 3
        special_pool = ["!", "@", "#", "$", "%", "^", "&", "*"]

    chars: list[str] = []
    chars.extend(secrets.choice(string.digits) for _ in range(min_digits))
    chars.extend(secrets.choice(string.ascii_uppercase) for _ in range(min_upper))

    if level == 3:
        chars.extend(rng.sample(special_pool, k=min_special))
    else:
        chars.extend(secrets.choice(special_pool) for _ in range(min_special))

    pool = string.ascii_letters + string.digits + "".join(special_pool)
    while len(chars) < length:
        chars.append(secrets.choice(pool))

    rng.shuffle(chars)
    candidate = normalize_unicode("".join(chars))
    ok, _ = validate_password_for_level(candidate, level)
    if not ok:
        return generate_password_for_level(level)
    return candidate


def ask_password_for_pack(level: int, generate: bool, logger: logging.Logger) -> str:
    label = LEVEL_NAMES.get(level, str(level))
    if generate:
        pwd = generate_password_for_level(level)
        print(f"Сгенерированный пароль ({label}): {pwd}")
        while True:
            ans = normalize_unicode(
                input("Вы сохранили этот пароль в надёжном месте? (y/n): ").strip().lower()
            )
            if ans in YES_ANSWERS:
                return pwd
            if ans in NO_ANSWERS:
                raise ContainerError("Операция отменена: сохранение пароля не подтверждено.")
            print("Введите 'y' или 'n'.")

    while True:
        pwd = normalize_unicode(getpass.getpass(f"Введите пароль ({label}): "))
        if not pwd:
            print("Ошибка: пароль не может быть пустым.")
            continue
        ok, errors = validate_password_for_level(pwd, level)
        if not ok:
            print(f"Пароль не подходит для уровня {level}: {', '.join(errors)}.")
            continue
        pwd2 = normalize_unicode(getpass.getpass("Повторите пароль: "))
        if pwd != pwd2:
            print("Ошибка: пароли не совпадают.")
            continue
        logger.debug("Пароль принят для уровня %d.", level)
        return pwd


# --------------------------------------------------------------------------
# Выбор источников
# --------------------------------------------------------------------------

def _split_paths(raw: str) -> list[str]:
    """Разбирает строку путей через shlex: пути с пробелами нужно заключать в кавычки."""
    if os.name == "nt":
        # В не-POSIX режиме обратные слэши Windows не считаются экранированием,
        # но кавычки остаются в токенах - снимаем их вручную.
        parts = shlex.split(raw, posix=False)
        return [
            p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'" else p
            for p in parts
        ]
    return shlex.split(raw)


def _choose_sources_again(
    current_selection: tuple[str, ...], message: str
) -> list[str] | None:
    print(f"\nВнимание: {message}")
    print("Текущий выбор:", ", ".join(current_selection))
    while True:
        raw = normalize_unicode(
            input(
                "Введите новые пути через пробел (пути с пробелами - в кавычках) "
                "или оставьте пустым для отмены: "
            ).strip()
        )
        if not raw:
            return None
        try:
            parts = _split_paths(raw)
        except ValueError as exc:
            print(f"Не удалось разобрать пути: {exc}. Проверьте кавычки.")
            continue
        if not parts:
            return None
        return [normalize_unicode(item) for item in parts]


# --------------------------------------------------------------------------
# Шифрование / формат контейнера
# --------------------------------------------------------------------------

def _add_paranoid_padding(archive: bytes, logger: logging.Logger) -> bytes:
    """Уровень 3: hide_len_size ТОЛЬКО считает размер, add_junk (Кирилл) создаёт паддинг."""
    try:
        junk_len = hide_len_size(archive, PARANOID_ROUND_NUM)
        payload = add_junk(archive, junk_len)
    except ValueError as exc:  # ContainerError от add_junk тоже ValueError
        logger.debug("Паддинг не создан: %s", exc, exc_info=True)
        raise ContainerError(
            "Выбор слишком велик для маскировки размера в режиме paranoid "
            f"({exc}). Уменьшите выбор файлов или используйте уровень 1/2."
        ) from exc
    logger.debug("Паддинг для маскировки длины: %d байт (+12 байт трейлер).", junk_len)
    return payload


def _encrypt_payload(
    payload: bytes,
    password: str,
    level: int,
    data_name: str,
    keyfile_data: bytearray | None,
) -> tuple[bytes, dict]:
    """Шифрует payload прямыми вызовами crypto. Возвращает (шифротекст, метаданные)."""
    password = normalize_unicode(password)
    data_name = normalize_unicode(data_name)

    if level in (1, 2):
        res = encrypt(payload, password, level)
    elif level == 3:
        if keyfile_data is None:
            raise ContainerError("Для уровня 3 (paranoid) необходимо указать --keyfile.")
        res = paranoid_crypt_data(payload, password, data_name, keyfile_data)
    else:
        raise ContainerError(f"Неизвестный уровень шифрования: {level}")

    meta = {
        "version": CRYPTO_META_VERSION,
        "level": level,
        "data_name": data_name,
        "aad": bytes(res["aad"]).hex(),  # полный AAD: salt, nonce, iterations внутри
    }
    return res["crypted"], meta


def _encode_container_bytes(
    archive_format: str,
    crypto_meta: dict,
    container_name: str | None,
    ciphertext: bytes,
) -> bytes:
    header_obj = {
        "header_version": CONTAINER_HEADER_VERSION,
        "archive_format": archive_format,
        "container_name": normalize_unicode(container_name) if container_name else None,
        "crypto": crypto_meta,
    }
    header_raw = json.dumps(header_obj, ensure_ascii=False).encode("utf-8")
    if len(header_raw) > MAX_HEADER_SIZE:
        raise ContainerError("Заголовок контейнера слишком велик.")
    return b"".join((len(header_raw).to_bytes(4, "big"), header_raw, ciphertext))


def _decode_container_bytes(container_bytes: bytes) -> tuple[str, dict, bytes]:
    """Разбирает контейнер v2. Возвращает (формат архива, crypto-инфо, шифротекст)."""
    if not isinstance(container_bytes, (bytes, bytearray)) or len(container_bytes) < 4:
        raise ContainerError("Контейнер повреждён или имеет некорректный размер.")

    header_len = int.from_bytes(container_bytes[:4], "big")
    if (
        header_len <= 0
        or header_len > MAX_HEADER_SIZE
        or 4 + header_len >= len(container_bytes)
    ):
        raise ContainerError("Некорректная длина заголовка контейнера.")

    try:
        header_obj = json.loads(bytes(container_bytes[4 : 4 + header_len]).decode("utf-8"))
    except (ValueError, RecursionError) as exc:  # UnicodeDecodeError и JSONDecodeError
        raise ContainerError("Повреждён заголовок контейнера.") from exc
    if not isinstance(header_obj, dict):
        raise ContainerError("Неверная структура заголовка контейнера.")

    version = header_obj.get("header_version")
    if type(version) is not int or version != CONTAINER_HEADER_VERSION:
        shown = version if type(version) is int else "?"
        raise ContainerError(
            f"Unsupported container version: {shown} "
            f"(поддерживается только версия {CONTAINER_HEADER_VERSION})."
        )

    archive_format = header_obj.get("archive_format")
    if not isinstance(archive_format, str) or archive_format not in FORMATS:
        raise ContainerError("Неизвестный формат архива в заголовке контейнера.")

    container_name = header_obj.get("container_name")
    if container_name is not None and not isinstance(container_name, str):
        raise ContainerError("Неверное имя контейнера в заголовке.")

    crypto_meta = header_obj.get("crypto")
    if not isinstance(crypto_meta, dict):
        raise ContainerError("Отсутствуют криптографические метаданные в заголовке.")

    meta_version = crypto_meta.get("version")
    if type(meta_version) is not int or meta_version != CRYPTO_META_VERSION:
        raise ContainerError("Неподдерживаемая версия криптографических метаданных.")

    level = crypto_meta.get("level")
    if type(level) is not int or level not in (1, 2, 3):
        raise ContainerError("Неверный уровень шифрования в заголовке контейнера.")

    data_name = crypto_meta.get("data_name")
    if data_name is not None and not isinstance(data_name, str):
        raise ContainerError("Неверное имя данных в заголовке контейнера.")

    aad_hex = crypto_meta.get("aad")
    if not isinstance(aad_hex, str) or not aad_hex:
        raise ContainerError("В заголовке отсутствует AAD.")
    try:
        aad = bytes.fromhex(aad_hex)
    except ValueError as exc:
        raise ContainerError("AAD в заголовке повреждён.") from exc
    if not aad or len(aad) > MAX_AAD_SIZE:
        raise ContainerError("AAD в заголовке имеет недопустимый размер.")

    ciphertext = bytes(container_bytes[4 + header_len :])
    if len(ciphertext) < AEAD_TAG_SIZE + 1:
        raise ContainerError("Шифротекст повреждён или слишком короткий.")

    crypto_info = {
        "level": level,
        "data_name": normalize_unicode(data_name) if data_name is not None else None,
        "aad": aad,
    }
    return archive_format, crypto_info, ciphertext


def _decrypt_payload(
    crypto_info: dict,
    ciphertext: bytes,
    password: str,
    container_basename: str,
    keyfile_data: bytearray | None,
) -> bytes:
    """Расшифровывает и возвращает чистые байты архива (для уровня 3 - без junk).

    ValueError (не ContainerError) означает неудачную аутентификацию: неверный
    пароль/keyfile или повреждённые данные - AEAD эти случаи не различает.
    """
    password = normalize_unicode(password)
    level = crypto_info["level"]
    aad = crypto_info["aad"]

    if level in (1, 2):
        # AAD берём целиком из контейнера: ничего не реконструируем и не хардкодим.
        return bytes(decrypt(ciphertext, password, aad))

    if level == 3:
        if keyfile_data is None:
            raise ContainerError("Для уровня 3 (paranoid) необходимо указать --keyfile.")
        # Реальное имя файла на диске: переименование контейнера будет обнаружено.
        plain = paranoid_decrypt_data(ciphertext, password, aad, container_basename, keyfile_data)
        try:
            # Junk снимаем только после успешной аутентификации; обрезка на месте.
            remove_junk(plain)
            return bytes(plain)
        finally:
            wipe(plain)

    raise ContainerError(f"Неизвестный уровень шифрования в контейнере: {level}")


def _decrypt_with_retries(
    crypto_info: dict,
    ciphertext: bytes,
    container_basename: str,
    keyfile_data: bytearray | None,
    logger: logging.Logger,
) -> bytes:
    """Запрашивает пароль до MAX_PASSWORD_ATTEMPTS раз. Keyfile-буфер переиспользуется."""
    for attempt in range(1, MAX_PASSWORD_ATTEMPTS + 1):
        password = normalize_unicode(getpass.getpass("Введите пароль контейнера: "))
        failed = False
        if not password:
            print("Ошибка: пароль не может быть пустым.")
            failed = True
        else:
            try:
                return _decrypt_payload(
                    crypto_info, ciphertext, password, container_basename, keyfile_data
                )
            except ContainerError:
                # Аутентификация прошла, но структура данных неверна - это не пароль.
                raise
            except ValueError as exc:
                logger.debug("Попытка %d не удалась: %s", attempt, exc, exc_info=True)
                failed = True
        if failed and attempt < MAX_PASSWORD_ATTEMPTS:
            left = MAX_PASSWORD_ATTEMPTS - attempt
            print(f"Неверный пароль или контейнер повреждён. Осталось попыток: {left}.")
    raise ContainerError(
        "Неверный пароль или контейнер повреждён (AEAD не различает эти случаи). "
        f"Попытки исчерпаны ({MAX_PASSWORD_ATTEMPTS})."
    )


# --------------------------------------------------------------------------
# Удаление исходников (--delete-source)
# --------------------------------------------------------------------------

def _file_fingerprint(path: str) -> tuple[int, int, int, int]:
    """Единый отпечаток (dev, ino, size, mtime_ns) для файлов, детей папок и симлинков."""
    st = os.lstat(path)
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _snapshot_sources(paths: list[str]) -> tuple[dict[str, tuple], set[str]]:
    """Снимок источников: {путь файла: отпечаток} и множество папок."""
    files: dict[str, tuple] = {}
    dirs: set[str] = set()
    for raw in paths:
        target = os.path.abspath(normalize_unicode(raw))
        if not os.path.lexists(target):
            continue
        if os.path.isdir(target) and not os.path.islink(target):
            dirs.add(target)
            for root, dirnames, filenames in os.walk(target, followlinks=False):
                for name in dirnames:
                    full = os.path.abspath(os.path.join(root, name))
                    if os.path.islink(full):
                        files[full] = _file_fingerprint(full)
                    else:
                        dirs.add(full)
                for name in filenames:
                    full = os.path.abspath(os.path.join(root, name))
                    files[full] = _file_fingerprint(full)
        else:
            files[target] = _file_fingerprint(target)
    return files, dirs


def _is_protected(path: str, protected: set[str]) -> bool:
    abs_path = os.path.normcase(os.path.abspath(path))
    for item in protected:
        if abs_path == os.path.normcase(os.path.abspath(item)):
            return True
        try:
            if os.path.samefile(path, item):
                return True
        except OSError:
            pass
    return False


def _verify_sources_unchanged(
    paths: list[str],
    snapshot: tuple[dict[str, tuple], set[str]],
    protected: set[str],
) -> list[str]:
    """Возвращает пути, изменённые, добавленные или удалённые после снимка.

    Защищённые пути (созданный контейнер, keyfile) не считаются изменением источников.
    """
    old_files, old_dirs = snapshot
    new_files, new_dirs = _snapshot_sources(paths)
    changed: list[str] = []
    for path in sorted(set(old_files) | set(new_files)):
        if _is_protected(path, protected):
            continue
        if old_files.get(path) != new_files.get(path):
            changed.append(path)
    for path in sorted(old_dirs ^ new_dirs):
        if not _is_protected(path, protected):
            changed.append(path)
    return changed


def _safe_delete_sources(
    snapshot: tuple[dict[str, tuple], set[str]],
    protected: set[str],
    logger: logging.Logger,
) -> tuple[list[str], list[str]]:
    """Удаляет только файлы из снимка (после повторной сверки отпечатка) и пустые папки."""
    files, dirs = snapshot
    deleted: list[str] = []
    failed: list[str] = []

    for path in sorted(files):
        if _is_protected(path, protected):
            logger.warning("Пропущено удаление защищённого пути: %s", path)
            failed.append(path)
            continue
        try:
            if _file_fingerprint(path) != files[path]:
                raise OSError("файл изменился перед удалением")
            os.remove(path)
            deleted.append(path)
        except OSError as exc:
            logger.warning("Не удалось удалить '%s': %s", path, exc)
            failed.append(path)

    # Папки - от самых глубоких; os.rmdir удаляет только пустые.
    for path in sorted(dirs, key=lambda p: len(p.split(os.sep)), reverse=True):
        try:
            os.rmdir(path)
            deleted.append(path)
        except OSError as exc:
            logger.warning("Папка не удалена '%s': %s", path, exc)
            failed.append(path)

    return deleted, failed


def _offer_delete_sources(
    used_sources: list[str],
    snapshot: tuple[dict[str, tuple], set[str]],
    protected: set[str],
    logger: logging.Logger,
) -> None:
    changed = _verify_sources_unchanged(used_sources, snapshot, protected)
    if changed:
        logger.warning(
            "Удаление отменено: исходные файлы изменились во время упаковки: %s",
            ", ".join(changed),
        )
        return

    print(
        "ВНИМАНИЕ: удаление выполняет сам CLI. Оно не гарантирует защиту от подмены "
        "файлов (race/swap) в момент удаления, а содержимое удалённых файлов может "
        "оставаться восстановимым на диске."
    )
    confirm = normalize_unicode(
        input(
            f"Подтвердите удаление {len(used_sources)} выбранных источников после упаковки (y/n): "
        )
        .strip()
        .lower()
    )
    if confirm not in YES_ANSWERS:
        logger.info("Удаление исходных файлов отменено пользователем.")
        return

    deleted, failed = _safe_delete_sources(snapshot, protected, logger)
    logger.info("Удалено объектов: %d", len(deleted))
    if failed:
        logger.warning("Не удалено или пропущено (%d): %s", len(failed), ", ".join(failed))


# --------------------------------------------------------------------------
# pack
# --------------------------------------------------------------------------

def run_pack(args: argparse.Namespace, logger: logging.Logger) -> int:
    level = args.level
    keyfile_arg = (
        normalize_unicode(args.keyfile.strip()) if args.keyfile and args.keyfile.strip() else None
    )

    # Fail fast: всё, что можно проверить до пароля и долгой работы.
    if level == 3:
        if not keyfile_arg:
            raise ContainerError(
                "Для уровня 3 (paranoid) обязательно укажите --keyfile до начала работы."
            )
        _require_paranoid_support()
    elif keyfile_arg:
        logger.warning("--keyfile используется только на уровне 3 и будет проигнорирован.")

    output_path = os.path.abspath(resolve_container_output_path(args.output, args.name))
    if os.path.lexists(output_path):
        raise ContainerError(f"Контейнер уже существует и не будет перезаписан: {output_path}")
    if not os.path.isdir(os.path.dirname(output_path)):
        raise ContainerError(f"Каталог для контейнера не существует: {os.path.dirname(output_path)}")
    # data_name == реальное имя файла контейнера (для уровня 3 оно привязывается в AAD).
    container_label = normalize_unicode(os.path.basename(output_path))

    # Keyfile читается один раз; тот же буфер идёт и в шифрование, и в проверку.
    keyfile_data = _load_keyfile(keyfile_arg) if level == 3 else None
    try:
        return _pack_core(args, logger, output_path, container_label, keyfile_data, keyfile_arg)
    finally:
        if keyfile_data is not None:
            wipe(keyfile_data)
            logger.debug("Буфер keyfile затёрт.")


def _pack_core(
    args: argparse.Namespace,
    logger: logging.Logger,
    output_path: str,
    container_label: str,
    keyfile_data: bytearray | None,
    keyfile_arg: str | None,
) -> int:
    level = args.level
    selection = [normalize_unicode(s) for s in args.sources]
    password = ask_password_for_pack(level=level, generate=args.generate, logger=logger)

    # Снимок делается ДО упаковки; при повторном выборе - сразу перед новой упаковкой.
    state = {"sources": selection, "snapshot": _snapshot_sources(selection)}

    def on_reselect(current_sel: tuple[str, ...], msg: str) -> list[str] | None:
        revised = _choose_sources_again(current_sel, msg)
        if revised:
            state["sources"] = [normalize_unicode(x) for x in revised]
            state["snapshot"] = _snapshot_sources(state["sources"])
        return revised

    archive_bytes = pack_with_reselection(selection, on_reselect, archive_format=args.format)
    if archive_bytes is None:
        logger.info("Упаковка отменена пользователем.")
        return 1
    used_sources, snapshot = state["sources"], state["snapshot"]

    # Length hiding (только уровень 3): размер считает crypto, junk создаёт модуль файлов.
    payload = _add_paranoid_padding(archive_bytes, logger) if level == 3 else archive_bytes

    if len(payload) + AEAD_TAG_SIZE + HEADER_RESERVE > MAX_CONTAINER_SIZE:
        raise ContainerError(
            "Контейнер получится больше допустимого размера "
            f"({MAX_CONTAINER_SIZE} байт). Уменьшите выбор файлов."
        )

    ciphertext, crypto_meta = _encrypt_payload(
        payload, password, level, container_label, keyfile_data
    )
    payload = None  # освобождаем крупный буфер как можно раньше

    container_bytes = _encode_container_bytes(
        args.format, crypto_meta, container_label, ciphertext
    )
    ciphertext = None
    if len(container_bytes) > MAX_CONTAINER_SIZE:
        raise ContainerError(
            f"Контейнер ({len(container_bytes)} байт) превышает лимит {MAX_CONTAINER_SIZE} байт. "
            "Уменьшите выбор файлов."
        )

    def verify_container(actual_bytes: bytes) -> bool:
        """Контракт write_verified_container: вернуть ровно True/False."""
        try:
            fmt, info, ct = _decode_container_bytes(actual_bytes)
            plain = _decrypt_payload(info, ct, password, container_label, keyfile_data)
            if info["level"] != level or fmt != args.format:
                logger.warning("Проверка контейнера: уровень или формат не совпали с ожидаемыми.")
                return False
            if plain != archive_bytes:
                logger.warning("Проверка контейнера: расшифрованный архив отличается от исходного.")
                return False
            return True
        except Exception as exc:
            logger.warning(
                "Проверка контейнера не пройдена: %s: %s",
                type(exc).__name__,
                exc,
                exc_info=logger.isEnabledFor(logging.DEBUG),
            )
            return False

    write_verified_container(output_path, container_bytes, verify_container)
    container_bytes = None
    archive_bytes = None

    if args.delete_source:
        protected = {output_path}
        if keyfile_arg:
            protected.add(os.path.abspath(keyfile_arg))
        _offer_delete_sources(used_sources, snapshot, protected, logger)

    logger.info("Контейнер '%s' успешно создан и проверен: %s", container_label, output_path)
    return 0


# --------------------------------------------------------------------------
# unpack
# --------------------------------------------------------------------------

def _pick_container_interactive(search_dir: str = ".") -> str:
    """Находит контейнеры в указанном каталоге и предлагает выбрать один по номеру."""
    norm_dir = normalize_unicode(search_dir or ".")
    if not os.path.isdir(norm_dir):
        raise ContainerError(f"Каталог не найден: {norm_dir}")

    candidates: list[str] = []
    for entry in sorted(os.listdir(norm_dir)):
        full_path = os.path.join(norm_dir, entry)
        if not os.path.isfile(full_path):
            continue
        if entry.lower().endswith(CONTAINER_EXTENSIONS) or "." not in entry:
            candidates.append(full_path)

    if not candidates:
        raise ContainerError(f"В каталоге '{norm_dir}' не найдено подходящих контейнеров.")

    print(f"Доступные контейнеры в '{norm_dir}':")
    for idx, path in enumerate(candidates, start=1):
        print(f"  {idx}. {os.path.basename(path)} ({path})")

    while True:
        choice = normalize_unicode(input("Выберите номер контейнера (или Enter для отмены): ").strip())
        if not choice:
            raise ContainerError("Выбор контейнера отменён пользователем.")
        if choice.isdigit():
            num = int(choice)
            if 1 <= num <= len(candidates):
                return candidates[num - 1]
        print(f"Введите число от 1 до {len(candidates)}.")


def _select_ids_by_numbers(
    entries: list[dict],
    raw_numbers: list[str],
    scoped_entries: list[dict] | None = None,
) -> list[str]:
    """
    Переводит порядковые номера (1..N) в ID файлов.
    Если передан scoped_entries (например, результаты --search), нумерация идёт по ним.
    """
    pool = scoped_entries if scoped_entries is not None else entries
    selected: list[str] = []
    seen_ids: set[str] = set()
    for token in raw_numbers:
        if not token.isdigit():
            raise ContainerError(f"Некорректный порядковый номер файла: {token}")
        idx = int(token)
        if idx < 1 or idx > len(pool):
            raise ContainerError(f"Порядковый номер вне диапазона (1..{len(pool)}): {idx}")
        file_id = pool[idx - 1]["id"]
        if file_id not in seen_ids:
            seen_ids.add(file_id)
            selected.append(file_id)
    return selected


def _print_entries(entries: list[dict]) -> None:
    for pos, item in enumerate(entries, start=1):
        print(f"{pos}. {item['id']} | {item['path']} | {item['size']} B")


def _open_container(args, logger) -> tuple[OpenArchive, str]:
    """Читает контейнер, проверяет заголовок до пароля, расшифровывает и открывает архив."""
    if args.select_container or not args.container:
        search_dir = (
            args.container
            if args.container and os.path.isdir(normalize_unicode(args.container))
            else "."
        )
        container_path = normalize_unicode(_pick_container_interactive(search_dir))
    else:
        container_path = normalize_unicode(args.container)

    if not os.path.isfile(container_path):
        raise ContainerError(f"Файл контейнера не найден: {container_path}")

    keyfile_arg = (
        normalize_unicode(args.keyfile.strip()) if args.keyfile and args.keyfile.strip() else None
    )
    container_basename = normalize_unicode(os.path.basename(container_path))

    raw_container = read_container(container_path)
    archive_format, crypto_info, ciphertext = _decode_container_bytes(raw_container)
    raw_container = None
    level = crypto_info["level"]

    keyfile_data = None
    try:
        # Fail fast: до запроса пароля.
        if level == 3:
            if not keyfile_arg:
                raise ContainerError(
                    "Контейнер уровня 3 (paranoid): необходимо указать --keyfile."
                )
            _require_paranoid_support()
            if crypto_info["data_name"] != container_basename:
                # Быстрая понятная диагностика. Авторитетная проверка - в AAD (crypto).
                raise ContainerError(
                    "Имя файла контейнера не совпадает с именем, привязанным при создании "
                    "(контейнер переименован или заголовок изменён)."
                )
            keyfile_data = _load_keyfile(keyfile_arg)
        elif keyfile_arg:
            logger.warning("--keyfile используется только на уровне 3 и будет проигнорирован.")

        archive_bytes = _decrypt_with_retries(
            crypto_info, ciphertext, container_basename, keyfile_data, logger
        )
    finally:
        if keyfile_data is not None:
            wipe(keyfile_data)
            logger.debug("Буфер keyfile затёрт.")
    ciphertext = None

    opened = OpenArchive(archive_bytes, archive_format)
    return opened, container_path


def run_unpack(args: argparse.Namespace, logger: logging.Logger) -> int:
    output_dir = normalize_unicode(args.output_dir)
    search_query = None
    if args.search is not None:
        search_query = normalize_unicode(args.search)
        if not search_query.strip():
            raise ContainerError("Пустой поисковый запрос: ничего не будет найдено или извлечено.")

    opened, _ = _open_container(args, logger)
    entries = opened.list_files()

    found: list[dict] | None = None
    if search_query is not None:
        found = search_files(entries, search_query)
        if not found:
            logger.info("По запросу '%s' ничего не найдено - извлекать нечего.", search_query)
            return 0
        _print_entries(found)

    if args.list_index:
        _print_entries(entries)

    selected_ids: list[str] | None = None
    if args.index_nums:
        # Нумерация идёт по результатам поиска, если он был.
        selected_ids = _select_ids_by_numbers(entries, args.index_nums, scoped_entries=found)
    elif args.ids:
        selected_ids = [normalize_unicode(x) for x in args.ids]
    elif found is not None and args.extract:
        # --search + --extract: восстанавливаем ТОЛЬКО найденное.
        selected_ids = [item["id"] for item in found]

    wants_restore = (
        selected_ids is not None
        or args.extract
        or (not args.list_index and found is None)
    )
    if not wants_restore:
        return 0

    restored = opened.restore_files(output_dir, selected_ids=selected_ids)
    logger.info("Восстановлено файлов: %d -> %s", len(restored), output_dir)
    return 0


# --------------------------------------------------------------------------
# Командная строка
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CLI для зашифрованных контейнеров")
    parser.add_argument("-v", "--verbose", action="store_true", help="Подробный вывод")
    parser.add_argument("--keyfile", default=None, help="Путь к keyfile (для уровня 3 / paranoid)")

    # Те же опции можно писать и после подкоманды; SUPPRESS сохраняет значение из главного парсера.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS,
                        help="Подробный вывод")
    common.add_argument("--keyfile", default=argparse.SUPPRESS,
                        help="Путь к keyfile (для уровня 3 / paranoid)")

    subparsers = parser.add_subparsers(dest="command", required=True)

    pack_p = subparsers.add_parser("pack", parents=[common],
                                   help="Упаковать и зашифровать файлы/папки")
    pack_p.add_argument("sources", nargs="+", help="Файлы или папки")
    pack_p.add_argument("-o", "--output", default=None, help="Путь к контейнеру или целевой каталог")
    pack_p.add_argument("-n", "--name", default=None, help="Имя контейнера, заданное пользователем")
    pack_p.add_argument("-f", "--format", choices=FORMATS, default="zip", help="Формат архива")
    pack_p.add_argument(
        "-l", "--level", type=int, choices=[1, 2, 3], default=2,
        help="Уровень шифрования: 1 (fast), 2 (normal), 3 (paranoid)",
    )
    pack_p.add_argument("--generate", action="store_true", help="Сгенерировать пароль")
    pack_p.add_argument("--delete-source", action="store_true", help="Удалить исходники после успеха")

    unpack_p = subparsers.add_parser("unpack", parents=[common],
                                     help="Просмотр индекса, поиск и распаковка")
    unpack_p.add_argument("container", nargs="?", default=None, help="Путь к контейнеру или каталог")
    unpack_p.add_argument("--select-container", action="store_true",
                          help="Выбрать существующий контейнер из списка")
    unpack_p.add_argument("-d", "--output-dir", default="unpacked", help="Папка назначения")
    unpack_p.add_argument("--list", dest="list_index", action="store_true", help="Показать индекс")
    unpack_p.add_argument("--search", default=None, help="Поиск по индексу")
    unpack_p.add_argument("--ids", nargs="+", default=None, help="ID файлов для восстановления")
    unpack_p.add_argument("--index-nums", nargs="+", default=None,
                          help="Порядковые номера файлов из списка/поиска (1, 2, ...)")
    unpack_p.add_argument("--extract", action="store_true", help="Распаковать архив")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = setup_logging(verbose=args.verbose)

    try:
        if args.command == "pack":
            return run_pack(args, logger)
        if args.command == "unpack":
            return run_unpack(args, logger)
        return 1
    except KeyboardInterrupt:
        print("\nОперация прервана пользователем.")
        return 130
    except EOFError:
        logger.error("Ввод прерван: нет данных для интерактивного запроса.")
        return 1
    except SelectionTooLarge as exc:
        logger.error("Ошибка размера выбора: %s", exc)
        return 1
    except ContainerError as exc:
        logger.error("Ошибка контейнера/валидации: %s", exc)
        logger.debug("Подробности:", exc_info=True)
        return 1
    except OSError as exc:
        logger.error("Ошибка файловой системы: %s", exc)
        logger.debug("Подробности:", exc_info=True)
        return 1
    except (ValueError, TypeError, RuntimeError) as exc:
        logger.error("Ошибка данных или шифрования: %s", exc)
        logger.debug("Подробности:", exc_info=True)
        return 1
    except Exception as exc:
        logger.error("Непредвиденная ошибка: %s", exc)
        logger.debug("Подробности:", exc_info=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
