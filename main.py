import argparse
import getpass
import json
import logging
import os
import secrets
import string
import sys

# --- Импорты из модуля Кирилла ---
from container_io import (  # замените на реальное имя файла Кирилла при сборке
    ContainerError,
    FORMATS,
    OpenArchive,
    SelectionTooLarge,
    list_files,
    pack_with_reselection,
    read_container,
    read_keyfile,
    search_files,
    write_verified_container,
)

# --- Импорты из криптомодуля Димы ---
from crypto_mod import (  # замените на реальное имя файла Димы при сборке
    de_hide_len,
    fast_crypt_data,
    fast_decrypt_data,
    hide_len,
    normal_crypt_data,
    normal_decrypt_data,
    paranoid_crypt_data,
    paranoid_decrypt_data,
    wipe,
)

LEVEL_NAMES = {
    1: "fast (уровень 1)",
    2: "normal (уровень 2)",
    3: "paranoid (уровень 3)",
}


def setup_logging(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("crypto_container_cli")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter("%(levelname)s: %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def validate_password_for_level(password: str, level: int) -> tuple[bool, list[str]]:
    """
    Уровень 1 (fast): минимум 8 символов, 3 цифры, 1 заглавная буква, 1 спецсимвол.
    Уровень 2 (normal): минимум 12 символов, 3 цифры, 1 заглавная буква, 1 спецсимвол.
    Уровень 3 (paranoid): минимум 16 символов, 6 цифр, 2 заглавные буквы, 2 разных спецсимвола.
    """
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
    if level == 1:
        length, min_digits, min_upper, min_special = 12, 3, 1, 1
        special_pool = ["!"]
    elif level == 2:
        length, min_digits, min_upper, min_special = 16, 4, 2, 2
        special_pool = ["@", "#"]
    else:
        length, min_digits, min_upper, min_special = 24, 6, 3, 3
        special_pool = ["!", "@", "#", "$", "%", "^", "&", "*"]

    chars: list[str] = []
    chars.extend(secrets.choice(string.digits) for _ in range(min_digits))
    chars.extend(secrets.choice(string.ascii_uppercase) for _ in range(min_upper))

    if level == 3:
        chars.extend(secrets.sample(special_pool, k=min_special))
        pool = string.ascii_letters + string.digits + "".join(special_pool)
    else:
        chars.extend(secrets.choice(special_pool) for _ in range(min_special))
        pool = string.ascii_letters + string.digits + special_pool[0]

    while len(chars) < length:
        chars.append(secrets.choice(pool))

    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def ask_password_for_pack(level: int, generate: bool, logger: logging.Logger) -> str:
    label = LEVEL_NAMES.get(level, str(level))
    if generate:
        pwd = generate_password_for_level(level)
        print(f"Сгенерированный пароль ({label}): {pwd}")
        while True:
            ans = input("Вы сохранили этот пароль в надёжном месте? (y/n): ").strip().lower()
            if ans in ("y", "yes", "д", "да"):
                return pwd
            if ans in ("n", "no", "н", "нет"):
                raise ContainerError("Операция отменена: сохранение пароля не подтверждено.")
            print("Введите 'y' или 'n'.")

    while True:
        pwd = getpass.getpass(f"Введите пароль ({label}): ")
        if not pwd:
            print("Ошибка: пароль не может быть пустым.")
            continue
        ok, errors = validate_password_for_level(pwd, level)
        if not ok:
            print(f"Пароль не подходит для уровня {level}: {', '.join(errors)}.")
            continue
        pwd2 = getpass.getpass("Повторите пароль: ")
        if pwd != pwd2:
            print("Ошибка: пароли не совпадают.")
            continue
        logger.debug("Пароль принят для уровня %d.", level)
        return pwd


def _choose_sources_again(current_selection: tuple[str, ...], message: str) -> list[str] | None:
    print(f"\nВнимание: {message}")
    print("Текущий выбор:", ", ".join(current_selection))
    while True:
        raw = input("Введите новые пути через пробел или оставьте пустым для отмены: ").strip()
        if not raw:
            return None
        return raw.split()


def _encrypt_payload(
    payload: bytes,
    password: str,
    level: int,
    data_name: str,
    keyfile_path: str | None,
    logger: logging.Logger,
) -> dict:
    if level == 1:
        res = fast_crypt_data(payload, password, data_name)
    elif level == 2:
        res = normal_crypt_data(payload, password, data_name, len(payload))
    elif level == 3:
        if not keyfile_path:
            raise ContainerError("Для уровня 3 (paranoid) необходимо указать --keyfile.")
        kf_buf = read_keyfile(keyfile_path)
        try:
            res = paranoid_crypt_data(payload, password, data_name, kf_buf)
        finally:
            wipe(kf_buf)
            logger.debug("Буфер keyfile затёрт после шифрования.")
    else:
        raise ContainerError(f"Неизвестный уровень шифрования: {level}")

    return {
        "version": 1,
        "level": level,
        "data_name": data_name,
        "salt": res["salt"].hex(),
        "nonce": res["nonce"].hex(),
        "crypted": res["crypted"].hex(),
    }


def _decrypt_payload(
    envelope: dict,
    password: str,
    keyfile_path: str | None,
    logger: logging.Logger,
) -> tuple[bytes, int]:
    level = envelope.get("level")
    data_name = envelope.get("data_name", "archive")
    salt = bytes.fromhex(envelope["salt"])
    nonce = bytes.fromhex(envelope["nonce"])
    crypted = bytes.fromhex(envelope["crypted"])

    if level == 1:
        plain = fast_decrypt_data(crypted, password, salt, nonce, data_name)
    elif level == 2:
        plain = normal_decrypt_data(crypted, password, salt, nonce, data_name)
    elif level == 3:
        if not keyfile_path:
            raise ContainerError("Для уровня 3 (paranoid) необходимо указать --keyfile.")
        kf_buf = read_keyfile(keyfile_path)
        try:
            plain = paranoid_decrypt_data(crypted, password, salt, nonce, data_name, kf_buf)
        finally:
            wipe(kf_buf)
            logger.debug("Буфер keyfile затёрт после расшифрования.")
    else:
        raise ContainerError(f"Неизвестный уровень шифрования в контейнере: {level}")

    if isinstance(plain, bytearray):
        try:
            return bytes(plain), level
        finally:
            wipe(plain)
    return bytes(plain), level


def _encode_container_bytes(archive_bytes: bytes, archive_format: str, enc_meta: dict) -> bytes:
    header_obj = {
        "archive_format": archive_format,
        "crypto": enc_meta,
    }
    header_raw = json.dumps(header_obj, ensure_ascii=False).encode("utf-8")
    return len(header_raw).to_bytes(4, "big") + header_raw + archive_bytes


def _decode_container_bytes(container_bytes: bytes) -> tuple[str, dict, bytes]:
    if len(container_bytes) < 4:
        raise ContainerError("Повреждённый контейнер.")
    header_len = int.from_bytes(container_bytes[:4], "big")
    end_header = 4 + header_len
    if end_header > len(container_bytes):
        raise ContainerError("Некорректный заголовок контейнера.")
    header_raw = container_bytes[4:end_header]
    archive_bytes = container_bytes[end_header:]
    header_obj = json.loads(header_raw.decode("utf-8"))
    return header_obj["archive_format"], header_obj["crypto"], archive_bytes


def _delete_paths(paths: list[str], logger: logging.Logger) -> None:
    for raw in paths:
        if os.path.isfile(raw) or os.path.islink(raw):
            os.remove(raw)
        elif os.path.isdir(raw):
            for root, dirs, files in os.walk(raw, topdown=False):
                for name in files:
                    os.remove(os.path.join(root, name))
                for name in dirs:
                    os.rmdir(os.path.join(root, name))
            os.rmdir(raw)
        logger.debug("Удалён источник: %s", raw)


def run_pack(args: argparse.Namespace, logger: logging.Logger) -> int:
    password = ask_password_for_pack(level=args.level, generate=args.generate, logger=logger)
    archive_bytes = pack_with_reselection(
        args.sources,
        lambda sel, msg: _choose_sources_again(sel, msg),
        archive_format=args.format,
    )
    if archive_bytes is None:
        logger.info("Упаковка отменена пользователем.")
        return 1

    if args.level == 3:
        hide_len(len(archive_bytes))
        logger.debug("Создан файл маскировки длины для уровня paranoid.")

    try:
        enc_meta = _encrypt_payload(
            payload=archive_bytes,
            password=password,
            level=args.level,
            data_name=os.path.basename(args.output),
            keyfile_path=args.keyfile,
            logger=logger,
        )
        container_bytes = _encode_container_bytes(archive_bytes, args.format, enc_meta)

        def verify_container(actual_bytes: bytes) -> bool:
            try:
                fmt, meta, arch = _decode_container_bytes(actual_bytes)
                decrypted_arch, _ = _decrypt_payload(meta, password, args.keyfile, logger)
                return decrypted_arch == arch and fmt == args.format
            except Exception:
                return False

        write_verified_container(args.output, container_bytes, verify_container)
    finally:
        if args.level == 3:
            de_hide_len()

    if args.delete_source:
        _delete_paths(args.sources, logger)

    logger.info("Контейнер успешно создан и проверен: %s", args.output)
    return 0


def run_unpack(args: argparse.Namespace, logger: logging.Logger) -> int:
    if not os.path.exists(args.container):
        logger.error("Файл контейнера не найден: %s", args.container)
        return 1

    password = getpass.getpass("Введите пароль контейнера: ")
    if not password:
        logger.error("Пароль не может быть пустым.")
        return 1

    raw_container = read_container(args.container)
    archive_format, enc_meta, _ = _decode_container_bytes(raw_container)
    archive_bytes, _ = _decrypt_payload(enc_meta, password, args.keyfile, logger)

    opened = OpenArchive(archive_bytes, archive_format)
    entries = list_files(archive_bytes, archive_format)

    if args.search:
        found = search_files(entries, args.search)
        for item in found:
            print(f"{item['id']} | {item['path']} | {item['size']} B")
        if not args.list_index and not args.ids and not args.extract:
            return 0

    if args.list_index:
        for item in entries:
            print(f"{item['id']} | {item['path']} | {item['size']} B")
        if not args.ids and not args.extract:
            return 0

    if args.ids or args.extract or (not args.list_index and not args.search):
        restored = opened.restore_files(args.output_dir, selected_ids=args.ids)
        logger.info("Восстановлено файлов: %d -> %s", len(restored), args.output_dir)

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CLI для зашифрованных контейнеров")
    parser.add_argument("-v", "--verbose", action="store_true", help="Подробный вывод")
    parser.add_argument("--keyfile", default=None, help="Путь к keyfile (для уровня 3 / paranoid)")

    subparsers = parser.add_subparsers(dest="command", required=True)

    pack_p = subparsers.add_parser("pack", help="Упаковать и зашифровать файлы/папки")
    pack_p.add_argument("sources", nargs="+", help="Файлы или папки")
    pack_p.add_argument("-o", "--output", required=True, help="Путь к контейнеру")
    pack_p.add_argument("-f", "--format", choices=FORMATS, default="zip", help="Формат архива")
    pack_p.add_argument(
        "-l",
        "--level",
        type=int,
        choices=[1, 2, 3],
        default=2,
        help="Уровень шифрования: 1 (fast), 2 (normal), 3 (paranoid)",
    )
    pack_p.add_argument("--generate", action="store_true", help="Сгенерировать пароль")
    pack_p.add_argument("--delete-source", action="store_true", help="Удалить исходники после успеха")

    unpack_p = subparsers.add_parser("unpack", help="Просмотр индекса, поиск и распаковка")
    unpack_p.add_argument("container", help="Путь к контейнеру")
    unpack_p.add_argument("-d", "--output-dir", default="unpacked", help="Папка назначения")
    unpack_p.add_argument("--list", dest="list_index", action="store_true", help="Показать индекс")
    unpack_p.add_argument("--search", default=None, help="Поиск по индексу")
    unpack_p.add_argument("--ids", nargs="+", default=None, help="ID файлов для восстановления")
    unpack_p.add_argument("--extract", action="store_true", help="Распаковать архив")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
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
    except SelectionTooLarge as exc:
        logger.error(str(exc))
        return 1
    except ContainerError as exc:
        logger.error(str(exc))
        return 1
    except Exception as exc:
        logger.error("Ошибка выполнения: %s", exc)
        return 1


if __name__ == "__main__":