import argparse
import getpass
import json
import logging
import os
import secrets
import string
import sys
import unicodedata

# --- Импорты из модуля Кирилла ---
from container_io import (  # замените на реальное имя файла Кирилла при сборке
    ContainerError,
    FORMATS,
    OpenArchive,
    SelectionTooLarge,
    pack_with_reselection,
    read_container,
    read_keyfile,
    search_files,
    write_verified_container,
)

# --- Импорты из криптомодуля Димы ---
from crypto_mod import (
    decrypt,
    fast_crypt_data,
    fast_decrypt_data,
    hide_len_size,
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

CONTAINER_HEADER_VERSION = 1
CONTAINER_EXTENSIONS = (".cnt", ".bin", ".enc", ".vault", ".pkg")
PARANOID_ROUND_NUM = 1


def normalize_unicode(text: str) -> str:
    """Приводит строки (например, 'й' и 'и + ˘') к единой форме NFC."""
    return unicodedata.normalize("NFC", text)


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
                return os.path.join(clean_output, clean_name)
            parent_dir = os.path.dirname(clean_output)
            return os.path.join(parent_dir, clean_name) if parent_dir else clean_name
        return clean_name

    if clean_output:
        return clean_output

    raise ContainerError("Необходимо указать имя контейнера (--name) или путь вывода (-o/--output).")


def validate_keyfile_early(keyfile_path: str | None, level: int | None) -> str | None:
    """Проверяет обязательность и корректность keyfile до начала упаковки/распаковки."""
    norm_path = (
        normalize_unicode(keyfile_path.strip())
        if keyfile_path and keyfile_path.strip()
        else None
    )
    if level == 3 and not norm_path:
        raise ContainerError("Для уровня 3 (paranoid) обязательно укажите --keyfile до начала работы.")
    if norm_path:
        kf = read_keyfile(norm_path)
        wipe(kf)
    return norm_path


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
        chosen_specials = rng.sample(special_pool, k=min_special)
        chars.extend(chosen_specials)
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
            if ans in ("y", "yes", "д", "да"):
                return pwd
            if ans in ("n", "no", "н", "нет"):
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


def _choose_sources_again(
    current_selection: tuple[str, ...], message: str
) -> list[str] | None:
    print(f"\nВнимание: {message}")
    print("Текущий выбор:", ", ".join(current_selection))
    while True:
        raw = normalize_unicode(
            input("Введите новые пути через пробел или оставьте пустым для отмены: ").strip()
        )
        if not raw:
            return None
        return [normalize_unicode(item) for item in raw.split()]


def _encrypt_payload(
    payload: bytes,
    password: str,
    level: int,
    data_name: str,
    keyfile_path: str | None,
    logger: logging.Logger,
) -> dict:
    password = normalize_unicode(password)
    data_name = normalize_unicode(data_name)

    if level == 1:
        res = fast_crypt_data(payload, password, data_name)
        return {
            "version": 1,
            "level": level,
            "data_name": data_name,
            "salt": res["salt"].hex(),
            "nonce": res["nonce"].hex(),
            "crypted": res["crypted"].hex(),
        }
    if level == 2:
        res = normal_crypt_data(payload, password, data_name, len(payload))
        return {
            "version": 1,
            "level": level,
            "data_name": data_name,
            "salt": res["salt"].hex(),
            "nonce": res["nonce"].hex(),
            "crypted": res["crypted"].hex(),
        }
    if level == 3:
        if not keyfile_path:
            raise ContainerError("Для уровня 3 (paranoid) необходимо указать --keyfile.")
        kf_buf = read_keyfile(normalize_unicode(keyfile_path))
        try:
            res = paranoid_crypt_data(payload, password, data_name, kf_buf)
        finally:
            wipe(kf_buf)
            logger.debug("Буфер keyfile затёрт после шифрования.")

        meta = {
            "version": 1,
            "level": level,
            "data_name": data_name,
            "crypted": res["crypted"].hex(),
        }
        if "aad" in res and res["aad"] is not None:
            meta["aad"] = bytes(res["aad"]).hex()
        if "salt" in res and res["salt"] is not None:
            meta["salt"] = bytes(res["salt"]).hex()
        if "nonce" in res and res["nonce"] is not None:
            meta["nonce"] = bytes(res["nonce"]).hex()
        return meta

    raise ContainerError(f"Неизвестный уровень шифрования: {level}")


def _decrypt_payload(
    envelope: dict,
    password: str,
    keyfile_path: str | None,
    logger: logging.Logger,
) -> tuple[bytes, int]:
    password = normalize_unicode(password)
    if not isinstance(envelope, dict):
        raise ContainerError("Некорректный блок криптографических метаданных.")

    level = envelope.get("level")
    data_name = normalize_unicode(envelope.get("data_name", "archive"))
    try:
        crypted = bytes.fromhex(envelope["crypted"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ContainerError("Повреждены зашифрованные данные в контейнере.") from exc

    plain: bytes | bytearray
    if level == 1:
        try:
            salt = bytes.fromhex(envelope["salt"])
            nonce = bytes.fromhex(envelope["nonce"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ContainerError("Повреждены salt/nonce в контейнере.") from exc
        plain = fast_decrypt_data(crypted, password, salt, nonce, data_name)
    elif level == 2:
        try:
            salt = bytes.fromhex(envelope["salt"])
            nonce = bytes.fromhex(envelope["nonce"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ContainerError("Повреждены salt/nonce в контейнере.") from exc
        plain = normal_decrypt_data(crypted, password, salt, nonce, data_name)
    elif level == 3:
        if not keyfile_path:
            raise ContainerError("Для уровня 3 (paranoid) необходимо указать --keyfile.")
        kf_buf = read_keyfile(normalize_unicode(keyfile_path))
        try:
            if "aad" in envelope and envelope["aad"]:
                aad_bytes = bytes.fromhex(envelope["aad"])
                plain = paranoid_decrypt_data(
                    crypted, password, aad_bytes, data_name, kf_buf
                )
            else:
                salt = bytes.fromhex(envelope["salt"])
                nonce = bytes.fromhex(envelope["nonce"])
                plain = paranoid_decrypt_data(crypted, password, salt, nonce, data_name)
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


def _encode_container_bytes(
    archive_format: str,
    enc_meta: dict,
    container_name: str | None = None,
) -> bytes:
    """
    Сохраняет только заголовок и зашифрованные данные (без незашифрованной копии архива).
    """
    header_obj = {
        "header_version": CONTAINER_HEADER_VERSION,
        "archive_format": archive_format,
        "container_name": normalize_unicode(container_name) if container_name else None,
        "crypto": enc_meta,
    }
    header_raw = json.dumps(header_obj, ensure_ascii=False).encode("utf-8")
    return len(header_raw).to_bytes(4, "big") + header_raw


def _decode_container_bytes(container_bytes: bytes) -> tuple[str, dict]:
    """Проверяет структуру и версию заголовка контейнера и извлекает метаданные."""
    if not isinstance(container_bytes, (bytes, bytearray)) or len(container_bytes) < 4:
        raise ContainerError("Контейнер повреждён или имеет некорректный размер.")

    header_len = int.from_bytes(container_bytes[:4], "big")
    if header_len <= 0 or 4 + header_len > len(container_bytes):
        raise ContainerError("Некорректная длина заголовка контейнера.")

    header_raw = container_bytes[4 : 4 + header_len]
    try:
        header_obj = json.loads(header_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContainerError("Повреждён заголовок контейнера.") from exc

    if not isinstance(header_obj, dict):
        raise ContainerError("Неверная структура заголовка контейнера.")

    version = header_obj.get("header_version")
    if type(version) is not int or version != CONTAINER_HEADER_VERSION:
        raise ContainerError(f"Неподдерживаемая версия заголовка контейнера: {version}")

    archive_format = header_obj.get("archive_format")
    if archive_format not in FORMATS:
        raise ContainerError("Неизвестный формат архива в заголовке контейнера.")

    crypto_meta = header_obj.get("crypto")
    if not isinstance(crypto_meta, dict):
        raise ContainerError("Отсутствуют криптографические метаданные в заголовке.")

    return archive_format, crypto_meta


def _file_fingerprint(path: str) -> tuple[int, int, int, int]:
    st = os.stat(path, follow_symlinks=False)
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _snapshot_sources(paths: list[str]) -> dict[str, tuple[int, int, int, int]]:
    """Фиксирует размер и время изменения источников для контроля изменений во время упаковки."""
    snap: dict[str, tuple[int, int]] = {}
    for raw in paths:
        target = normalize_unicode(raw)
        if os.path.isfile(target):
            st = os.stat(target)
            snap[os.path.abspath(target)] = (st.st_size, st.st_mtime_ns)
        elif os.path.isdir(target):
            for root, _, files in os.walk(target):
                for name in files:
                    fp = os.path.join(root, name)
                    if os.path.isfile(fp):
                        snap[os.path.abspath(fp)] = _file_fingerprint(fp)
        elif os.path.islink(target):
            snap[os.path.abspath(target)] = _file_fingerprint(target)
    return snap


def _verify_sources_unchanged(
    paths: list[str],
    initial_snap: dict[str, tuple[int, int, int, int]],
) -> list[str]:
    """Возвращает список файлов источников, которые изменились или пропали после начала упаковки."""
    changed: list[str] = []
    for raw in paths:
        target = normalize_unicode(raw)
        if not os.path.lexists(target):
            changed.append(target)
            continue
        if os.path.isfile(target):
            abs_fp = os.path.abspath(target)
            if initial_snap.get(abs_fp) != _file_fingerprint(target):
                changed.append(target)
        elif os.path.isdir(target):
            for root, _, files in os.walk(target):
                for name in files:
                    fp = os.path.join(root, name)
                    abs_fp = os.path.abspath(fp)
                    if not os.path.exists(fp):
                        changed.append(fp)
                        continue
                    if initial_snap.get(abs_fp) != _file_fingerprint(fp):
                        changed.append(fp)
    # Также замечаем файлы из исходного снимка, удалённые из выбранных папок.
    for abs_fp in initial_snap:
        if not os.path.lexists(abs_fp) and abs_fp not in changed:
            changed.append(abs_fp)
    return changed


def _safe_delete_sources(
    paths: list[str],
    source_snapshot: dict[str, tuple[int, int, int, int]],
    protected_paths: set[str],
    logger: logging.Logger,
) -> tuple[list[str], list[str]]:
    """
    Удаляет только те источники, которые реально входили в итоговый выбор и не защищены.
    Возвращает (удалённые, не_удалённые).
    """
    deleted: list[str] = []
    failed: list[str] = []

    for raw in paths:
        target = normalize_unicode(raw)
        abs_target = os.path.abspath(target)

        is_snapshotted_dir = any(
            path.startswith(abs_target + os.sep) for path in source_snapshot
        )
        if abs_target not in source_snapshot and not is_snapshotted_dir:
            logger.warning("Пропущен файл вне финального списка источников: %s", target)
            failed.append(target)
            continue

        if abs_target in protected_paths:
            logger.warning("Пропущено удаление защищённого пути: %s", target)
            failed.append(target)
            continue

        if not os.path.lexists(target):
            failed.append(target)
            continue

        try:
            if os.path.isdir(target) and not os.path.islink(target):
                # Удаляем только файлы, существовавшие в исходном снимке. Любой
                # новый файл остаётся на месте и не может быть удалён рекурсивно.
                child_paths = sorted(
                    (p for p in source_snapshot if p.startswith(abs_target + os.sep)),
                    key=lambda p: p.count(os.sep),
                    reverse=True,
                )
                for abs_fp in child_paths:
                    if abs_fp in protected_paths or not os.path.lexists(abs_fp):
                        continue
                    if _file_fingerprint(abs_fp) != source_snapshot[abs_fp]:
                        logger.warning("Пропущен изменённый после подтверждения файл: %s", abs_fp)
                        failed.append(abs_fp)
                        continue
                    os.remove(abs_fp)
                # Удаляются только пустые каталоги; новые/изменённые элементы сохраняются.
                for root, dirs, _ in os.walk(target, topdown=False):
                    for name in dirs:
                        try:
                            os.rmdir(os.path.join(root, name))
                        except OSError:
                            pass
                try:
                    os.rmdir(target)
                except OSError:
                    pass
            elif os.path.isfile(target) or os.path.islink(target):
                if _file_fingerprint(target) != source_snapshot[abs_target]:
                    raise OSError("Файл изменился после подтверждения удаления")
                os.remove(target)
            if not os.path.lexists(target):
                deleted.append(target)
            elif os.path.isdir(target) and not os.path.islink(target):
                logger.info("Каталог сохранён, поскольку содержит новые или изменённые файлы: %s", target)
                failed.append(target)
        except OSError as exc:
            logger.warning("Не удалось удалить '%s': %s", target, exc)
            failed.append(target)

    return deleted, failed


def run_pack(args: argparse.Namespace, logger: logging.Logger) -> int:
    keyfile_path = validate_keyfile_early(args.keyfile, args.level)
    output_path = resolve_container_output_path(args.output, args.name)
    container_label = (
        normalize_unicode(args.name.strip())
        if args.name and args.name.strip()
        else os.path.basename(output_path)
    )

    selection: list[str] = [normalize_unicode(s) for s in args.sources]
    final_sources: list[str] | None = None

    def on_reselect(current_sel: tuple[str, ...], msg: str) -> list[str] | None:
        nonlocal final_sources
        revised = _choose_sources_again(current_sel, msg)
        if revised is not None:
            final_sources = [normalize_unicode(x) for x in revised]
        return revised

    password = ask_password_for_pack(level=args.level, generate=args.generate, logger=logger)
    initial_snap = _snapshot_sources(selection)

    archive_bytes = pack_with_reselection(
        selection,
        on_reselect,
        archive_format=args.format,
    )
    if archive_bytes is None:
        logger.info("Упаковка отменена пользователем.")
        return 1

    used_sources = final_sources if final_sources is not None else selection
    if final_sources is not None:
        initial_snap = _snapshot_sources(used_sources)

    enc_meta = _encrypt_payload(
        payload=archive_bytes,
        password=password,
        level=args.level,
        data_name=container_label,
        keyfile_path=keyfile_path,
        logger=logger,
    )
    container_bytes = _encode_container_bytes(
            archive_format=args.format,
            enc_meta=enc_meta,
            container_name=container_label,
    )

    def verify_container(actual_bytes: bytes) -> bool:
            try:
                fmt, meta = _decode_container_bytes(actual_bytes)
                decrypted_arch, _ = _decrypt_payload(meta, password, keyfile_path, logger)
                return bool(decrypted_arch == archive_bytes and fmt == args.format)
            except Exception:
                return False

    write_verified_container(output_path, container_bytes, verify_container)
    if args.delete_source:
        modified_sources = _verify_sources_unchanged(used_sources, initial_snap)
        if modified_sources:
            logger.warning(
                "Удаление отменено: исходные файлы изменились во время упаковки: %s",
                ", ".join(modified_sources),
            )
        else:
            confirm = normalize_unicode(
                input(
                    f"Подтвердите удаление {len(used_sources)} выбранных источников после упаковки (y/n): "
                )
                .strip()
                .lower()
            )
            if confirm in ("y", "yes", "д", "да"):
                protected = {os.path.abspath(output_path)}
                if keyfile_path:
                    protected.add(os.path.abspath(keyfile_path))

                deleted, failed = _safe_delete_sources(used_sources, initial_snap, protected, logger)
                logger.info("Удалено источников: %d", len(deleted))
                if failed:
                    logger.warning(
                        "Не удалось удалить или пропущено (%d): %s", len(failed), ", ".join(failed)
                    )
            else:
                logger.info("Удаление исходных файлов отменено пользователем.")

    logger.info("Контейнер '%s' успешно создан и проверен: %s", container_label, output_path)
    return 0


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


def run_unpack(args: argparse.Namespace, logger: logging.Logger) -> int:
    if args.select_container or not args.container:
        search_dir = (
            args.container
            if args.container and os.path.isdir(normalize_unicode(args.container))
            else "."
        )
        container_path = normalize_unicode(_pick_container_interactive(search_dir))
    else:
        container_path = normalize_unicode(args.container)

    output_dir = normalize_unicode(args.output_dir)
    search_query = normalize_unicode(args.search) if args.search is not None else None
    keyfile_path = validate_keyfile_early(args.keyfile, None)

    if not os.path.exists(container_path):
        raise ContainerError(f"Файл контейнера не найден: {container_path}")

    password = normalize_unicode(getpass.getpass("Введите пароль контейнера: "))
    if not password:
        raise ContainerError("Пароль не может быть пустым.")

    raw_container = read_container(container_path)
    archive_format, enc_meta = _decode_container_bytes(raw_container)
    archive_bytes, _ = _decrypt_payload(enc_meta, password, keyfile_path, logger)

    opened = OpenArchive(archive_bytes, archive_format)
    entries = opened.list_files()

    active_view_entries: list[dict] | None = None

    if search_query:
        found = search_files(entries, search_query)
        active_view_entries = found
        for pos, item in enumerate(found, start=1):
            print(f"{pos}. {item['id']} | {item['path']} | {item['size']} B")
        if not args.list_index and not args.ids and not args.index_nums and not args.extract:
            return 0
        if args.extract and not found:
            logger.info("По запросу ничего не найдено; распаковка не выполнялась.")
            return 0

    if args.list_index:
        if active_view_entries is None:
            active_view_entries = entries
        for pos, item in enumerate(entries, start=1):
            print(f"{pos}. {item['id']} | {item['path']} | {item['size']} B")
        if not args.ids and not args.index_nums and not args.extract:
            return 0

    selected_ids: list[str] | None = None
    if args.index_nums:
        selected_ids = _select_ids_by_numbers(
            entries,
            args.index_nums,
            scoped_entries=active_view_entries,
        )
    elif args.ids:
        selected_ids = [normalize_unicode(x) for x in args.ids]
    elif args.extract and search_query is not None:
        # При сочетании поиска и распаковки восстанавливаются только найденные файлы.
        selected_ids = [item["id"] for item in (active_view_entries or [])]

    if selected_ids is not None or args.extract or (not args.list_index and not search_query):
        restored = opened.restore_files(output_dir, selected_ids=selected_ids)
        logger.info("Восстановлено файлов: %d -> %s", len(restored), output_dir)

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CLI для зашифрованных контейнеров")
    parser.add_argument("-v", "--verbose", action="store_true", help="Подробный вывод")
    parser.add_argument("--keyfile", default=None, help="Путь к keyfile (для уровня 3 / paranoid)")

    subparsers = parser.add_subparsers(dest="command", required=True)

    pack_p = subparsers.add_parser("pack", help="Упаковать и зашифровать файлы/папки")
    pack_p.add_argument("sources", nargs="+", help="Файлы или папки")
    pack_p.add_argument("-o", "--output", default=None, help="Путь к контейнеру или целевой каталог")
    pack_p.add_argument("-n", "--name", default=None, help="Имя контейнера, заданное пользователем")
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
    unpack_p.add_argument("container", nargs="?", default=None, help="Путь к контейнеру или каталог")
    unpack_p.add_argument(
        "--select-container",
        action="store_true",
        help="Выбрать существующий контейнер из списка",
    )
    unpack_p.add_argument("-d", "--output-dir", default="unpacked", help="Папка назначения")
    unpack_p.add_argument("--list", dest="list_index", action="store_true", help="Показать индекс")
    unpack_p.add_argument("--search", default=None, help="Поиск по индексу")
    unpack_p.add_argument("--ids", nargs="+", default=None, help="ID файлов для восстановления")
    unpack_p.add_argument(
        "--index-nums",
        nargs="+",
        default=None,
        help="Порядковые номера файлов из списка/поиска (1, 2, ...)",
    )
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
        logger.error("Ошибка размера выбора: %s", exc)
        return 1
    except ContainerError as exc:
        logger.error("Ошибка контейнера/валидации: %s", exc)
        return 1
    except OSError as exc:
        logger.error("Ошибка файловой системы: %s", exc)
        return 1
    except Exception as exc:
        logger.error("Критическая или криптографическая ошибка: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
