import os
import json
import ctypes
import sys
from contextlib import contextmanager
import warnings

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from nacl._sodium import ffi, lib

_lock_warned = False


def libsodium_check():
    """Инициализирует libsodium и проверяет успешность инициализации.

        Returns:
            None.

        Raises:
            RuntimeError: libsodium не удалось инициализировать.
    """
    if lib.sodium_init() < 0:
        raise RuntimeError('Не удалось инициализировать libsodium')


def max_data_size(data):
    """Проверяет что размер данных не превышает лимит 2**30 байт.

        Args:
            data: Проверяемые данные (bytes или bytearray, непустые).

        Returns:
            True, если размер допустим.

        Raises:
            ValueError: Данные пустые или больше 2**30 байт.
            TypeError: Данные не bytes/bytearray.
    """
    max_data_siz = 2 ** 30
    check_bytes(data)
    if len(data) > max_data_siz:
        raise ValueError('слишком большой набор данных')
    return True


def check_not_none(value):
    """Проверяет что значение не None и не пустая строка/буфер.

        Args:
            value: Произвольное значение.

        Returns:
            False для None, пустых str/bytes/bytearray; True иначе
            (число 0 считается присутствующим).
    """
    if value is None:
        return False
    if isinstance(value, str) and len(value) == 0:
        return False
    if isinstance(value, (bytes, bytearray)) and len(value) == 0:
        return False
    return True


def check_bytes(value, exact_len=None, min_len=None):
    """Проверяет тип и длину байтового буфера.

        Args:
            value: Проверяемый объект (bytes или bytearray).
            exact_len: Точная требуемая длина в байтах или None.
            min_len: Минимальная допустимая длина или None.

        Returns:
            True, если все проверки пройдены.

        Raises:
            ValueError: Буфер пуст или длина не удовлетворяет условиям.
            TypeError: Значение не bytes/bytearray.
    """
    if not check_not_none(value):
        raise ValueError('Параметр отсутствует')
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError('Ошибка формата параметра')
    if exact_len is not None and len(value) != exact_len:
        raise ValueError('Параметр имеет некорректную длинну')
    if min_len is not None and len(value) < min_len:
        raise ValueError('Параметр меньше необходимой длинны')
    return True


def check_int(value, min_val=None):
    """Проверяет что значение — целое число не меньше минимума.

        Args:
            value: Проверяемое значение (int).
            min_val: Минимально допустимое значение или None.

        Returns:
            True, если все проверки пройдены.

        Raises:
            ValueError: None, bool или число меньше min_val.
            TypeError: Значение не int.
    """
    if not check_not_none(value):
        raise ValueError('Параметр отсутствует')
    if isinstance(value, bool):
        raise ValueError('Объект булевое а не число')
    if not isinstance(value, int):
        raise TypeError('Параметр не число')
    if min_val is not None and value < min_val:
        raise ValueError('Параметр меньше необходимого значения')
    return True


def aad_maker(level, salt, nonce, iterations=None, data_name=None):
    """Собирает идеальный AAD-заголовок контейнера в формате JSON.

        Args:
            level: Уровень шифрования(1, 2 или 3).
            salt: Соль ровно 16 байт.
            nonce: Nonce ровно 12 байт.
            iterations: Число итераций KDF на уровне 1: 600000..2000000,
                уровне 2:3..10, уровне 3: 5..10; None по умолчанию.
            data_name: Имя файла контейнера без пути (обязательно для
                уровня 3, до 255 байт UTF-8; для уровней fast
                и normal None).

        Returns:
            bytes: компактный JSON без пробелов, не длиннее 4096 байт.

        Raises:
            ValueError: Неверный уровень, длины, итерации, имя или AAD
                длиннее 4096 байт.
        TypeError: salt/nonce не bytes/bytearray.
    """
    if (level not in (1, 2, 3) or not isinstance(level, int)
            or isinstance(level, bool)):
        raise ValueError('Неверная сложность шифрования')
    if iterations is not None:
        if not isinstance(iterations, int):
            raise ValueError('Число итераций должно быть целым числом')
        if level == 1:
            if iterations < 600000 or iterations > 2000000:
                raise ValueError('Недопустимое число итераций для уровня 1')
        elif level == 2:
            if iterations < 3 or iterations > 10:
                raise ValueError('Недопустимое число итераций для уровня 2')
        elif level == 3:
            if iterations < 5 or iterations > 10:
                raise ValueError('Недопустимое число итераций для уровня 3')
    check_bytes(salt, exact_len=16)
    check_bytes(nonce, exact_len=12)
    header = {'level': level, 'salt': salt.hex(), 'nonce': nonce.hex()}
    if level == 3:
        if not isinstance(data_name, str) or not data_name:
            raise ValueError('Для paranoid обязательно имя контейнера')
        if data_name != os.path.basename(data_name):
            raise ValueError(
                'Имя контейнера должно быть именем файла, не путём')
        if len(data_name.encode('utf-8')) > 255:
            raise ValueError('Имя контейнера слишком длинное')
        header['data_name'] = data_name
    elif data_name is not None:
        raise ValueError('Имя контейнера допустимо только для уровня 3')
    if iterations is not None:
        header['iterations'] = iterations
    aad = json.dumps(header,
                     ensure_ascii=False, separators=(",", ":")).encode()
    if len(aad) > 4096:
        raise ValueError('Слишком большой AAD')
    return aad


def parse(aad, container_name=None):
    """Разбирает и валидирует AAD, проверяя каноничность формата.

        Args:
            aad: AAD-заголовок (bytes/bytearray, до 4096 байт).
            container_name: Имя или путь контейнера для сверки с именем
                в AAD уровня 3; None для уровней fast
                и normal.

        Returns:
            dict: ключи 'level' (int), 'salt' (bytes), 'nonce' (bytes),
            'iterations' (int или None), 'data_name' (str или None).

        Raises:
            ValueError: AAD повреждён, неканоничен, слишком велик или
                имя контейнера не совпадает.
    """
    check_bytes(aad)
    if len(aad) > 4096:
        raise ValueError('Слишком большой AAD')
    try:
        header = json.loads(aad.decode("utf-8"))
        level = header["level"]
        salt = bytes.fromhex(header["salt"])
        nonce = bytes.fromhex(header["nonce"])
        iterations = header.get("iterations")
        data_name = header.get("data_name")
        ideal_aad = aad_maker(level, salt, nonce, iterations, data_name)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("Некорректный AAD")
    if ideal_aad != aad:
        raise ValueError("Изменён формат AAD")
    if data_name is not None:
        if container_name is None:
            raise ValueError("Имя контейнера не совпадает")
        if data_name != os.path.basename(container_name):
            raise ValueError("Имя контейнера не совпадает")
    return {'level': level, 'salt': salt, 'nonce': nonce,
            'iterations': iterations, 'data_name': data_name}


def de_aad_maker(aad, container_name=None):
    """Алиас parse для обратной совместимости.

        Args:
            aad: AAD-заголовок контейнера.
            container_name: Имя контейнера для уровня 3 или None.

        Returns:
            dict: результат parse с теми же ключами.

        Raises:
            ValueError: см parse.
    """
    return parse(aad, container_name)


def AES_NI_is_enabled():
    """Проверяет доступность аппаратного AES-NI для уровня
    paranoid.

        Returns:
            bool: True, если libsodium может использовать AES-256-GCM
            с аппаратным ускорением.

        Raises:
            RuntimeError: libsodium не удалось инициализировать.
    """
    libsodium_check()
    return lib.crypto_aead_aes256gcm_is_available() == 1


# Начало заимствования - doc.libsodium.org и SjoerdLangkemper
def os_lock(buf, lock=True):
    if len(buf) == 0:
        return False
    addr = ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))
    if sys.platform == 'win32':
        if lock:
            fn = ctypes.windll.kernel32.VirtualLock
        else:
            fn = ctypes.windll.kernel32.VirtualUnlock
        fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int
        return bool(fn(addr, len(buf)))
    libc = ctypes.CDLL(None, use_errno=True)
    if lock:
        fn = libc.mlock
    else:
        fn = libc.munlock
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int
    return fn(addr, len(buf)) == 0


def lock_memory(buf):
    global _lock_warned
    try:
        ok = os_lock(buf, lock=True)
    except Exception:
        ok = False
    if not ok and not _lock_warned:
        _lock_warned = True
        warnings.warn(
            'mlock/VirtualLock не удался (лимит RLIMIT_MEMLOCK?), '
            'ключевые буферы могут попасть в swap',
            RuntimeWarning, stacklevel=2)
    return ok


def c_buf(buf):
    return ffi.from_buffer("unsigned char[]", buf)


def wipe(buf, unlock=True):
    if buf is None:
        return
    if not isinstance(buf, bytearray):
        raise TypeError('Затирать можно только bytearray')
    if len(buf) == 0:
        return
    lib.sodium_memzero(c_buf(buf), len(buf))
    if unlock:
        try:
            os_lock(buf, lock=False)
        except Exception:
            pass
# Конец заимствования


def make_key(level, password, salt, iterations=None):
    """Выводит 32-байтный ключ из пароля (PBKDF2 или Argon2id).

        Args:
            level: 1 — PBKDF2-HMAC-SHA256, 2 — Argon2id (64 MiB).
            password: Непустая строка-пароль.
            salt: Соль, ровно 16 байт.
            iterations: Для уровня fast — не менее 600000;
                для уровня normal — не менее 3.

        Returns:
            bytes: ключ длиной 32 байта.

        Raises:
            ValueError: Пустой пароль, неверный уровень, соль или итерации.
            TypeError: Пароль не str или salt не bytes/bytearray.
    """
    if not check_not_none(password):
        raise ValueError('Пароль отстустрвует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_int(level)
    check_bytes(salt, exact_len=16)
    password_bytes = password.encode('utf-8')
    if level != 1 and level != 2:
        raise ValueError('Неверный уровеь шифрования')
    if level == 1:
        if iterations is None:
            iterations = 600000
        check_int(iterations, min_val=600000)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(),
                         length=32,
                         salt=salt,
                         iterations=iterations)
    if level == 2:
        if iterations is None:
            iterations = 3
        check_int(iterations, min_val=3)
        kdf = Argon2id(
            salt=salt,
            length=32,
            iterations=iterations,
            lanes=4,
            memory_cost=64 * 1024,
            ad=None,
            secret=None,
        )
    key = kdf.derive(password_bytes)
    return key


def paranoid_make_key(password, salt, iterations=5):
    """Выводит базовый ключ Argon2id (500 MiB) в защищённый буфер.

        Args:
            password: Непустая строка-пароль.
            salt: Соль, ровно 16 байт.
            iterations: Число проходов Argon2id (по умолчанию 5).

        Returns:
            bytearray: ключ 32 байта в заблокированной памяти; вызывающий
            обязан затереть его wipe() после использования.

        Raises:
            ValueError: Пустой пароль или неверная соль.
            TypeError: Пароль не str или salt не bytes/bytearray.
    """
    if not check_not_none(password):
        raise ValueError('Пароль отсутствует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_bytes(salt, exact_len=16)
    kdf = Argon2id(salt=salt, length=32, iterations=iterations,
                   lanes=1, memory_cost=512000)
    base = bytearray(32)
    lock_memory(base)
    try:
        pw = password.encode('utf-8')
        buf = bytearray(len(pw))
        lock_memory(buf)
        try:
            buf[:] = pw
            del pw
            kdf.derive_into(buf, base)
            return base
        finally:
            wipe(buf)
    except BaseException:
        wipe(base)
        raise


def cipher(level, password, salt, n):
    """Создаёт AEAD-шифр для уровней fast и noraml
     с ключом из пароля.

        Args:
            level: fast — ChaCha20-Poly1305,
            normal — AES-256-GCM.
            password: Строка-пароль.
            salt: Соль, ровно 16 байт.
            n: Итерации KDF; None — 600000 (уровень fast)
            или 3 (уровень normal).

        Returns:
            ChaCha20Poly1305 или AESGCM: готовый объект шифра.

        Raises:
            ValueError: Уровень 3 (нужен paranoid_crypt_data) или
                неверные параметры ключа.
    """
    if level == 1:
        return ChaCha20Poly1305(make_key(level=1,
                                         password=password,
                                         salt=salt, iterations=n or 600000))
    if level == 2:
        return AESGCM(make_key(level=2,
                               password=password, salt=salt,
                               iterations=n or 3))
    raise ValueError("Для уровня paranoid используйте paranoid_crypt_data")


def encrypt(data, password, level, iterations=None):
    """Шифрует данные уровнями fasts и noraml со случайными солью и nonce.

        Args:
            data: Непустые данные до 2**30 байт.
            password: Строка-пароль.
            level: fast(1) или normal(2).
            iterations: Итерации KDF или None (значения по умолчанию).

        Returns:
            dict: 'crypted' (bytes, шифртекст+тег, len(data)+16) и
            'aad' (bytes, заголовок для decrypt).

        Raises:
            ValueError: Пустые или слишком большие данные, неверный уровень
                или итерации.
            TypeError: Неверные типы параметров.
    """
    max_data_size(data)
    salt, nonce = os.urandom(16), os.urandom(12)
    aad = aad_maker(level, salt, nonce, iterations)
    chipher = cipher(level, password, salt, iterations)
    return {"crypted": chipher.encrypt(nonce, data, aad), "aad": aad}


@contextmanager
def session_key(password, salt, keyfile_data, iterations):
    """Контекстный менеджер сессионного ключа уровня paranoid.

        Args:
            password: Строка-пароль.
            salt: Соль, ровно 16 байт.
            keyfile_data: Содержимое keyfile (bytearray, непустой).
            iterations: Проходы Argon2id для paranoid_make_key.

        Yields:
            bytearray: ключ 32 байта в заблокированной памяти; при
            выходе из with гарантированно затирается wipe().

        Raises:
            TypeError: keyfile_data не bytearray.
            ValueError: Пустой keyfile или неверные пароль/соль.
    """
    if not isinstance(keyfile_data, bytearray):
        raise TypeError("Keyfile нужен только в bytearray")
    check_bytes(keyfile_data, min_len=1)
    base = paranoid_make_key(password, salt, iterations)
    try:
        key = keyfile(base, keyfile_data)
    finally:
        wipe(base)
    lock_memory(key)
    try:
        yield key
    finally:
        wipe(key)


def paranoid_crypt_data(data, password,
                        data_name,
                        keyfile_data,
                        iterations=None):
    """Шифрует данные уровня paranoid (AES-256-GCM libsodium + keyfile).

        Args:
            data: Непустые данные до 2**30 байт.
            password: Строка-пароль.
            data_name: Имя файла контейнера без пути.
            keyfile_data: Содержимое keyfile (bytearray).
            iterations: Проходы Argon2id (5..10) или None — 5.

        Returns:
            dict: 'crypted' (bytes, len(data)+16) и 'aad' (bytes).

        Raises:
            RuntimeError: Нет аппаратного AES-NI или ошибка шифрования.
            ValueError: Неверные данные, имя контейнера или итерации.
            TypeError: Неверные типы параметров.
    """
    max_data_size(data)
    check_bytes(data)
    if not AES_NI_is_enabled():
        raise RuntimeError('Paranoid недоступен: нет аппаратного AES (AES-NI)')
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aad = aad_maker(level=3, salt=salt, nonce=nonce,
                    iterations=iterations, data_name=data_name)
    with session_key(password, salt, keyfile_data, iterations or 5) as key:
        crypted = bytearray(len(data) + 16)
        crypted_len = ffi.new("unsigned long long *")
        result = lib.crypto_aead_aes256gcm_encrypt(
            c_buf(crypted), crypted_len,
            c_buf(data), len(data),
            c_buf(aad), len(aad),
            ffi.NULL, c_buf(nonce), c_buf(key))
        if result != 0 or crypted_len[0] != len(crypted):
            raise RuntimeError('Ошибка шифрования AES-256-GCM')
        return {"crypted": bytes(crypted), "aad": aad}


def decrypt(encrypted_data, password, aad):
    """Расшифровывает контейнер уровня fast и normal
    и проверяет целостность.

        Args:
            encrypted_data: Шифртекст с тегом (не короче 17 байт).
            password: Строка-пароль.
            aad: AAD-заголовок, полученный при шифровании.

        Returns:
            bytes: исходные данные.

        Raises:
            ValueError: Неверный пароль, повреждённые данные/AAD,
                уровень 3 или недопустимые размеры.
            TypeError: Неверные типы параметров.
    """
    check_bytes(encrypted_data, min_len=17)
    check_bytes(aad)
    if len(encrypted_data) - 16 > 2 ** 30:
        raise ValueError('слишком большой набор данных')
    aad = bytes(aad)
    header = parse(aad, None)
    level = header['level']
    salt = header['salt']
    nonce = header['nonce']
    n = header['iterations']
    if level == 3:
        raise ValueError(
            'Для уровня paranoid используйте paranoid_decrypt_data')
    chipher = cipher(level, password, salt, n)
    try:
        return chipher.decrypt(nonce, encrypted_data, aad)
    except InvalidTag:
        raise ValueError("Неверный пароль или файл поврежден")


def paranoid_decrypt_data(encrypted_data,
                          password,
                          aad,
                          container_name,
                          keyfile_data):
    """Расшифровывает контейнер уровня paranoid с проверкой имени и keyfile.

        Args:
            encrypted_data: Шифртекст с тегом (не короче 17 байт).
            password: Строка-пароль.
            aad: AAD-заголовок уровня paranoid.
            container_name: Имя/путь контейнера; basename должен совпасть
                с именем в AAD.
            keyfile_data: Содержимое keyfile (bytearray).

        Returns:
            bytearray: исходные данные; затрите wipe() после использования.

        Raises:
            RuntimeError: Нет аппаратного AES-NI.
            ValueError: Неверный пароль/keyfile/имя, повреждённые данные
                или неверный режим.
            TypeError: Неверные типы параметров.
    """
    check_bytes(encrypted_data, min_len=17)
    check_bytes(aad)
    if not AES_NI_is_enabled():
        raise RuntimeError('Paranoid недоступен: нет аппаратного AES (AES-NI)')
    aad_bytes = bytes(aad)
    if len(encrypted_data) - 16 > 2 ** 30:
        raise ValueError('слишком большой набор данных')
    header = parse(aad, container_name)
    level = header['level']
    salt = header['salt']
    nonce = header['nonce']
    n = header['iterations']
    if level != 3:
        raise ValueError("Неверный режим")
    with session_key(password, salt, keyfile_data, n or 5) as key:
        decrypted = bytearray(len(encrypted_data) - 16)
        try:
            decrypted_len = ffi.new("unsigned long long *")
            result = lib.crypto_aead_aes256gcm_decrypt(
                c_buf(decrypted), decrypted_len,
                ffi.NULL,
                c_buf(encrypted_data), len(encrypted_data),
                c_buf(aad_bytes), len(aad_bytes),
                c_buf(nonce), c_buf(key))
            if result != 0 or decrypted_len[0] != len(decrypted):
                raise ValueError('Некорректные данные или данные повреждены')
            return decrypted
        except BaseException:
            wipe(decrypted)
            raise


def hide_len_size(data, round_num, max_total=2 ** 30):
    """Вычисляет длину мусорного файла, скрывающего размер данных.

        Args:
            data: Непустые данные.
            round_num: Множитель округления, 1..1024.
            max_total: Лимит суммарного размера данных с паддингом.

        Returns:
            int: сколько байт мусора добавить, чтобы размер округлился
            вверх до round_num * 10**k * 1024**m; если размер уже
            кратен — добавляется целый блок.

        Raises:
            ValueError: Пустые данные, round_num вне диапазона или
                паддинг превышает max_total.
            TypeError: Неверные типы параметров.
    """
    check_bytes(data, min_len=1)
    check_int(round_num, min_val=1)
    if round_num > 1024:
        raise ValueError('Число округления вне диапазона слишком большое')
    len_container = len(data)
    step = 1
    while len_container >= step * 1024:
        step *= 1024
    stepen = max(0, len(str(len_container // step)) - 2)
    step_bytes = round_num * (10 ** stepen) * step
    rest = len_container % step_bytes
    if rest == 0:
        junk_len = step_bytes
    else:
        junk_len = step_bytes - rest
    if len_container + junk_len > max_total:
        raise ValueError('Паддинг превышает лимит размера контейнера')
    return junk_len


def keyfile(base_key, keyfile_data):
    """Примешивает keyfile к базовому ключу через BLAKE2b (libsodium).

        Args:
            base_key: Базовый ключ, ровно 32 байта.
            keyfile_data: Содержимое keyfile (bytearray, 1..2**30 байт).

        Returns:
            bytearray: итоговый ключ 32 байта в заблокированной памяти;
            затрите wipe() после использования.

        Raises:
            ValueError: Неверная длина ключа, пустой/слишком большой
                keyfile.
            TypeError: keyfile_data не bytearray.
            RuntimeError: Ошибка хэширования libsodium.
    """
    check_bytes(base_key, exact_len=32)
    check_bytes(keyfile_data, min_len=1)
    if not isinstance(keyfile_data, bytearray):
        raise TypeError('Keyfile должен быть bytearray')
    if len(keyfile_data) > 2 ** 30:
        raise ValueError('Keyfile слишком большой')
    final_key = bytearray(32)
    lock_memory(final_key)
    try:
        result = lib.crypto_generichash_blake2b_salt_personal(
            c_buf(final_key), 32,
            c_buf(keyfile_data), len(keyfile_data),
            c_buf(base_key), len(base_key),
            c_buf(bytes(16)), c_buf(bytes(16)))
        if result != 0:
            raise RuntimeError('Ошибка хэширования keyfile')
    except BaseException:
        wipe(final_key)
        raise
    return final_key
