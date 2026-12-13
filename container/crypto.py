import os
import json

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from nacl._sodium import ffi, lib


#Все комментарии сугубо для меня и булут удалены по завершению работы и отправки
#Тех часть - вспомогательные функции
def max_data_size(data):
    #max_data_size <= 2**30 - ограничения openssl + на всякий еще на 2
    max_data_siz = 2 ** 30
    check_bytes(data)
    if len(data) > max_data_siz:
        raise ValueError('слишком большой набор данных')
    return True


def check_not_none(value):
    if value is None:
        return False
    if isinstance(value, str) and len(value) == 0:
        return False
    if isinstance(value, (bytes, bytearray)) and len(value) == 0:
        return False
    return True


def check_bytes(value, exact_len=None, min_len=None):
    if not check_not_none(value):
        raise ValueError('Параметр отстуствует')
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError('Ошибка формата параметра')
    if exact_len is not None and len(value) != exact_len:
        raise ValueError('Параметр имеет некорректную длинну')
    if min_len is not None and len(value) < min_len:
        raise ValueError('Параметр меньше необходимой длинны')
    return True


def check_int(value, min_val=None):
    if not check_not_none(value):
        raise ValueError('Параметр отстуствует')
    if not isinstance(value, int):
        raise TypeError('Параметр не число')
    if min_val is not None and value < min_val:
        raise ValueError('Параметр меньше необходимого значения')
    return True


#Далее уровни шифрования будут 1 - fast, 2 - normal, 3 - paranoid
def aad_maker(level, data_name=None, salt=None, nonce=None):
    if not check_not_none(level):
        raise ValueError('Режим не указан')
    if not check_not_none(data_name):
        raise ValueError('Название не указано')
    check_bytes(salt, exact_len=16)
    check_bytes(nonce, exact_len=12)
    aad_pack_dict = {'level': level, 'data_name': data_name, 'salt': salt.hex(), 'nonce': nonce.hex()}
    aad_pack = json.dumps(aad_pack_dict, ensure_ascii=False).encode("utf-8")
    return aad_pack


def de_aad_maker(aad):
    if not check_bytes(aad):
        raise ValueError('Некоректный таг')
    aad_pack_dict = json.loads(aad.decode("utf-8"))
    return aad_pack_dict


#Это условие наличия апаратного ускорителя на проце, без него paranoid не запустится
def AES_NI_is_enabled():
    return lib.crypto_aead_aes256gcm_is_available() == 1


# Указатель на ту же память
def c_buf(buf):
    return ffi.from_buffer("unsigned char[]", buf)


# Затирание bytearray
def wipe(buf):
    if buf is None:
        return
    if not isinstance(buf, bytearray):
        raise TypeError('Затирать можно только bytearray')
    if len(buf) == 0:
        return
    lib.sodium_memzero(c_buf(buf), len(buf))


#Сия хуйня для параноида должна усложнится(например в 2 раза)
#Это на Али, он уже реализовал, удалить при соединении, строки мне не в счет
def check_password(password):
    return True


#Начало шифрования
#make_key
def fast_make_key(password, salt, iterations):
    if not check_not_none(password):
        raise ValueError('Пароль отстустрвует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_bytes(salt, exact_len=16)
    check_int(iterations, min_val=600000)
    password_bytes = password.encode('utf-8')
    # Начало заимтсования - cryptography.io
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(),
                     length=32,
                     salt=salt,
                     iterations=iterations)
    key = kdf.derive(password_bytes)
    # Конец заимствования
    return key


# Раньше алгоритм был другой, поэтому возможно остались косяки, я не до конца кончил с argon2id
def normal_make_key(password, salt):
    if not check_not_none(password):
        raise ValueError('Пароль отстустрвует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_bytes(salt, exact_len=16)
    password_bytes = password.encode('utf-8')
    # Начало заимтсования - cryptography.io
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=1,
        lanes=4,
        memory_cost=64 * 1024,
        ad=None,
        secret=None,
    )
    # Конец заимствования
    key = kdf.derive(password_bytes)
    return key


#Это боль #1
def paranoid_make_key(password, salt, secret):
    if not check_not_none(password):
        raise ValueError('Пароль отсутствует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_bytes(salt, exact_len=16)
    password_bytes = password.encode('utf-8')
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=5,
        lanes=1,
        memory_cost=512000,
    )
    base_key = bytearray(32)
    try:
        kdf.derive_into(password_bytes, base_key)
        return keyfile(base_key, secret)
    finally:
        wipe(base_key)


#шифрование
def fast_crypt_data(data, password, data_name):
    check_bytes(data, min_len=1)
    check_password(password)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = fast_make_key(password, salt, iterations=600000)
    chacha = ChaCha20Poly1305(key)
    aad = aad_maker(level=1, data_name=data_name, salt=salt, nonce=nonce)
    encrypted_bytes = chacha.encrypt(nonce, data, aad)
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


def normal_crypt_data(data, password, data_name, data_size):
    check_bytes(data, min_len=1)
    check_password(password)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = normal_make_key(password, salt=salt)
    aesgcm = AESGCM(key)
    aad = aad_maker(level=2, data_name=data_name, salt=salt, nonce=nonce)
    encrypted_bytes = aesgcm.encrypt(nonce, data, aad)
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


#А это боль #2
def paranoid_crypt_data(data, password, data_name, secret):
    check_bytes(data, min_len=1)
    max_data_size(data)
    check_password(password)
    if not AES_NI_is_enabled():
        raise RuntimeError('Paranoid недоступен: нет аппаратного AES (AES-NI)')
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aad = aad_maker(level=3, data_name=data_name, salt=salt, nonce=nonce)
    key = paranoid_make_key(password, salt, secret)
    try:
        crypted = bytearray(len(data) + 16)
        crypted_len = ffi.new("unsigned long long *")
        result = lib.crypto_aead_aes256gcm_encrypt(
            c_buf(crypted), crypted_len,
            c_buf(data), len(data),
            c_buf(aad), len(aad),
            ffi.NULL, c_buf(nonce), c_buf(key))
        if result != 0 or crypted_len[0] != len(crypted):
            raise RuntimeError('Ошибка шифрования AES-256-GCM')
        return {'crypted': bytes(crypted), 'salt': salt, 'nonce': nonce}
    finally:
        wipe(key)


#дешифрование
def fast_decrypt_data(encrypted_data, password, salt, nonce, data_name):
    try:
        check_bytes(encrypted_data, min_len=17)
        check_bytes(nonce, exact_len=12)
        key = fast_make_key(password, salt, iterations=600000)
        chacha = ChaCha20Poly1305(key)
        aad = aad_maker(level=1, data_name=data_name, salt=salt, nonce=nonce)
        decrypted_bytes = chacha.decrypt(nonce, encrypted_data, aad)
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Некорректные данные или данные повреждены')


def normal_decrypt_data(encrypted_data, password, salt, nonce, data_name):
    try:
        check_bytes(encrypted_data, min_len=17)
        check_bytes(nonce, exact_len=12)
        key = normal_make_key(password, salt)
        aesgcm = AESGCM(key)
        aad = aad_maker(level=2, data_name=data_name, salt=salt, nonce=nonce)
        decrypted_bytes = aesgcm.decrypt(nonce, encrypted_data, aad)
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Некорректные данные или данные повреждены')


#Боль #3
def paranoid_decrypt_data(encrypted_data, password, salt, nonce, data_name, secret):
    check_bytes(encrypted_data, min_len=17)
    check_bytes(salt, exact_len=16)
    check_bytes(nonce, exact_len=12)
    if not AES_NI_is_enabled():
        raise RuntimeError('Paranoid недоступен: нет аппаратного AES (AES-NI)')
    aad = aad_maker(level=3, data_name=data_name, salt=salt, nonce=nonce)
    key = paranoid_make_key(password, salt, secret)
    decrypted = bytearray(len(encrypted_data) - 16)
    try:
        decrypted_len = ffi.new("unsigned long long *")
        result = lib.crypto_aead_aes256gcm_decrypt(
            c_buf(decrypted), decrypted_len,
            ffi.NULL,
            c_buf(encrypted_data), len(encrypted_data),
            c_buf(aad), len(aad),
            c_buf(nonce), c_buf(key))
        if result != 0:
            wipe(decrypted)
            raise ValueError('Некорректные данные или данные повреждены')
        return decrypted
    finally:
        wipe(key)


#(рас)скрытие размера данных, level_paranoid.
# Кирилл на отдыхе, буду я делать
# Надо создать мусорный файл который позже будет положеен в контейнер
def hide_len(len_container):
    step = 0
    while len_container > 0 and len_container % 1024 == 0:
        step += 1
        len_container //= 1024
    junk_len = (len_container % 8 or 8) * (1024 ** step)
    write_size = 10 * 1024 * 1024
    with open('junk', 'wb') as f:
        filment = 0
        while filment < junk_len:
            write_step = min(write_size, junk_len - filment)
            f.write(os.urandom(write_step))
            filment += write_step


def de_hide_len():
    if os.path.exists('junk'):
        os.remove('junk')


#Keyfile: BLAKE2b-256 с ключом base_key и keyfile_data, затирание byetarray
#Исходные буферы НЕ затираем, их владелец вызывающий
def keyfile(base_key, keyfile_data):
    check_bytes(base_key, exact_len=32)
    check_bytes(keyfile_data, min_len=1)
    if not isinstance(keyfile_data, bytearray):
        raise TypeError('Keyfile должен быть bytearray')
    if len(keyfile_data) > 2 ** 30:
        raise ValueError('Keyfile слишком большой')
    final_key = bytearray(32)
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