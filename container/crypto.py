import os
import struct
import hashlib

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from nacl._sodium import ffi, lib
from nacl.utils import bytes_as_string


#Все комментарии сугубо для меня и булут удалены по завершению работы и отправки
#Тех часть - вспомогательные функции
def max_data_size(data):
    #max_data_size <= 2**31 - 1024 bytes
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
    if isinstance(value, bytes) and len(value) == 0:
        return False
    return True


def check_bytes(value, exact_len=None, min_len=None):
    if not check_not_none(value):
        raise ValueError('Параметр отстуствует')
    if not isinstance(value, bytes) or not isinstance(value, bytearray):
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


def aad_maker(level, data_name, iterations=None, salt=None, nonce=None):
    if not check_not_none(level):
        raise ValueError('Режим не указан')
    if not check_not_none(data_name):
        raise ValueError('Название не указано')
    if not check_int(iterations):
        raise ValueError('Число итераций указано неверно')
    
    return


def AES_NI_is_enabled():
    return lib.crypto_aead_aes256gcm_is_available() == 1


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
def paranoid_make_key(password, salt):
    pass


#шифрование
def fast_crypt_data(data, password, data_name):
    check_bytes(data, min_len=1)
    check_password(password)
    salt = os.urandom(16)
    key = fast_make_key(password, salt, iterations=600000)
    chacha = ChaCha20Poly1305(key)
    nonce = os.urandom(12)
    encrypted_bytes = chacha.encrypt(nonce, data, None)
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


def normal_crypt_data(data, password, data_name):
    check_bytes(data, min_len=1)
    check_password(password)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = normal_make_key(password, salt=salt)
    aesgcm = AESGCM(key)
    aad =
    encrypted_bytes = aesgcm.encrypt(nonce, data, None)
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


#А это боль #2
def paranoid_crypt_data(data, password, secret):
    pass


#дешифрование
def fast_decrypt_data(encrypted_data, password, salt, nonce, data_name):
    try:
        check_bytes(encrypted_data, min_len=17)
        check_bytes(nonce, exact_len=12)
        key = fast_make_key(password, salt, iterations=600000)
        chacha = ChaCha20Poly1305(key)
        decrypted_bytes = chacha.decrypt(nonce, encrypted_data, None)
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Некорректные данные или данные повреждены')


def normal_decrypt_data(encrypted_data, password, salt, nonce, data_name):
    try:
        check_bytes(encrypted_data, min_len=17)
        check_bytes(nonce, exact_len=12)
        key = normal_make_key(password, salt)
        aesgcm = AESGCM(key)
        decrypted_bytes = aesgcm.decrypt(nonce, encrypted_data, None)
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Некорректные данные или данные повреждены')


#Боль #3
def paranoid_decrypt_data(encrypted_data, password, salt, nonce, secret, ):
    pass


#(рас)скрытие размера данных, level_paranoid. Это гавно возможно не работает. Я пошел херачить paranoid.
def hide_len(data):
    check_bytes(data, min_len=1)
    trash_len = int.from_bytes(os.urandom(1), 'big')
    trash = os.urandom(trash_len)
    len_data_bytes = len(data).to_bytes(4, byteorder='big')
    return len_data_bytes + data + trash


def de_hide_len(hid_len_data):
    check_bytes(hid_len_data, min_len=5)
    len_data = int.from_bytes(hid_len_data[:4], byteorder='big')
    if len_data < 1 or len_data > len(hid_len_data) - 4:
        raise ValueError('Неверная длинна байтов - данные повреждены')
    return hid_len_data[4:4 + len_data]


#Keyfile
def keyfile(keyfile_data):
    pass