import json
import os
from unittest import mock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from container import crypto

pw = 'test-password-123'
salt = bytes(range(16))
nonce = b'n' * 12
keyfile = b'keyfile-secret-material'
data = b'secret data ' * 8

has_aesni = crypto.AES_NI_is_enabled()
requires_aesni = pytest.mark.skipif(
    not has_aesni, reason='нет аппаратного AES-NI, уровень paranoid недоступен')


def test_aes_ni_disabled():
    with mock.patch('container.crypto.lib') as fake_lib:
        fake_lib.sodium_init.return_value = 0
        fake_lib.crypto_aead_aes256gcm_is_available.return_value = 0
        assert crypto.AES_NI_is_enabled() is False


def test_aes_ni_enabled():
    with mock.patch('container.crypto.lib') as fake_lib:
        fake_lib.sodium_init.return_value = 0
        fake_lib.crypto_aead_aes256gcm_is_available.return_value = 1
        assert crypto.AES_NI_is_enabled() is True


@pytest.fixture(scope='module')
def level_fast_box():
    return crypto.encrypt(data, pw, level=1)


@pytest.fixture(scope='module')
def level_normal_box():
    return crypto.encrypt(data, pw, level=2, iterations=3)


@pytest.fixture(scope='module')
def paranoid_box():
    if not has_aesni:
        pytest.skip('нет AES-NI')
    return crypto.paranoid_crypt_data(data, pw, 'box.enc', bytearray(keyfile))


def test_libsodium_check_ok():
    assert crypto.libsodium_check() is None


def test_libsodium_check_fail():
    with mock.patch('container.crypto.lib') as fake_lib:
        fake_lib.sodium_init.return_value = -1
        with pytest.raises(RuntimeError):
            crypto.libsodium_check()


def test_max_data_size_ok():
    assert crypto.max_data_size(b'x' * 1024) is True


def test_max_data_size_empty():
    with pytest.raises(ValueError):
        crypto.max_data_size(b'')


def test_max_data_size_wrong_type():
    with pytest.raises(TypeError):
        crypto.max_data_size('not bytes')


@pytest.mark.parametrize('value', [b'x', bytearray(b'x'), 'a', 0, 5])
def test_check_not_none_true(value):
    assert crypto.check_not_none(value) is True


@pytest.mark.parametrize('value', [None, '', b'', bytearray()])
def test_check_not_none_false(value):
    assert crypto.check_not_none(value) is False


def test_check_bytes_ok():
    assert crypto.check_bytes(b'abcd', exact_len=4) is True
    assert crypto.check_bytes(bytearray(b'abcd'), min_len=3) is True


def test_check_bytes_empty():
    with pytest.raises(ValueError):
        crypto.check_bytes(b'')


def test_check_bytes_wrong_type():
    with pytest.raises(TypeError):
        crypto.check_bytes('abcd')


def test_check_bytes_wrong_exact_len():
    with pytest.raises(ValueError):
        crypto.check_bytes(b'abc', exact_len=4)


def test_check_bytes_below_min_len():
    with pytest.raises(ValueError):
        crypto.check_bytes(b'ab', min_len=3)


def test_check_int_ok():
    assert crypto.check_int(5, min_val=3) is True
    assert crypto.check_int(0) is True


def test_check_int_bool_rejected():
    with pytest.raises(ValueError):
        crypto.check_int(True)


def test_check_int_wrong_type():
    with pytest.raises(TypeError):
        crypto.check_int('5')


def test_check_int_below_min():
    with pytest.raises(ValueError):
        crypto.check_int(2, min_val=3)


def test_check_int_none():
    with pytest.raises(ValueError):
        crypto.check_int(None)


def test_aad_maker_level_fast_ok():
    header = json.loads(crypto.aad_maker(1, salt, nonce, 600000))
    assert header['level'] == 1
    assert header['salt'] == salt.hex()
    assert header['nonce'] == nonce.hex()
    assert header['iterations'] == 600000


def test_aad_maker_level_paranoid_ok():
    header = json.loads(crypto.aad_maker(3, salt, nonce, data_name='box.enc'))
    assert header['data_name'] == 'box.enc'
    assert 'iterations' not in header


@pytest.mark.parametrize('level', [0, 4, True, '1'])
def test_aad_maker_bad_level(level):
    with pytest.raises(ValueError):
        crypto.aad_maker(level, salt, nonce)


@pytest.mark.parametrize('level,iters', [
    (1, 599999), (1, 2000001),
    (2, 2), (2, 11),
    (3, 4), (3, 11)])
def test_aad_maker_bad_iterations(level, iters):
    name = 'box.enc' if level == 3 else None
    with pytest.raises(ValueError):
        crypto.aad_maker(level, salt, nonce, iters, name)


def test_aad_maker_iterations_not_int():
    with pytest.raises(ValueError):
        crypto.aad_maker(1, salt, nonce, '600000')


def test_aad_maker_bad_salt():
    with pytest.raises(ValueError):
        crypto.aad_maker(1, b'short', nonce)


def test_aad_maker_bad_nonce():
    with pytest.raises(ValueError):
        crypto.aad_maker(1, salt, b'n' * 11)


@pytest.mark.parametrize('name', [None, '', 'dir/box.enc', 'x' * 256])
def test_aad_maker_level_paranoid_bad_name(name):
    with pytest.raises(ValueError):
        crypto.aad_maker(3, salt, nonce, data_name=name)


def test_aad_maker_name_on_level_fast_rejected():
    with pytest.raises(ValueError):
        crypto.aad_maker(1, salt, nonce, data_name='box.enc')


def test_parse_ok():
    aad = crypto.aad_maker(2, salt, nonce, 3)
    assert crypto.parse(aad) == {'level': 2, 'salt': salt, 'nonce': nonce,
                            'iterations': 3, 'data_name': None}


def test_parse_level_paranoid_with_name_ok():
    aad = crypto.aad_maker(3, salt, nonce, data_name='box.enc')
    assert crypto.parse(aad, 'box.enc')['data_name'] == 'box.enc'


def test_parse_garbage():
    with pytest.raises(ValueError):
        crypto.parse(b'not json')


def test_parse_not_a_dict():
    with pytest.raises(ValueError):
        crypto.parse(b'[1, 2, 3]')


def test_parse_missing_field():
    with pytest.raises(ValueError):
        crypto.parse(b'{"level": 1}')


def test_parse_non_canonical_format():
    aad = crypto.aad_maker(1, salt, nonce)
    spaced = json.dumps(json.loads(aad), indent=2).encode()
    with pytest.raises(ValueError):
        crypto.parse(spaced)


def test_parse_wrong_container_name():
    aad = crypto.aad_maker(3, salt, nonce, data_name='box.enc')
    with pytest.raises(ValueError):
        crypto.parse(aad, 'other.enc')


def test_parse_too_big():
    with pytest.raises(ValueError):
        crypto.parse(b'x' * 4097)


def test_aes_ni_returns_bool():
    assert isinstance(crypto.AES_NI_is_enabled(), bool)


def test_make_key_level_fast_ok():
    key = crypto.make_key(1, pw, salt, 600000)
    assert len(key) == 32
    assert key == crypto.make_key(1, pw, salt, 600000)


def test_make_key_level_normal_ok():
    key = crypto.make_key(2, pw, salt, 3)
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_make_key_bad_level():
    with pytest.raises(ValueError):
        crypto.make_key(3, pw, salt, 600000)


def test_make_key_empty_password():
    with pytest.raises(ValueError):
        crypto.make_key(1, '', salt, 600000)


def test_make_key_password_wrong_type():
    with pytest.raises(TypeError):
        crypto.make_key(1, b'pw', salt, 600000)


def test_make_key_bad_salt():
    with pytest.raises(ValueError):
        crypto.make_key(1, pw, b'short', 600000)


def test_make_key_level_fast_low_iterations():
    with pytest.raises(ValueError):
        crypto.make_key(1, pw, salt, 599999)


def test_make_key_level_normal_low_iterations():
    with pytest.raises(ValueError):
        crypto.make_key(2, pw, salt, 2)


def test_make_key_level_fast_default_iterations():
    assert crypto.make_key(1, pw, salt, None) == crypto.make_key(1, pw, salt, 600000)


def test_make_key_level_normal_default_iterations():
    assert crypto.make_key(2, pw, salt, None) == crypto.make_key(2, pw, salt, 3)


def test_paranoid_make_key_ok():
    key = crypto.paranoid_make_key(pw, salt)
    try:
        assert isinstance(key, bytearray)
        assert len(key) == 32
        assert key != bytearray(32)
    finally:
        crypto.wipe(key)


def test_paranoid_make_key_empty_password():
    with pytest.raises(ValueError):
        crypto.paranoid_make_key('', salt)


def test_paranoid_make_key_password_wrong_type():
    with pytest.raises(TypeError):
        crypto.paranoid_make_key(b'pw', salt)


def test_paranoid_make_key_bad_salt():
    with pytest.raises(ValueError):
        crypto.paranoid_make_key(pw, b'short')


def test_cipher_level_fast_ok():
    assert isinstance(crypto.cipher(1, pw, salt, None), ChaCha20Poly1305)


def test_cipher_level_normal_ok():
    assert isinstance(crypto.cipher(2, pw, salt, 3), AESGCM)


def test_cipher_level_paranoid_rejected():
    with pytest.raises(ValueError):
        crypto.cipher(3, pw, salt, 5)


def test_encrypt_level_fast_ok(level_fast_box):
    assert set(level_fast_box) == {'crypted', 'aad'}
    assert len(level_fast_box['crypted']) == len(data) + 16
    assert crypto.parse(level_fast_box['aad'])['level'] == 1


def test_encrypt_uses_given_salt_and_nonce():
    fixed_salt = bytes(range(16))
    fixed_nonce = bytes(range(12))
    with mock.patch('container.crypto.os.urandom',
                    side_effect=[fixed_salt, fixed_nonce]):
        box = crypto.encrypt(data, pw, level=1)
    header = crypto.parse(box['aad'])
    assert header['salt'] == fixed_salt
    assert header['nonce'] == fixed_nonce


def test_encrypt_level_normal_ok(level_normal_box):
    assert crypto.parse(level_normal_box['aad'])['level'] == 2


def test_encrypt_empty_data():
    with pytest.raises(ValueError):
        crypto.encrypt(b'', pw, 1)


def test_encrypt_bad_level():
    with pytest.raises(ValueError):
        crypto.encrypt(data, pw, 9)


def test_encrypt_level_paranoid_rejected():
    with pytest.raises(ValueError):
        crypto.encrypt(data, pw, 3)


def test_session_key_ok():
    with crypto.session_key(pw, salt, bytearray(keyfile), 5) as key:
        assert isinstance(key, bytearray)
        assert len(key) == 32
        assert key != bytearray(32)
    assert key == bytearray(32)


def test_session_key_keyfile_wrong_type():
    with pytest.raises(TypeError):
        with crypto.session_key(pw, salt, bytes(keyfile), 5):
            pass


def test_session_key_keyfile_empty():
    with pytest.raises(ValueError):
        with crypto.session_key(pw, salt, bytearray(), 5):
            pass


def test_session_key_wipes_key():
    with mock.patch('container.crypto.wipe', wraps=crypto.wipe) as spy:
        with crypto.session_key(pw, salt, bytearray(keyfile), 5) as key:
            assert len(key) == 32
        assert spy.called
        assert key == bytearray(32)


@requires_aesni
def test_paranoid_crypt_ok(paranoid_box):
    assert len(paranoid_box['crypted']) == len(data) + 16
    header = crypto.parse(paranoid_box['aad'], 'box.enc')
    assert header['level'] == 3
    assert header['data_name'] == 'box.enc'


def test_paranoid_crypt_no_aesni():
    with mock.patch('container.crypto.AES_NI_is_enabled', return_value=False):
        with pytest.raises(RuntimeError):
            crypto.paranoid_crypt_data(data, pw, 'box.enc', bytearray(keyfile))


def test_paranoid_decrypt_no_aesni():
    with mock.patch('container.crypto.AES_NI_is_enabled', return_value=False):
        with pytest.raises(RuntimeError):
            crypto.paranoid_decrypt_data(b'x' * 17, pw,
                                    crypto.aad_maker(3, salt, nonce, data_name='box.enc'),
                                    'box.enc', bytearray(keyfile))


def test_paranoid_crypt_bad_name():
    with mock.patch('container.crypto.AES_NI_is_enabled', return_value=True):
        with pytest.raises(ValueError):
            crypto.paranoid_crypt_data(data, pw, 'dir/box.enc', bytearray(keyfile))


def test_paranoid_crypt_empty_data():
    with pytest.raises(ValueError):
        crypto.paranoid_crypt_data(b'', pw, 'box.enc', bytearray(keyfile))


def test_decrypt_level_fast_ok(level_fast_box):
    assert crypto.decrypt(level_fast_box['crypted'], pw, level_fast_box['aad']) == data


def test_decrypt_level_normal_ok(level_normal_box):
    assert crypto.decrypt(level_normal_box['crypted'], pw, level_normal_box['aad']) == data


def test_decrypt_wrong_password(level_fast_box):
    with pytest.raises(ValueError):
        crypto.decrypt(level_fast_box['crypted'], 'wrong password', level_fast_box['aad'])


def test_decrypt_tampered_ciphertext(level_fast_box):
    bad = bytearray(level_fast_box['crypted'])
    bad[0] ^= 1
    with pytest.raises(ValueError):
        crypto.decrypt(bytes(bad), pw, level_fast_box['aad'])


def test_decrypt_too_short():
    aad = crypto.aad_maker(1, salt, nonce)
    with pytest.raises(ValueError):
        crypto.decrypt(b'x' * 16, pw, aad)


def test_decrypt_level_paranoid_rejected():
    aad = crypto.aad_maker(3, salt, nonce, data_name='box.enc')
    with pytest.raises(ValueError):
        crypto.decrypt(b'x' * 17, pw, aad)


@requires_aesni
def test_paranoid_decrypt_ok(paranoid_box):
    out = crypto.paranoid_decrypt_data(
        paranoid_box['crypted'], pw, paranoid_box['aad'],
        'box.enc', bytearray(keyfile))
    try:
        assert bytes(out) == data
    finally:
        crypto.wipe(out)


@requires_aesni
def test_paranoid_decrypt_wrong_name(paranoid_box):
    with pytest.raises(ValueError):
        crypto.paranoid_decrypt_data(
            paranoid_box['crypted'], pw, paranoid_box['aad'],
            'other.enc', bytearray(keyfile))


@requires_aesni
def test_paranoid_decrypt_wrong_password(paranoid_box):
    with pytest.raises(ValueError):
        crypto.paranoid_decrypt_data(
            paranoid_box['crypted'], 'wrong', paranoid_box['aad'],
            'box.enc', bytearray(keyfile))


def test_paranoid_decrypt_level_fast_rejected():
    with mock.patch('container.crypto.AES_NI_is_enabled', return_value=True):
        aad = crypto.aad_maker(1, salt, nonce)
        with pytest.raises(ValueError):
            crypto.paranoid_decrypt_data(b'x' * 17, pw, aad, 'box.enc', bytearray(keyfile))


@pytest.mark.parametrize('size,round_num,expected', [
    (500, 1, 10),
    (501, 1, 9),
    (1024, 1, 1024),
    (1500, 5, 3620)])
def test_hide_len_size_ok(size, round_num, expected):
    assert crypto.hide_len_size(b'x' * size, round_num) == expected


def test_hide_len_size_empty_data():
    with pytest.raises(ValueError):
        crypto.hide_len_size(b'', 1)


def test_hide_len_size_zero_round():
    with pytest.raises(ValueError):
        crypto.hide_len_size(b'x' * 10, 0)


def test_hide_len_size_round_too_big():
    with pytest.raises(ValueError):
        crypto.hide_len_size(b'x' * 10, 1025)


def test_hide_len_size_exceeds_limit():
    with pytest.raises(ValueError):
        crypto.hide_len_size(b'x' * 500, 1, max_total=505)


def test_keyfile_ok():
    base = bytearray(range(32))
    k1 = crypto.keyfile(base, bytearray(b'keyfile-a'))
    k2 = crypto.keyfile(base, bytearray(b'keyfile-a'))
    k3 = crypto.keyfile(base, bytearray(b'keyfile-b'))
    try:
        assert len(k1) == 32
        assert k1 == k2
        assert k1 != k3
    finally:
        crypto.wipe(k1)
        crypto.wipe(k2)
        crypto.wipe(k3)


def test_keyfile_bad_base_key():
    with pytest.raises(ValueError):
        crypto.keyfile(bytearray(31), bytearray(b'kf'))


def test_keyfile_wrong_type():
    with pytest.raises(TypeError):
        crypto.keyfile(bytearray(32), b'bytes')


def test_keyfile_empty():
    with pytest.raises(ValueError):
        crypto.keyfile(bytearray(32), bytearray())


def test_roundtrip_random_data():
    for level in (1, 2):
        blob = os.urandom(1000)
        box = crypto.encrypt(blob, pw, level=level)
        assert crypto.decrypt(box['crypted'], pw, box['aad']) == blob


def test_encrypt_uses_random_salt_and_nonce():
    box1 = crypto.encrypt(data, pw, level=1)
    box2 = crypto.encrypt(data, pw, level=1)
    assert box1['aad'] != box2['aad']
    assert box1['crypted'] != box2['crypted']


def test_decrypt_tampered_aad(level_fast_box):
    bad = bytearray(level_fast_box['aad'])
    bad[0] ^= 1
    with pytest.raises(ValueError):
        crypto.decrypt(level_fast_box['crypted'], pw, bytes(bad))