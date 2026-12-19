"""Интеграционные тесты CLI (без сети). Запуск: python -m unittest -v

Тесты используют реальные модули cryptocontainer_files и container.crypto
и реальные временные каталоги с небольшими файлами.
"""

import contextlib
import io
import itertools
import json
import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

# Handler логгера CLI привязывается к первому stderr; направляем его в буфер,
# чтобы вывод тестов оставался читаемым (assertLogs при этом продолжает работать).
with contextlib.redirect_stderr(io.StringIO()):
    import crypto_container_cli as cli
    cli.setup_logging()

import cryptocontainer_files as files
from container import crypto

try:
    HAS_AES_NI = bool(crypto.AES_NI_is_enabled())
except Exception:  # libsodium недоступен
    HAS_AES_NI = False

PASSWORDS = {1: "Passw0rd!123", 2: "Passw0rd!1234", 3: "Passw0rd!Xyz#123456"}
WRONG = "Wr0ng!Passw0rd#999"
FORMATS = ("zip", "tar", "tar.gz")


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def rewrite_header(path, mutate):
    """Меняет JSON-заголовок контейнера v2 и пересобирает файл."""
    data = read_bytes(path)
    header_len = int.from_bytes(data[:4], "big")
    header = json.loads(data[4:4 + header_len])
    mutate(header)
    raw = json.dumps(header, ensure_ascii=False).encode("utf-8")
    with open(path, "wb") as f:
        f.write(len(raw).to_bytes(4, "big") + raw + data[4 + header_len:])


class CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cc-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "src")
        os.makedirs(os.path.join(self.src, "sub"))
        self.originals = {
            "a.txt": b"hello crypto container\n" * 20,
            os.path.join("sub", "b.bin"): bytes(range(256)) * 8,
        }
        for rel, data in self.originals.items():
            with open(os.path.join(self.src, rel), "wb") as f:
                f.write(data)
        self.keyfile = os.path.join(self.tmp, "kf.bin")
        with open(self.keyfile, "wb") as f:
            f.write(os.urandom(64))

    # --- помощники ---------------------------------------------------
    def run_cli(self, *argv, password=None, answers=("y",)):
        """Запускает cli.main с подменённым вводом. Возвращает (код, число запросов пароля)."""
        pw = itertools.repeat(password) if password is not None else itertools.repeat("")
        getpass_mock = mock.Mock(side_effect=lambda prompt="": next(pw))
        input_answers = itertools.cycle(answers)
        with mock.patch("getpass.getpass", getpass_mock), \
                mock.patch("builtins.input", side_effect=lambda prompt="": next(input_answers)), \
                contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(list(argv))
        return code, getpass_mock.call_count

    def container(self, name="box.cnt"):
        return os.path.join(self.tmp, name)

    def pack(self, level, fmt="zip", name="box.cnt", sources=None, extra=()):
        argv = ["pack", *(sources or [self.src]), "-o", self.tmp, "-n", name,
                "-l", str(level), "-f", fmt, *extra]
        if level == 3:
            argv += ["--keyfile", self.keyfile]
        return self.run_cli(*argv, password=PASSWORDS[level])

    def unpack(self, level, container=None, out="out", password=None, extra=()):
        argv = ["unpack", container or self.container(), "-d", os.path.join(self.tmp, out), *extra]
        if level == 3:
            argv += ["--keyfile", self.keyfile]
        return self.run_cli(*argv, password=password or PASSWORDS[level])

    def assert_restored(self, out="out"):
        for rel, data in self.originals.items():
            self.assertEqual(read_bytes(os.path.join(self.tmp, out, "src", rel)), data)

    def assert_nothing_written(self, out="out"):
        path = os.path.join(self.tmp, out)
        self.assertFalse(os.path.exists(path) and os.listdir(path))


class LevelMenu(CliCase):
    def test_enter_and_invalid_choice(self):
        for answers, level in [(("",), 2), (("0", "abc", "1"), 1)]:
            with self.subTest(level=level):
                path = self.container(f"level-{level}.cnt")
                code, _ = self.run_cli("pack", self.src, "-o", path,
                                       answers=answers, password=PASSWORDS[level])
                self.assertEqual(code, 0)
                _, info, _ = cli._decode_container_bytes(read_bytes(path))
                self.assertEqual(info["level"], level)
                self.assertEqual(self.unpack(level, path, out=str(level))[0], 0)
                self.assert_restored(str(level))

    def test_unavailable_aes_reprompts(self):
        with mock.patch.object(cli, "AES_NI_is_enabled", return_value=False), \
                mock.patch("builtins.input", side_effect=["3", "1"]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.choose_pack_level(), 1)
        self.assertIn("AES-NI", output.getvalue())

    def test_explicit_level_skips_menu(self):
        with mock.patch.object(cli, "choose_pack_level", side_effect=AssertionError):
            self.assertEqual(self.pack(1)[0], 0)

    @unittest.skipUnless(HAS_AES_NI, "нужен аппаратный AES")
    def test_prompted_keyfile_round_trip(self):
        path = os.path.join(self.tmp, "key file.bin")
        shutil.copyfile(self.keyfile, path)
        code, _ = self.run_cli("pack", self.src, "-o", self.container(),
                               answers=("3", f'"{path}"'), password=PASSWORDS[3])
        self.assertEqual(code, 0)
        self.assertEqual(self.unpack(3)[0], 0)
        self.assert_restored()


class ParserOptions(unittest.TestCase):
    def test_common_options_before_and_after_command(self):
        parser = cli.build_parser()
        options = ["-v", "--keyfile", "secret.bin"]
        for command in (["pack", "src"], ["unpack", "box.cnt"]):
            for argv in (options + command, command + options):
                with self.subTest(argv=argv):
                    args = parser.parse_args(argv)
                    self.assertTrue(args.verbose)
                    self.assertEqual(args.keyfile, "secret.bin")


class RoundTrip(CliCase):
    def test_levels_1_2_all_formats(self):
        for level in (1, 2):
            for fmt in FORMATS:
                with self.subTest(level=level, fmt=fmt):
                    name = f"l{level}-{fmt}.cnt"
                    out = f"out-{level}-{fmt}"
                    self.assertEqual(self.pack(level, fmt, name)[0], 0)
                    self.assertEqual(self.unpack(level, self.container(name), out)[0], 0)
                    self.assert_restored(out)

    def test_container_is_binary_not_hex(self):
        """Шифротекст хранится сырым: размер ~ размеру архива, а не вдвое больше."""
        self.assertEqual(self.pack(1)[0], 0)
        data = read_bytes(self.container())
        header_len = int.from_bytes(data[:4], "big")
        header = json.loads(data[4:4 + header_len])
        self.assertEqual(header["header_version"], 2)
        self.assertEqual(header["crypto"]["version"], 2)
        self.assertIn("aad", header["crypto"])
        self.assertNotIn("crypted", header["crypto"])
        self.assertNotIn("salt", header["crypto"])

    @unittest.skipUnless(HAS_AES_NI, "нужен аппаратный AES (AES-NI)")
    def test_level_3_roundtrip_with_junk(self):
        # Требует исправленного paranoid_decrypt_data Димы (без двойного raise).
        # В присланной версии модуля баг уже исправлен, поэтому expectedFailure не нужен;
        # если у кого-то на ветке баг ещё есть - пометьте тест @unittest.expectedFailure.
        for fmt in FORMATS:
            with self.subTest(fmt=fmt):
                name = f"p-{fmt}.cnt"
                out = f"out-p-{fmt}"
                self.assertEqual(self.pack(3, fmt, name)[0], 0)
                self.assertEqual(self.unpack(3, self.container(name), out)[0], 0)
                self.assert_restored(out)

    @unittest.skipUnless(HAS_AES_NI, "нужен аппаратный AES (AES-NI)")
    def test_level_3_padding_is_really_added(self):
        self.assertEqual(self.pack(3)[0], 0)
        archive_format, info, ciphertext = cli._decode_container_bytes(read_bytes(self.container()))
        with open(self.keyfile, "rb") as f:
            kf = bytearray(f.read())
        plain = crypto.paranoid_decrypt_data(ciphertext, PASSWORDS[3], info["aad"], "box.cnt", kf)
        total = len(plain)
        archive = files.remove_junk(plain)
        # ciphertext = archive + padding + 12-байтный трейлер + 16-байтный тег
        padding = crypto.hide_len_size(bytes(archive), cli.PARANOID_ROUND_NUM)
        self.assertGreater(padding, 0)
        self.assertEqual(total, len(archive) + padding + 12)
        self.assertEqual(len(ciphertext), total + 16)

    def test_levels_1_2_have_no_junk(self):
        for level in (1, 2):
            with self.subTest(level=level):
                self.assertEqual(self.pack(level, name=f"n{level}.cnt")[0], 0)
                _, info, ct = cli._decode_container_bytes(read_bytes(self.container(f"n{level}.cnt")))
                plain = crypto.decrypt(ct, PASSWORDS[level], info["aad"])
                # Чистый архив читается напрямую: никакого трейлера Junk.
                files.OpenArchive(plain, "zip")
                self.assertNotEqual(plain[-12:-8], b"Junk")


class Failures(CliCase):
    def test_wrong_password(self):
        self.assertEqual(self.pack(1)[0], 0)
        code, attempts = self.unpack(1, password=WRONG)
        self.assertEqual(code, 1)
        self.assertEqual(attempts, cli.MAX_PASSWORD_ATTEMPTS)
        self.assert_nothing_written()

    def test_ciphertext_tamper(self):
        for level in (1, 2):
            with self.subTest(level=level):
                name = f"t{level}.cnt"
                self.assertEqual(self.pack(level, name=name)[0], 0)
                path = self.container(name)
                data = bytearray(read_bytes(path))
                data[-5] ^= 0x01
                with open(path, "wb") as f:
                    f.write(data)
                code, _ = self.unpack(level, path, out=f"o{level}")
                self.assertEqual(code, 1)
                self.assert_nothing_written(f"o{level}")

    def test_header_tamper_is_clean_error(self):
        self.assertEqual(self.pack(1)[0], 0)
        original = read_bytes(self.container())
        mutations = {
            "archive_format другой валидный": lambda h: h.update(archive_format="tar"),
            "archive_format неизвестный": lambda h: h.update(archive_format="rar"),
            "archive_format не строка": lambda h: h.update(archive_format=["zip"]),
            "версия 1": lambda h: h.update(header_version=1),
            "версия bool": lambda h: h.update(header_version=True),
            "нет crypto": lambda h: h.pop("crypto"),
            "aad не hex": lambda h: h["crypto"].update(aad="zz"),
            "aad отсутствует": lambda h: h["crypto"].pop("aad"),
            "level 7": lambda h: h["crypto"].update(level=7),
        }
        for label, mutate in mutations.items():
            with self.subTest(label):
                with open(self.container(), "wb") as f:
                    f.write(original)
                rewrite_header(self.container(), mutate)
                code, _ = self.unpack(1)  # main не должен бросать исключение
                self.assertEqual(code, 1)
                self.assert_nothing_written()

    def test_structure_tamper_is_clean_error(self):
        self.assertEqual(self.pack(1)[0], 0)
        original = read_bytes(self.container())
        variants = {
            "обрезан до 3 байт": original[:3],
            "огромная длина заголовка": (2 ** 31).to_bytes(4, "big") + original[4:],
            "нулевая длина заголовка": (0).to_bytes(4, "big") + original[4:],
            "заголовок без шифротекста": original[:4 + int.from_bytes(original[:4], "big")],
            "мусор вместо JSON": (10).to_bytes(4, "big") + b"\xff" * 10 + b"x" * 40,
        }
        for label, blob in variants.items():
            with self.subTest(label):
                with open(self.container(), "wb") as f:
                    f.write(blob)
                code, _ = self.unpack(1)
                self.assertEqual(code, 1)
                self.assert_nothing_written()

    def test_existing_container_is_never_overwritten(self):
        sentinel = self.container()
        with open(sentinel, "wb") as f:
            f.write(b"do not touch")
        code, attempts = self.pack(1)
        self.assertEqual(code, 1)
        self.assertEqual(attempts, 0)  # отказ до запроса пароля
        self.assertEqual(read_bytes(sentinel), b"do not touch")

    def test_reselection_with_quoted_path_with_space(self):
        big = os.path.join(self.tmp, "big.txt")
        small = os.path.join(self.tmp, "my small file.txt")
        with open(big, "wb") as f:
            f.write(b"x" * 400)
        with open(small, "wb") as f:
            f.write(b"tiny")
        with mock.patch.object(files, "MAX_TOTAL_SIZE", 100):
            code, _ = self.run_cli(
                "pack", big, "-o", self.tmp, "-n", "re.cnt", "-l", "1",
                password=PASSWORDS[1], answers=(f'"{small}"',),
            )
        self.assertEqual(code, 0)
        self.assertEqual(self.unpack(1, self.container("re.cnt"), "re-out")[0], 0)
        self.assertEqual(read_bytes(os.path.join(self.tmp, "re-out", "my small file.txt")), b"tiny")

    def test_verify_failure_logs_real_exception(self):
        with mock.patch.object(cli, "_decrypt_payload", side_effect=ValueError("реальная причина XYZ")):
            with self.assertLogs("crypto_container_cli", level="WARNING") as logs:
                code, _ = self.pack(1)
        self.assertEqual(code, 1)
        self.assertIn("реальная причина XYZ", "\n".join(logs.output))
        self.assertFalse(os.path.exists(self.container()))


class Paranoid(CliCase):
    @unittest.skipUnless(HAS_AES_NI, "нужен аппаратный AES (AES-NI)")
    def test_rename_is_detected(self):
        self.assertEqual(self.pack(3)[0], 0)
        renamed = self.container("renamed.cnt")
        os.rename(self.container(), renamed)
        # 1) Быстрая диагностика по заголовку (до пароля).
        code, attempts = self.unpack(3, renamed)
        self.assertEqual(code, 1)
        self.assertEqual(attempts, 0)
        # 2) Даже если подправить data_name в заголовке, AAD (crypto) не даст пройти.
        rewrite_header(renamed, lambda h: h["crypto"].update(data_name="renamed.cnt"))
        code, attempts = self.unpack(3, renamed)
        self.assertEqual(code, 1)
        self.assertEqual(attempts, cli.MAX_PASSWORD_ATTEMPTS)
        self.assert_nothing_written()
        # 3) Возврат исходного имени - всё снова работает.
        os.rename(renamed, self.container())
        rewrite_header(self.container(), lambda h: h["crypto"].update(data_name="box.cnt"))
        self.assertEqual(self.unpack(3)[0], 0)
        self.assert_restored()

    @unittest.skipUnless(HAS_AES_NI, "нужен аппаратный AES (AES-NI)")
    def test_wrong_keyfile_or_password(self):
        self.assertEqual(self.pack(3)[0], 0)
        other = os.path.join(self.tmp, "other.key")
        with open(other, "wb") as f:
            f.write(os.urandom(64))
        code, _ = self.run_cli("unpack", self.container(), "-d", os.path.join(self.tmp, "o1"),
                               "--keyfile", other, password=PASSWORDS[3])
        self.assertEqual(code, 1)
        self.assert_nothing_written("o1")

    def test_level_3_requires_keyfile_before_password(self):
        code, attempts = self.run_cli("pack", self.src, "-o", self.tmp, "-n", "k.cnt", "-l", "3",
                                      answers=("",), password=PASSWORDS[3])
        self.assertEqual(code, 1)
        self.assertEqual(attempts, 0)

    def test_oversize_for_paranoid_fails_early_and_clean(self):
        too_big = {
            "hide_len_size": mock.patch.object(cli, "hide_len_size", side_effect=ValueError("Паддинг превышает лимит")),
            "add_junk": mock.patch.object(cli, "add_junk", side_effect=files.ContainerError("Архив с заполнением превышает лимит")),
        }
        for label, patcher in too_big.items():
            with self.subTest(label), \
                    mock.patch.object(cli, "AES_NI_is_enabled", return_value=True), \
                    mock.patch.object(cli, "paranoid_crypt_data") as crypt_mock, \
                    patcher, self.assertLogs("crypto_container_cli", level="ERROR") as logs:
                code, _ = self.run_cli("pack", self.src, "-o", self.tmp, "-n", "big.cnt", "-l", "3",
                                       "--keyfile", self.keyfile, "--delete-source",
                                       password=PASSWORDS[3])
            self.assertEqual(code, 1)
            crypt_mock.assert_not_called()  # шифрование даже не началось
            self.assertIn("paranoid", "\n".join(logs.output))
            self.assertFalse(os.path.exists(self.container("big.cnt")))
            for rel in self.originals:  # источники не тронуты
                self.assertTrue(os.path.exists(os.path.join(self.src, rel)))

    def test_no_aes_ni_gives_clear_error(self):
        with mock.patch.object(cli, "AES_NI_is_enabled", return_value=False), \
                self.assertLogs("crypto_container_cli", level="ERROR") as logs:
            code, attempts = self.run_cli("pack", self.src, "-o", self.tmp, "-n", "x.cnt", "-l", "3",
                                          "--keyfile", self.keyfile, password=PASSWORDS[3])
        self.assertEqual(code, 1)
        self.assertEqual(attempts, 0)
        self.assertIn("AES-NI", "\n".join(logs.output))


class DeleteSource(CliCase):
    def test_top_level_file_is_deleted_after_confirmation(self):
        single = os.path.join(self.tmp, "single.txt")
        with open(single, "wb") as f:
            f.write(b"top-level file")
        code, _ = self.run_cli("pack", single, "-o", self.tmp, "-n", "s.cnt", "-l", "1",
                               "--delete-source", password=PASSWORDS[1], answers=("y",))
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(single))
        self.assertTrue(os.path.exists(self.container("s.cnt")))

    def test_declined_confirmation_keeps_sources(self):
        single = os.path.join(self.tmp, "keep.txt")
        with open(single, "wb") as f:
            f.write(b"keep me")
        code, _ = self.run_cli("pack", single, "-o", self.tmp, "-n", "k.cnt", "-l", "1",
                               "--delete-source", password=PASSWORDS[1], answers=("n",))
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(single))

    def test_directory_sources_removed_and_protected_paths_kept(self):
        # keyfile и контейнер лежат ВНУТРИ удаляемой папки.
        protected_key = os.path.join(self.src, "secret.key")
        with open(protected_key, "wb") as f:
            f.write(os.urandom(32))
        code, _ = self.run_cli("pack", self.src, "-o", self.src, "-n", "inside.cnt", "-l", "1",
                               "--keyfile", protected_key, "--delete-source",
                               password=PASSWORDS[1], answers=("y",))
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(protected_key))                       # keyfile жив
        self.assertTrue(os.path.exists(os.path.join(self.src, "inside.cnt")))  # контейнер жив
        for rel in self.originals:                                           # остальное удалено
            self.assertFalse(os.path.exists(os.path.join(self.src, rel)))

    def test_new_file_added_during_packing_cancels_delete(self):
        real_pack = cli.pack_with_reselection

        def pack_and_touch(*args, **kwargs):
            result = real_pack(*args, **kwargs)
            with open(os.path.join(self.src, "late.txt"), "wb") as f:
                f.write(b"added after snapshot")
            return result

        with mock.patch.object(cli, "pack_with_reselection", side_effect=pack_and_touch):
            code, _ = self.run_cli("pack", self.src, "-o", self.tmp, "-n", "late.cnt", "-l", "1",
                                   "--delete-source", password=PASSWORDS[1], answers=("y",))
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(os.path.join(self.src, "late.txt")))
        for rel in self.originals:
            self.assertTrue(os.path.exists(os.path.join(self.src, rel)))


class SearchExtract(CliCase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.pack(1)[0], 0)

    def test_search_extract_restores_only_matches(self):
        code, _ = self.unpack(1, extra=("--search", "b.bin", "--extract"))
        self.assertEqual(code, 0)
        out = os.path.join(self.tmp, "out", "src")
        self.assertTrue(os.path.exists(os.path.join(out, "sub", "b.bin")))
        self.assertFalse(os.path.exists(os.path.join(out, "a.txt")))

    def test_search_without_matches_extracts_nothing(self):
        code, _ = self.unpack(1, extra=("--search", "нет-такого-файла", "--extract"))
        self.assertEqual(code, 0)
        self.assert_nothing_written()

    def test_search_rejects_id_outside_matches(self):
        with mock.patch.object(cli, "_print_entries") as display:
            code, _ = self.unpack(1, extra=("--search", "a.txt"))
        self.assertEqual(code, 0)
        file_id = display.call_args.args[0][0]["id"]
        code, _ = self.unpack(1, extra=("--search", "b.bin", "--ids", file_id))
        self.assertEqual(code, 1)
        self.assert_nothing_written()

    def test_empty_search_extracts_nothing(self):
        code, _ = self.unpack(1, extra=("--search", "", "--extract"))
        self.assertEqual(code, 1)
        self.assert_nothing_written()

    def test_search_only_lists_without_extracting(self):
        code, _ = self.unpack(1, extra=("--search", "a.txt"))
        self.assertEqual(code, 0)
        self.assert_nothing_written()

    def test_index_nums_are_scoped_to_search_results(self):
        code, _ = self.unpack(1, extra=("--search", "b.bin", "--index-nums", "1"))
        self.assertEqual(code, 0)
        out = os.path.join(self.tmp, "out", "src")
        self.assertTrue(os.path.exists(os.path.join(out, "sub", "b.bin")))
        self.assertFalse(os.path.exists(os.path.join(out, "a.txt")))

    def test_no_overwrite_on_second_extract(self):
        self.assertEqual(self.unpack(1)[0], 0)
        self.assertEqual(self.unpack(1)[0], 1)  # файлы уже есть - отказ
        self.assert_restored()


class PasswordPolicy(unittest.TestCase):
    def test_generated_passwords_satisfy_policy(self):
        for level in (1, 2, 3):
            for _ in range(20):
                ok, errors = cli.validate_password_for_level(cli.generate_password_for_level(level), level)
                self.assertTrue(ok, errors)

    def test_nfc_normalization(self):
        self.assertEqual(cli.normalize_unicode("и\u0306"), "\u0439")

    def test_output_path_resolution(self):
        self.assertEqual(cli.resolve_container_output_path(None, "a.cnt"), "a.cnt")
        with self.assertRaises(files.ContainerError):
            cli.resolve_container_output_path(None, "../a.cnt")
        with self.assertRaises(files.ContainerError):
            cli.resolve_container_output_path(None, None)
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(files.ContainerError):
                cli.resolve_container_output_path(d, None)  # папка без --name
            self.assertEqual(cli.resolve_container_output_path(d, "n.cnt"), os.path.join(d, "n.cnt"))


if __name__ == "__main__":
    unittest.main()
