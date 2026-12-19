"""
Crypto Container Launcher:
Интерактивная обёртка поверх crypto_container_cli с выбором файлов и папок
через проводник, поддержкой всех флагов CLI и режимом CMD.
"""
import os
import sys
import unicodedata
import tkinter as tk
from tkinter import filedialog

from crypto_container_cli import main as cli_main

DEFAULT_CONTAINER_NAME = "container.cnt"


def nfc(text: str) -> str:
    """Unicode-нормализация NFC для путей, имён и ответов пользователя."""
    return unicodedata.normalize("NFC", text) if text else ""


def parse_yes_no(prompt: str, default: bool = False) -> bool:
    """Двуязычный разбор ответов y/yes/д/да и n/no/н/нет."""
    raw = nfc(input(prompt).strip()).lower()
    if not raw:
        return default
    if raw in ("y", "yes", "д", "да"):
        return True
    if raw in ("n", "no", "н", "нет"):
        return False
    print("⚠️ Нераспознанный ответ, принято значение по умолчанию.")
    return default


def split_cli_args(cmd: str) -> list[str]:
    """Кроссплатформенный разбор аргументов с кавычками (Windows и POSIX)."""
    if os.name != "nt":
        import shlex

        return shlex.split(cmd)

    args: list[str] = []
    current: list[str] = []
    in_quotes = False
    quote_char = ""
    for ch in cmd:
        if in_quotes:
            if ch == quote_char:
                in_quotes = False
            else:
                current.append(ch)
        elif ch in ('"', "'"):
            in_quotes = True
            quote_char = ch
        elif ch.isspace():
            if current:
                args.append("".join(current))
                current = []
        else:
            current.append(ch)
    if in_quotes:
        raise ValueError("Незакрытая кавычка в строке команды.")
    if current:
        args.append("".join(current))
    return args


def create_tk_root():
    """Создаёт скрытое окно Tkinter поверх всех окон для диалогов проводника."""
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    return root


def ask_files_or_folder_multi() -> list[str]:
    """Позволяет выбрать один или несколько файлов и/или папок через проводник."""
    selected: list[str] = []

    while True:
        print("\nДобавление источников для упаковки:")
        print("  1. Добавить файл(ы) через проводник")
        print("  2. Добавить папку целиком через проводник")
        if selected:
            print("  3. Готово — перейти к настройкам упаковки")
        print("  0. Отмена")

        default_choice = "3" if selected else "1"
        choice = input(f"Ваш выбор (Enter - {default_choice}): ").strip() or default_choice

        if choice == "0":
            return []
        if choice == "3" and selected:
            break
        if choice not in ("1", "2"):
            print("⚠️ Неверный выбор.")
            continue

        root = create_tk_root()
        try:
            if choice == "1":
                files = filedialog.askopenfilenames(title="Выберите файл(ы) для упаковки")
                for f in files:
                    norm = nfc(os.path.normpath(f))
                    if norm not in selected:
                        selected.append(norm)
            else:
                folder = filedialog.askdirectory(title="Выберите папку для упаковки")
                if folder:
                    norm = nfc(os.path.normpath(folder))
                    if norm not in selected:
                        selected.append(norm)
        finally:
            root.destroy()

        if selected:
            print("\nТекущий список источников:")
            for idx, item in enumerate(selected, 1):
                kind = "Папка" if os.path.isdir(item) else "Файл"
                print(f"  {idx}. [{kind}] {item}")
            if not parse_yes_no("Добавить ещё файлы или папки? (y/n, Enter - n): ", default=False):
                break

    return selected


def ask_container_file() -> str:
    """Открывает проводник для выбора файла контейнера."""
    root = create_tk_root()
    try:
        path = filedialog.askopenfilename(
            title="Выберите файл контейнера",
            filetypes=[
                ("Контейнеры", "*.cnt *.enc *.vault *.pkg *.bin"),
                ("Все файлы", "*.*"),
            ],
        )
        return nfc(os.path.normpath(path)) if path else ""
    finally:
        root.destroy()


def ask_directory(title: str) -> str:
    """Открывает проводник для выбора каталога."""
    root = create_tk_root()
    try:
        folder = filedialog.askdirectory(title=title)
        return nfc(os.path.normpath(folder)) if folder else ""
    finally:
        root.destroy()


def ask_keyfile() -> str:
    """Открывает проводник для выбора keyfile."""
    root = create_tk_root()
    try:
        path = filedialog.askopenfilename(title="Выберите ключевой файл (keyfile)")
        return nfc(os.path.normpath(path)) if path else ""
    finally:
        root.destroy()


def run_cli_safe(args: list[str]) -> int:
    """Безопасно запускает CLI, перехватывая SystemExit, Ctrl+C и ошибки."""
    try:
        exit_code = cli_main(args)
        if exit_code == 0:
            print("✅ Операция успешно завершена (код 0).")
        elif exit_code == 130:
            print("⚠️ Операция прервана пользователем (код 130).")
        else:
            print(f"❌ Операция завершилась с ошибкой (код {exit_code}).")
        return exit_code
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        if code == 0:
            print("✅ Выполнено (код 0).")
        elif code == 130:
            print("⚠️ Прервано пользователем (код 130).")
        else:
            print(f"❌ Ошибка аргументов или выполнения (код {code}).")
        return code
    except KeyboardInterrupt:
        print("\n⚠️ Отменено по Ctrl+C (код 130).")
        return 130
    except EOFError:
        print("\n❌ Неожиданный конец ввода (EOFError, код 1).")
        return 1
    except Exception as e:
        print(f"❌ Непредвиденная ошибка: {e}")
        return 1


def format_cmd_preview(args: list[str]) -> str:
    """Форматирует команду с кавычками для наглядного вывода в консоль."""
    parts = []
    for a in args:
        if " " in a or "\t" in a:
            parts.append(f'"{a}"')
        else:
            parts.append(a)
    return "python main.py " + " ".join(parts)


def interactive_pack():
    """Полное интерактивное меню упаковки (pack) со всеми опциями CLI."""
    print("\n--- 📦 Упаковка в контейнер (pack) ---")
    sources = ask_files_or_folder_multi()
    if not sources:
        print("⚠️ Источники не выбраны. Отмена.")
        return

    args = ["pack"] + sources

    print("\nКуда сохранить контейнер (-o / --output)?")
    print("  1. В текущую папку (по умолчанию)")
    print("  2. Выбрать существующую папку через проводник")
    print("  3. Указать путь вручную (путь к файлу или папке)")
    out_choice = input("Ваш выбор [1-3] (Enter - 1): ").strip() or "1"

    output_arg = ""
    if out_choice == "2":
        output_arg = ask_directory("Выберите существующую папку для сохранения контейнера")
        if not output_arg:
            print("⚠️ Папка не выбрана. Отмена.")
            return
    elif out_choice == "3":
        output_arg = nfc(input("Введите путь (-o): ").strip().strip('"'))
    if output_arg:
        args.extend(["-o", output_arg])

    # CLI требует имя, если путь вывода не задан или указывает на папку.
    needs_name = (
        not output_arg
        or os.path.isdir(output_arg)
        or output_arg.endswith(("/", "\\"))
    )
    if needs_name:
        name = nfc(
            input(f"\nИмя файла контейнера (-n / --name, Enter — {DEFAULT_CONTAINER_NAME}): ").strip()
        ) or DEFAULT_CONTAINER_NAME
    else:
        name = nfc(input("\nИмя файла контейнера (-n / --name, Enter — взять из пути): ").strip())
    if name:
        args.extend(["-n", name])

    print("\nФормат внутреннего архива (-f / --format):")
    print("  1. zip (по умолчанию)")
    print("  2. tar")
    print("  3. tar.gz")
    fmt_choice = input("Ваш выбор [1-3] (Enter - 1): ").strip() or "1"
    fmt = {"1": "zip", "2": "tar", "3": "tar.gz"}.get(fmt_choice)
    if fmt is None:
        print("⚠️ Неверный формат.")
        return
    args.extend(["-f", fmt])

    print("\nУровень шифрования (-l / --level):")
    print("  1. FAST — ChaCha20-Poly1305")
    print("  2. NORMAL — AES-256-GCM (по умолчанию)")
    print("  3. PARANOID — AES-256-GCM + keyfile + паддинг + привязка к имени (требует AES-NI)")
    print("  4. Передать выбор в штатное меню CLI (без флага -l)")
    level = input("Ваш выбор [1-4] (Enter - 2): ").strip() or "2"

    if level in ("1", "2", "3"):
        args.extend(["-l", level])
    elif level != "4":
        print("⚠️ Неверный уровень.")
        return

    if level == "3" or (level == "4" and parse_yes_no("Указать keyfile заранее? (y/n, Enter - n): ")):
        print("Выберите ключевой файл (keyfile) в проводнике...")
        kf = ask_keyfile()
        if kf:
            args.extend(["--keyfile", kf])
        elif level == "3":
            print("⚠️ Для уровня 3 (PARANOID) обязателен keyfile.")
            return

    if parse_yes_no("\nСгенерировать надёжный пароль автоматически (--generate)? (y/n, Enter - n): "):
        args.append("--generate")

    if parse_yes_no("Удалить исходники после успешной упаковки (--delete-source)? (y/n, Enter - n): "):
        args.append("--delete-source")

    if parse_yes_no("Включить подробный вывод логов (-v / --verbose)? (y/n, Enter - n): "):
        args.append("-v")

    print(f"\n▶️ Выполняем: {format_cmd_preview(args)}\n")
    run_cli_safe(args)


def interactive_unpack():
    """Полное интерактивное меню распаковки и поиска (unpack) со всеми опциями CLI."""
    print("\n--- 🔓 Открытие и распаковка контейнера (unpack) ---")
    print("Как выбрать контейнер?")
    print("  1. Выбрать файл контейнера через проводник")
    print("  2. Выбрать папку и запустить консольный список контейнеров (--select-container)")
    print("  3. Искать контейнеры в текущей папке через консольный список (--select-container)")
    print("  0. Отмена")

    src_mode = input("Ваш выбор [1-3] (Enter - 1): ").strip() or "1"
    if src_mode == "0":
        return

    args = ["unpack"]

    if src_mode == "1":
        cont_path = ask_container_file()
        if not cont_path:
            print("⚠️ Контейнер не выбран.")
            return
        args.append(cont_path)
    elif src_mode == "2":
        folder = ask_directory("Выберите папку с контейнерами")
        if not folder:
            print("⚠️ Папка не выбрана.")
            return
        args.extend([folder, "--select-container"])
    elif src_mode == "3":
        args.append("--select-container")
    else:
        print("⚠️ Неверный выбор.")
        return

    print("\nВыберите действие:")
    print("  1. Показать список файлов в контейнере (--list)")
    print("  2. Найти файлы по подстроке в пути (--search)")
    print("  3. Найти файлы по подстроке и сразу распаковать найденные (--search + --extract)")
    print("  4. Распаковать весь контейнер (--extract)")
    print("  5. Распаковать конкретные файлы по порядковым номерам (--index-nums)")
    print("  6. Распаковать конкретные файлы по их ID (--ids)")
    action = input("Ваш выбор [1-6] (Enter - 4): ").strip() or "4"
    if action not in ("1", "2", "3", "4", "5", "6"):
        print("⚠️ Неверный выбор.")
        return

    keyfile_args: list[str] = []
    if parse_yes_no("\nКонтейнер уровня 3 (PARANOID)? Выбрать keyfile? (y/n, Enter - n): "):
        kf = ask_keyfile()
        if kf:
            keyfile_args = ["--keyfile", kf]
        else:
            print("⚠️ Keyfile не выбран.")
            return

    verbose_args: list[str] = []
    if parse_yes_no("Включить подробный вывод логов (-v / --verbose)? (y/n, Enter - n): "):
        verbose_args = ["-v"]

    if action == "1":
        args.append("--list")
    elif action == "2":
        query = nfc(input("Введите подстроку для поиска (--search): ").strip())
        if not query:
            print("⚠️ Пустой поисковый запрос.")
            return
        args.extend(["--search", query])
    elif action == "3":
        query = nfc(input("Введите подстроку для поиска и распаковки (--search): ").strip())
        if not query:
            print("⚠️ Пустой поисковый запрос.")
            return
        args.extend(["--search", query, "--extract"])
    elif action == "4":
        if parse_yes_no("Вывести индекс перед распаковкой (--list + --extract)? (y/n, Enter - n): "):
            args.append("--list")
        args.append("--extract")
    else:  # action in ("5", "6")
        use_search = parse_yes_no(
            "Отфильтровать список через поиск (--search) перед выбором? (y/n, Enter - n): "
        )
        search_args: list[str] = []
        if use_search:
            query = nfc(input("Введите подстроку для поиска (--search): ").strip())
            if not query:
                print("⚠️ Пустой поисковый запрос.")
                return
            search_args = ["--search", query]

        preview_args = args + (search_args or ["--list"]) + keyfile_args + verbose_args
        print(f"\n▶️ Получаем список файлов: {format_cmd_preview(preview_args)}\n")
        code = run_cli_safe(preview_args)
        if code != 0:
            return

        args.extend(search_args)
        args.append("--extract")
        if action == "5":
            raw_nums = input(
                "\nВведите порядковые номера (1, 2, ...) через пробел (--index-nums): "
            ).strip()
            if not raw_nums:
                print("⚠️ Номера не указаны.")
                return
            args.extend(["--index-nums"] + raw_nums.split())
        else:
            raw_ids = input("\nВведите ID файлов через пробел (--ids): ").strip()
            if not raw_ids:
                print("⚠️ ID не указаны.")
                return
            args.extend(["--ids"] + raw_ids.split())

    if "--extract" in args:
        print("\nКуда распаковать файлы (-d / --output-dir)?")
        print("  1. В папку 'unpacked' (по умолчанию)")
        print("  2. Выбрать существующую папку через проводник")
        print("  3. Ввести путь к существующей папке вручную")
        dir_choice = input("Ваш выбор [1-3] (Enter - 1): ").strip() or "1"
        if dir_choice == "2":
            out_dir = ask_directory("Выберите существующую папку для распаковки")
            if out_dir:
                args.extend(["-d", out_dir])
        elif dir_choice == "3":
            manual_dir = nfc(input("Введите путь к папке (-d): ").strip().strip('"'))
            if manual_dir:
                args.extend(["-d", manual_dir])

    args.extend(keyfile_args)
    args.extend(verbose_args)

    print(f"\n▶️ Выполняем: {format_cmd_preview(args)}\n")
    run_cli_safe(args)


def show_cli_help():
    """Показывает встроенную справку --help парсера и подкоманд."""
    print("\n--- ℹ️ Справка CLI (--help) ---")
    print("  1. Общая справка (python main.py --help)")
    print("  2. Справка по упаковке (python main.py pack --help)")
    print("  3. Справка по распаковке (python main.py unpack --help)")
    print("  0. Назад")
    choice = input("Ваш выбор [0-3]: ").strip()
    if choice == "1":
        run_cli_safe(["--help"])
    elif choice == "2":
        run_cli_safe(["pack", "--help"])
    elif choice == "3":
        run_cli_safe(["unpack", "--help"])


def interactive_mode():
    """Основной цикл интерактивного меню."""
    while True:
        print("\n" + "-" * 45)
        print("           ИНТЕРАКТИВНОЕ МЕНЮ")
        print("-" * 45)
        print("  1. Упаковать файлы и папки (pack)")
        print("  2. Открыть / найти / распаковать контейнер (unpack)")
        print("  3. Показать справку CLI (--help)")
        print("  0. Вернуться в главное меню")
        choice = input("Ваш выбор: ").strip()

        if choice == "1":
            interactive_pack()
        elif choice == "2":
            interactive_unpack()
        elif choice == "3":
            show_cli_help()
        elif choice == "0":
            break
        else:
            print("⚠️ Неверный выбор, попробуйте снова.")


def cmd_mode():
    """Эмуляция терминала для ручного ввода любых команд CLI."""
    print("\n--- 💻 Режим CMD ---")
    print("Вводите аргументы без 'python main.py'.")
    print("Примеры:")
    print(r'  pack "D:\Папка с файлами" -o "D:\Out" -n backup.cnt -l 2 -v')
    print(r'  unpack backup.cnt --search "txt" --extract -d restored')
    print("  pack --help   |   unpack --help   |   exit — выход")

    while True:
        try:
            cmd = nfc(input("CMD> ").strip())
            if cmd.lower() == "exit":
                break
            if not cmd:
                continue
            args = split_cli_args(cmd)
            run_cli_safe(args)
        except ValueError as e:
            print(f"❌ Ошибка разбора команды: {e}")
        except EOFError:
            print("\nВыход из CMD режима.")
            break
        except KeyboardInterrupt:
            print("\nВыход из CMD режима (Ctrl+C).")
            break


def print_main_menu():
    print("\n" + "=" * 45)
    print("       CRYPTO CONTAINER LAUNCHER")
    print("=" * 45)
    print("1. Режим CMD (ручной ввод команд и флагов)")
    print("2. Интерактивное меню (выбор через проводник)")
    print("3. Справка CLI (--help)")
    print("0. Выход")
    print("=" * 45)


def main(argv=None) -> int:
    """Точка входа с поддержкой программного вызова main(argv)."""
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) > 0:
        return cli_main(argv)

    try:
        while True:
            print_main_menu()
            choice = input("Ваш выбор: ").strip()
            if choice == "1":
                cmd_mode()
            elif choice == "2":
                interactive_mode()
            elif choice == "3":
                show_cli_help()
            elif choice == "0":
                print("Выход...")
                return 0
            else:
                print("⚠️ Неверный выбор, попробуйте снова.")
    except KeyboardInterrupt:
        print("\nПринудительный выход (Ctrl+C)...")
        return 130
    except EOFError:
        print("\nЗавершение ввода (EOF)...")
        return 1


if __name__ == "__main__":
    sys.exit(main())



